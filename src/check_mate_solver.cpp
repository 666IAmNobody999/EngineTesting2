/*
  Analysis-only consecutive-check mate solver.
  Uses iterative-deepening checking-only AND-OR search with a compact 8-byte
  4-way TT (8.38M entries in 64 MB) keyed by raw board Zobrist key
  (StateInfo::key), dedicated legal check generation, staged evasion bounds,
  and an independent full proof-tree verifier ensuring zero repetitions and
  rule60 compliance.
*/

#include "check_mate_solver.h"

#include <algorithm>
#include <cstdint>
#include <memory>
#include <unordered_map>
#include <utility>

#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#endif

#include "attacks.h"
#include "bitboard.h"
#include "movegen.h"
#include "position.h"

namespace Stockfish {

namespace {

constexpr int      MAX_SOLVER_PLY      = 119;  // up to 60-move consecutive-check mate
constexpr int      MAX_VERIFY_PLY      = 130;
constexpr uint64_t ROOT_STAGE1_NODES   = 12000000ULL;
constexpr uint64_t RELAY_STAGE1_NODES  = 4000000ULL;
constexpr int      ROOT_MAX_EVASIONS   = 6;
constexpr int      RELAY_MAX_EVASIONS  = 5;
constexpr size_t   TT_BUCKETS          = 1ULL << 21;  // 2M * 4 = 8.38M entries * 8B = 64 MB
constexpr size_t   TT_MASK             = TT_BUCKETS - 1;

struct TTEntry {
    uint32_t keyHi          = 0;   // upper 32 bits of Key (+ 21 bucket bits = 53-bit key)
    uint16_t bestMove       = 0;
    int8_t   maxFailedDepth = -1;
    uint8_t  status         = 0;   // 0 = empty, 1 = proven, 2 = failed/unproven
};
static_assert(sizeof(TTEntry) == 8);

struct TTBucket {
    TTEntry e[4];
};

// Dedicated fast generator for legal checking moves only.
// Masks non-discovered-check pieces by pos.check_squares(pt) before iterating,
// avoiding MoveList<ALL> and skipping ~90% of pos.legal() calls.
int generate_legal_checks(const Position& pos, Move* out) {
    const Color    us          = pos.side_to_move();
    const Color    them        = ~us;
    const Bitboard occ         = pos.pieces();
    const Bitboard ourPieces   = pos.pieces(us);
    const Bitboard theirPieces = pos.pieces(them);
    pos.ensure_extra_bitboards();
    const Bitboard blockers    = pos.blockers_for_king(them);
    const Bitboard rookCheckSq = pos.check_squares(ROOK);

    Move* cur = out;

    auto emit = [&](Bitboard pcs, PieceType pt) {
        const Bitboard directMask = pos.check_squares(pt);
        while (pcs)
        {
            const Square from = pop_lsb(pcs);
            const bool   canDiscover =
              bool(blockers & from) || (pt == CANNON && bool(rookCheckSq & from));

            Bitboard b = 0;
            switch (pt)
            {
            case ROOK :
                b = Attacks::attacks_bb(ROOK, from, occ) & ~ourPieces;
                break;
            case CANNON :
                b = (Attacks::attacks_bb(ROOK, from, occ) & ~occ)
                  | (Attacks::attacks_bb(CANNON, from, occ) & theirPieces);
                break;
            case KNIGHT :
                b = Attacks::attacks_bb(KNIGHT, from, occ) & ~ourPieces;
                break;
            case PAWN :
                b = Attacks::attacks_bb(PAWN, from, us) & ~ourPieces;
                break;
            case ADVISOR :
                b = Attacks::attacks_bb(ADVISOR, from) & ~ourPieces;
                break;
            case BISHOP :
                b = Attacks::attacks_bb(BISHOP, from, occ) & ~ourPieces;
                break;
            case KING :
                b = Attacks::attacks_bb(KING, from) & ~ourPieces;
                break;
            default :
                break;
            }

            if (!canDiscover)
                b &= directMask;

            while (b)
            {
                const Square to = pop_lsb(b);
                const Move   m(from, to);
                if (pos.gives_check(m) && pos.legal(m))
                    *cur++ = m;
            }
        }
    };

    emit(pos.pieces(us, PAWN), PAWN);
    emit(pos.pieces(us, KNIGHT), KNIGHT);
    emit(pos.pieces(us, CANNON), CANNON);
    emit(pos.pieces(us, ROOK), ROOK);
    emit(pos.pieces(us, ADVISOR), ADVISOR);
    emit(pos.pieces(us, BISHOP), BISHOP);
    emit(pos.pieces(us, KING), KING);

    return int(cur - out);
}

struct SolverContext {
    std::vector<TTBucket>        tt;
    std::unordered_map<Key, Move> provenMoves;
    std::unordered_map<Key, Move> verifiedProofMoves;
    Key                          pathKeys[MAX_VERIFY_PLY + 8]{};
    StateInfo                    sts[MAX_VERIFY_PLY + 8]{};
    std::vector<Move>            allowedRootMoves;
    const std::atomic<bool>*     localStop    = nullptr;
    const std::atomic<bool>*     externalStop = nullptr;
    uint64_t                     nodes        = 0;
    uint64_t                     nodeBudget   = ROOT_STAGE1_NODES;
    int                          maxEvasions  = ROOT_MAX_EVASIONS;
    bool                         aborted      = false;

    explicit SolverContext(std::vector<Move>        allowed,
                           const std::atomic<bool>* lStop,
                           const std::atomic<bool>* eStop,
                           uint64_t                 budget,
                           int                      maxEv) :
        tt(TT_BUCKETS),
        allowedRootMoves(std::move(allowed)),
        localStop(lStop),
        externalStop(eStop),
        nodeBudget(budget),
        maxEvasions(maxEv) {}

    bool should_stop() const {
        return localStop->load(std::memory_order_relaxed)
            || (externalStop && externalStop->load(std::memory_order_relaxed));
    }

    bool in_path(Key k, int ply) const {
        for (int i = ply - 2; i >= 0; i -= 2)
            if (pathKeys[i] == k)
                return true;
        return false;
    }

    static inline uint32_t key_hi(Key k) { return uint32_t(k >> 32); }

    TTEntry* tt_probe(Key k) {
        TTBucket&      b  = tt[size_t(k) & TT_MASK];
        const uint32_t hi = key_hi(k);
        for (int i = 0; i < 4; ++i)
            if (b.e[i].status != 0 && b.e[i].keyHi == hi)
                return &b.e[i];
        return nullptr;
    }

    void tt_store(Key k, bool proven, int depth, Move bm) {
        if (proven && bm != Move::none())
            provenMoves[k] = bm;

        TTBucket&      b   = tt[size_t(k) & TT_MASK];
        const uint32_t hi  = key_hi(k);
        const int8_t   d8  = int8_t(std::min(depth, 125));
        TTEntry*       rep = &b.e[0];
        for (int i = 0; i < 4; ++i)
        {
            if (b.e[i].status != 0 && b.e[i].keyHi == hi)
            {
                if (proven)
                    b.e[i].status = 1;
                else if (b.e[i].status != 1 && d8 > b.e[i].maxFailedDepth)
                    b.e[i].maxFailedDepth = d8;
                if (bm != Move::none())
                    b.e[i].bestMove = bm.raw();
                return;
            }
            if (b.e[i].status == 0)
            {
                rep = &b.e[i];
                break;
            }
            if (rep->status == 1 && b.e[i].status != 1)
                rep = &b.e[i];
            else if (rep->status != 1 && b.e[i].status != 1
                     && b.e[i].maxFailedDepth < rep->maxFailedDepth)
                rep = &b.e[i];
        }
        rep->keyHi          = hi;
        rep->status         = proven ? 1 : 2;
        rep->maxFailedDepth = proven ? -1 : d8;
        rep->bestMove       = bm != Move::none() ? bm.raw() : 0;
    }

    bool can_mate(Position& pos, bool isAttacker, int ply, int remPly) {
        if ((++nodes & 2047ULL) == 0)
        {
            if (nodes >= nodeBudget || should_stop())
            {
                aborted = true;
                return false;
            }
        }
        if (aborted || ply >= MAX_SOLVER_PLY)
            return false;

        Key k         = sts[ply].key;
        pathKeys[ply] = k;

        Move ttMove = Move::none();
        if (TTEntry* te = tt_probe(k))
        {
            if (te->status == 1)
                return true;
            if (te->maxFailedDepth >= remPly)
                return false;
            if (te->bestMove)
                ttMove = Move(te->bestMove);
        }

        if (!isAttacker)
        {
            MoveList<ALL> ml(pos);
            const int          ev = int(ml.size());
            if (ev == 0)
            {
                tt_store(k, true, 0, Move::none());
                return true;
            }
            if (ev > maxEvasions)
            {
                tt_store(k, false, MAX_SOLVER_PLY, Move::none());
                return false;
            }
            if (remPly <= 0 || pos.rule60_count() >= 120)
                return false;

            Move moves[MAX_MOVES];
            int  mcnt = 0;
            for (const auto& m : ml)
                moves[mcnt++] = m;

            // Try TT refutation first, then captures
            int head = 0;
            if (ttMove != Move::none())
            {
                for (int i = 0; i < mcnt; ++i)
                    if (moves[i] == ttMove)
                    {
                        std::swap(moves[0], moves[i]);
                        head = 1;
                        break;
                    }
            }
            for (int i = head; i < mcnt; ++i)
                if (pos.capture(moves[i]))
                    std::swap(moves[head++], moves[i]);

            for (int i = 0; i < mcnt; ++i)
            {
                pos.do_move(moves[i], sts[ply + 1]);
                bool mated = !in_path(sts[ply + 1].key, ply + 1)
                          && can_mate(pos, true, ply + 1, remPly - 1);
                pos.undo_move(moves[i]);
                if (aborted)
                    return false;
                if (!mated)
                {
                    tt_store(k, false, remPly, moves[i]);
                    return false;
                }
            }
            tt_store(k, true, remPly, Move::none());
            return true;
        }
        else
        {
            if (remPly <= 0 || pos.rule60_count() >= 120)
                return false;

            Move moves[MAX_MOVES];
            int  mcnt = 0;
            if (ply == 0)
            {
                for (Move m : allowedRootMoves)
                    if (pos.gives_check(m))
                        moves[mcnt++] = m;
            }
            else
            {
                mcnt = generate_legal_checks(pos, moves);
            }

            if (mcnt == 0)
            {
                tt_store(k, false, MAX_SOLVER_PLY, Move::none());
                return false;
            }

            if (remPly == 1)
            {
                for (int i = 0; i < mcnt; ++i)
                {
                    pos.do_move(moves[i], sts[ply + 1]);
                    bool isMate = (MoveList<ALL>(pos).size() == 0);
                    pos.undo_move(moves[i]);
                    if (isMate)
                    {
                        tt_store(k, true, 1, moves[i]);
                        return true;
                    }
                }
                tt_store(k, false, 1, Move::none());
                return false;
            }

            if (ttMove != Move::none())
            {
                for (int i = 1; i < mcnt; ++i)
                    if (moves[i] == ttMove)
                    {
                        std::swap(moves[0], moves[i]);
                        break;
                    }
            }

            for (int i = 0; i < mcnt; ++i)
            {
                pos.do_move(moves[i], sts[ply + 1]);
                bool mated = !in_path(sts[ply + 1].key, ply + 1)
                          && can_mate(pos, false, ply + 1, remPly - 1);
                pos.undo_move(moves[i]);
                if (aborted)
                    return false;
                if (mated)
                {
                    tt_store(k, true, remPly, moves[i]);
                    return true;
                }
            }
            tt_store(k, false, remPly, Move::none());
            return false;
        }
    }

    // Independent full proof-tree verifier (no evasion cap: verifies ALL legal
    // defender evasions, zero repetitions on every branch, and rule60 <= 120).
    std::unordered_map<Key, std::vector<Move>> verifyMemo;

    bool verify_proof(Position& pos, bool isAttacker, int ply, std::vector<Move>& longestPV) {
        if (ply > MAX_VERIFY_PLY)
            return false;

        Key k         = sts[ply].key;
        pathKeys[ply] = k;

        if (auto mit = verifyMemo.find(k); mit != verifyMemo.end())
        {
            if (ply + int(mit->second.size()) > MAX_VERIFY_PLY)
                return false;
            longestPV = mit->second;
            return true;
        }

        if (!isAttacker)
        {
            MoveList<ALL> ml(pos);
            if (ml.size() == 0)
            {
                longestPV.clear();
                return pos.rule60_count() <= 120;
            }
            if (pos.rule60_count() >= 120)
                return false;

            std::vector<Move> bestSub;
            for (const auto& m : ml)
            {
                pos.do_move(m, sts[ply + 1]);
                if (in_path(sts[ply + 1].key, ply + 1))
                {
                    pos.undo_move(m);
                    return false;
                }
                std::vector<Move> sub;
                bool              ok = verify_proof(pos, true, ply + 1, sub);
                pos.undo_move(m);
                if (!ok)
                    return false;
                if (sub.size() + 1 > bestSub.size())
                {
                    bestSub.clear();
                    bestSub.push_back(m);
                    bestSub.insert(bestSub.end(), sub.begin(), sub.end());
                }
            }
            longestPV     = std::move(bestSub);
            verifyMemo[k] = longestPV;
            return true;
        }
        else
        {
            if (pos.rule60_count() >= 120)
                return false;

            auto it = provenMoves.find(k);
            if (it == provenMoves.end())
                return false;
            Move m = it->second;

            bool legalCheck = false;
            if (ply == 0)
            {
                for (Move rm : allowedRootMoves)
                    if (rm == m && pos.gives_check(rm))
                    {
                        legalCheck = true;
                        break;
                    }
            }
            else
            {
                for (const auto& lm : MoveList<ALL>(pos))
                    if (lm == m && pos.gives_check(lm))
                    {
                        legalCheck = true;
                        break;
                    }
            }
            if (!legalCheck)
                return false;

            pos.do_move(m, sts[ply + 1]);
            if (in_path(sts[ply + 1].key, ply + 1))
            {
                pos.undo_move(m);
                return false;
            }
            std::vector<Move> sub;
            bool              ok = verify_proof(pos, false, ply + 1, sub);
            pos.undo_move(m);
            if (!ok)
                return false;

            longestPV.clear();
            longestPV.push_back(m);
            longestPV.insert(longestPV.end(), sub.begin(), sub.end());
            verifyMemo[k]         = longestPV;
            verifiedProofMoves[k] = m;
            return true;
        }
    }
};

bool verify_linear_pv(const std::string&       fen,
                      const std::vector<Move>& pv,
                      bool                     attackerToMove = true) {
    if (pv.empty() || ((pv.size() & 1U) != (attackerToMove ? 1U : 0U)))
        return false;

    Position               vp;
    std::vector<StateInfo> vsts(pv.size() + 2);
    std::vector<Key>       vkeys(pv.size() + 2);
    vp.set(fen, &vsts[0]);
    vkeys[0] = vsts[0].key;

    for (size_t i = 0; i < pv.size(); ++i)
    {
        if (vp.rule60_count() >= 120)
            return false;
        vp.do_move(pv[i], vsts[i + 1]);
        vkeys[i + 1] = vsts[i + 1].key;
        for (size_t j = (i + 1) & 1U; j < i + 1; j += 2)
            if (vkeys[j] == vkeys[i + 1])
                return false;
    }

    return MoveList<ALL>(vp).size() == 0 && vp.rule60_count() <= 120;
}

struct CachedProofVerifier {
    const std::unordered_map<Key, Move>&       provenMoves;
    const std::vector<Move>&                   allowedRootMoves;
    Key                                        pathKeys[MAX_VERIFY_PLY + 8]{};
    StateInfo                                  sts[MAX_VERIFY_PLY + 8]{};
    std::unordered_map<Key, std::vector<Move>> verifyMemo;

    CachedProofVerifier(const std::unordered_map<Key, Move>& pm,
                        const std::vector<Move>&             allowed) :
        provenMoves(pm),
        allowedRootMoves(allowed) {}

    bool in_path(Key k, int ply) const {
        for (int i = ply - 2; i >= 0; i -= 2)
            if (pathKeys[i] == k)
                return true;
        return false;
    }

    bool verify(Position& pos, bool isAttacker, int ply, std::vector<Move>& longestPV) {
        if (ply > MAX_VERIFY_PLY)
            return false;

        Key k         = sts[ply].key;
        pathKeys[ply] = k;

        if (auto mit = verifyMemo.find(k); mit != verifyMemo.end())
        {
            if (ply + int(mit->second.size()) > MAX_VERIFY_PLY)
                return false;
            longestPV = mit->second;
            return true;
        }

        if (!isAttacker)
        {
            MoveList<ALL> ml(pos);
            if (ml.size() == 0)
            {
                longestPV.clear();
                return pos.rule60_count() <= 120;
            }
            if (pos.rule60_count() >= 120)
                return false;

            std::vector<Move> bestSub;
            for (const auto& m : ml)
            {
                pos.do_move(m, sts[ply + 1]);
                if (in_path(sts[ply + 1].key, ply + 1))
                {
                    pos.undo_move(m);
                    return false;
                }
                std::vector<Move> sub;
                bool              ok = verify(pos, true, ply + 1, sub);
                pos.undo_move(m);
                if (!ok)
                    return false;
                if (sub.size() + 1 > bestSub.size())
                {
                    bestSub.clear();
                    bestSub.push_back(m);
                    bestSub.insert(bestSub.end(), sub.begin(), sub.end());
                }
            }
            longestPV     = std::move(bestSub);
            verifyMemo[k] = longestPV;
            return true;
        }
        else
        {
            if (pos.rule60_count() >= 120)
                return false;

            auto it = provenMoves.find(k);
            if (it == provenMoves.end())
                return false;
            Move m = it->second;

            bool legalCheck = false;
            if (ply == 0)
            {
                for (Move rm : allowedRootMoves)
                    if (rm == m && pos.gives_check(rm))
                    {
                        legalCheck = true;
                        break;
                    }
            }
            else
            {
                for (const auto& lm : MoveList<ALL>(pos))
                    if (lm == m && pos.gives_check(lm))
                    {
                        legalCheck = true;
                        break;
                    }
            }
            if (!legalCheck)
                return false;

            pos.do_move(m, sts[ply + 1]);
            if (in_path(sts[ply + 1].key, ply + 1))
            {
                pos.undo_move(m);
                return false;
            }
            std::vector<Move> sub;
            bool              ok = verify(pos, false, ply + 1, sub);
            pos.undo_move(m);
            if (!ok)
                return false;

            longestPV.clear();
            longestPV.push_back(m);
            longestPV.insert(longestPV.end(), sub.begin(), sub.end());
            verifyMemo[k] = longestPV;
            return true;
        }
    }
};

}  // namespace

CheckMateSolver::~CheckMateSolver() { stop_and_join(); }

bool CheckMateSolver::matches_position(const Position&          rootPos,
                                       const std::vector<Move>& allowedRootMoves) {
    if (allowedRootMoves.empty() || rootPos.rule60_count() >= 120)
        return false;

    Position  pos;
    StateInfo st0, st1;
    pos.set(rootPos.fen(), &st0);

    int  checkCount      = 0;
    bool hasForcingCheck = false;

    for (Move m : allowedRootMoves)
    {
        if (!pos.gives_check(m))
            continue;

        if (++checkCount > 6)
            return false;

        if (!hasForcingCheck)
        {
            pos.do_move(m, st1);
            if (MoveList<ALL>(pos).size() <= 2)
                hasForcingCheck = true;
            pos.undo_move(m);
        }
    }

    return checkCount >= 1 && hasForcingCheck;
}

void CheckMateSolver::start(const std::string&       fen,
                            const std::vector<Move>& allowedRootMoves,
                            const std::atomic<bool>& searchStop,
                            bool                     isRelay) {
    bool expected = false;
    if (!launched.compare_exchange_strong(expected, true, std::memory_order_acq_rel))
        return;

    finished.store(false, std::memory_order_relaxed);
    localStop.store(false, std::memory_order_relaxed);
    resultReady.store(false, std::memory_order_relaxed);
    resultConsumed.store(false, std::memory_order_relaxed);
    externalStop = &searchStop;

    workerThread = std::thread(&CheckMateSolver::run, this, fen, allowedRootMoves, isRelay);
}

void CheckMateSolver::stop_and_join() {
    localStop.store(true, std::memory_order_relaxed);
    if (workerThread.joinable())
        workerThread.join();
    launched.store(false, std::memory_order_relaxed);
    finished.store(false, std::memory_order_relaxed);
    resultReady.store(false, std::memory_order_relaxed);
    resultConsumed.store(false, std::memory_order_relaxed);
    externalStop = nullptr;
    std::lock_guard<std::mutex> lk(resultMutex);
    verifiedPv.clear();
    verifiedFen.clear();
    verifiedIsRelay = false;
}

bool CheckMateSolver::poll_result(std::vector<Move>& outPv,
                                  std::string&       outFen,
                                  bool&              outIsRelay) {
    if (!resultReady.load(std::memory_order_acquire))
        return false;
    bool expected = false;
    if (!resultConsumed.compare_exchange_strong(expected, true, std::memory_order_acq_rel))
        return false;

    std::lock_guard<std::mutex> lk(resultMutex);
    if (verifiedPv.empty())
        return false;
    outPv      = verifiedPv;
    outFen     = verifiedFen;
    outIsRelay = verifiedIsRelay;
    return true;
}

void CheckMateSolver::clear_cache() {
    std::lock_guard<std::mutex> lk(resultMutex);
    cachedProof.clear();
    hasCache.store(false, std::memory_order_release);
}

bool CheckMateSolver::try_cached_proof(const Position&          rootPos,
                                       const std::vector<Move>& allowedRootMoves,
                                       std::vector<Move>&       outPv,
                                       bool&                    outIsAttacker) {
    if (!hasCache.load(std::memory_order_acquire) || allowedRootMoves.empty()
        || rootPos.rule60_count() >= 120)
        return false;

    const std::string fen = rootPos.fen();
    auto              pos = std::make_unique<Position>();
    StateInfo         st0;
    pos->set(fen, &st0);
    const Key rootRawKey = st0.key;

    bool                          isAttacker = false;
    std::unordered_map<Key, Move> proofCopy;
    {
        std::lock_guard<std::mutex> lk(resultMutex);
        if (cachedProof.find(rootRawKey) != cachedProof.end())
        {
            isAttacker = true;
            proofCopy  = cachedProof;
        }
        else if (pos->checkers())
        {
            MoveList<ALL> ml(*pos);
            if (ml.size() == 0)
                return false;
            bool      allInProof = true;
            StateInfo st1;
            for (const auto& m : ml)
            {
                pos->do_move(m, st1);
                bool hit = cachedProof.find(st1.key) != cachedProof.end();
                pos->undo_move(m);
                if (!hit)
                {
                    allInProof = false;
                    break;
                }
            }
            if (!allInProof)
                return false;
            isAttacker = false;
            proofCopy  = cachedProof;
        }
        else
        {
            return false;
        }
    }

    auto verifier = std::make_unique<CachedProofVerifier>(proofCopy, allowedRootMoves);
    pos->set(fen, &verifier->sts[0]);

    std::vector<Move> pv;
    if (!verifier->verify(*pos, isAttacker, 0, pv) || !verify_linear_pv(fen, pv, isAttacker))
        return false;

    if (!isAttacker)
    {
        bool allowed = false;
        for (Move rm : allowedRootMoves)
            if (rm == pv[0])
            {
                allowed = true;
                break;
            }
        if (!allowed)
            return false;
    }

    outIsAttacker = isAttacker;
    outPv         = std::move(pv);
    return true;
}

void CheckMateSolver::run(std::string fen, std::vector<Move> allowedRootMoves, bool isRelay) {
#ifdef _WIN32
    // Keep desktop/mouse/keyboard responsiveness strictly prioritized.
    SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_BELOW_NORMAL);
#endif

    const uint64_t budget = isRelay ? RELAY_STAGE1_NODES : ROOT_STAGE1_NODES;
    const int      maxEv  = isRelay ? RELAY_MAX_EVASIONS : ROOT_MAX_EVASIONS;
    auto           ctx    = std::make_unique<SolverContext>(
      std::move(allowedRootMoves), &localStop, externalStop, budget, maxEv);
    Position pos;
    pos.set(fen, &ctx->sts[0]);

    for (int d = 3; d <= MAX_SOLVER_PLY; d += 2)
    {
        if (ctx->should_stop() || ctx->aborted)
            break;

        if (ctx->can_mate(pos, true, 0, d) && !ctx->aborted)
        {
            ctx->verifyMemo.clear();
            ctx->verifiedProofMoves.clear();
            std::vector<Move> pv;
            if (ctx->verify_proof(pos, true, 0, pv) && verify_linear_pv(fen, pv, true))
            {
                std::lock_guard<std::mutex> lk(resultMutex);
                verifiedPv      = std::move(pv);
                verifiedFen     = fen;
                verifiedIsRelay = isRelay;
                if (!ctx->verifiedProofMoves.empty())
                {
                    if (cachedProof.size() + ctx->verifiedProofMoves.size() <= 65536)
                    {
                        for (const auto& kv : ctx->verifiedProofMoves)
                            cachedProof[kv.first] = kv.second;
                    }
                    else if (ctx->verifiedProofMoves.size() <= 65536)
                    {
                        cachedProof = std::move(ctx->verifiedProofMoves);
                    }
                    if (!cachedProof.empty())
                        hasCache.store(true, std::memory_order_release);
                }
                resultReady.store(true, std::memory_order_release);
                break;
            }
        }
    }

    finished.store(true, std::memory_order_release);
}

}  // namespace Stockfish
