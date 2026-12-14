/*
  Analysis-only consecutive-check mate solver.
  Uses iterative-deepening checking-only AND-OR search with a 4-way TT keyed by
  raw board Zobrist key (StateInfo::key), followed by an independent full
  proof-tree verifier ensuring zero repetitions and rule60 compliance.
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

#include "movegen.h"
#include "position.h"

namespace Stockfish {

namespace {

constexpr int      MAX_SOLVER_PLY  = 119;  // up to 60-move consecutive-check mate
constexpr int      MAX_VERIFY_PLY  = 130;
constexpr uint64_t MAX_SOLVER_NODES = 80000000ULL;
constexpr size_t   TT_BUCKETS      = 1ULL << 20;  // 4M entries (~64 MB), allocated only when triggered
constexpr size_t   TT_MASK         = TT_BUCKETS - 1;

struct TTEntry {
    uint64_t key            = 0;
    int16_t  maxFailedDepth = -1;
    uint16_t bestMove       = 0;
    uint8_t  proven         = 0;
    uint8_t  pad[3]         = {0, 0, 0};
};

struct TTBucket {
    TTEntry e[4];
};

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
    bool                         aborted      = false;

    explicit SolverContext(std::vector<Move>        allowed,
                           const std::atomic<bool>* lStop,
                           const std::atomic<bool>* eStop) :
        tt(TT_BUCKETS),
        allowedRootMoves(std::move(allowed)),
        localStop(lStop),
        externalStop(eStop) {}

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

    TTEntry* tt_probe(Key k) {
        TTBucket& b = tt[size_t(k) & TT_MASK];
        for (int i = 0; i < 4; ++i)
            if (b.e[i].key == k)
                return &b.e[i];
        return nullptr;
    }

    void tt_store(Key k, bool proven, int depth, Move bm) {
        if (proven && bm != Move::none())
            provenMoves[k] = bm;

        TTBucket& b   = tt[size_t(k) & TT_MASK];
        TTEntry*  rep = &b.e[0];
        for (int i = 0; i < 4; ++i)
        {
            if (b.e[i].key == k)
            {
                if (proven)
                    b.e[i].proven = 1;
                else if (!b.e[i].proven && depth > b.e[i].maxFailedDepth)
                    b.e[i].maxFailedDepth = int16_t(depth);
                if (bm != Move::none())
                    b.e[i].bestMove = bm.raw();
                return;
            }
            if (b.e[i].key == 0)
            {
                rep = &b.e[i];
                break;
            }
            if (rep->proven && !b.e[i].proven)
                rep = &b.e[i];
            else if (!rep->proven && !b.e[i].proven
                     && b.e[i].maxFailedDepth < rep->maxFailedDepth)
                rep = &b.e[i];
        }
        rep->key            = k;
        rep->proven         = proven ? 1 : 0;
        rep->maxFailedDepth = proven ? -1 : int16_t(depth);
        rep->bestMove       = bm != Move::none() ? bm.raw() : 0;
    }

    bool can_mate(Position& pos, bool isAttacker, int ply, int remPly) {
        if ((++nodes & 2047ULL) == 0)
        {
            if (nodes >= MAX_SOLVER_NODES || should_stop())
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
            if (te->proven)
                return true;
            if (te->maxFailedDepth >= remPly)
                return false;
            if (te->bestMove)
                ttMove = Move(te->bestMove);
        }

        if (!isAttacker)
        {
            MoveList<ALL> ml(pos);
            if (ml.size() == 0)
            {
                tt_store(k, true, 0, Move::none());
                return true;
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
                MoveList<ALL> ml(pos);
                for (const auto& m : ml)
                    if (pos.gives_check(m))
                        moves[mcnt++] = m;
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

    // Independent proof-tree verifier: confirms every legal defender evasion is
    // mated with zero repetitions and rule60 < 120 along all non-terminal plies.
    std::unordered_map<Key, std::vector<Move>> verifyMemo;

    bool verify_proof(Position& pos, bool isAttacker, int ply, std::vector<Move>& longestPV) {
        if (ply > MAX_VERIFY_PLY || should_stop())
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
    if (allowedRootMoves.empty() || rootPos.rule60_count() >= 110)
        return false;

    // Copy root position to avoid mutating caller's Position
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
                            const std::atomic<bool>& searchStop) {
    bool expected = false;
    if (!launched.compare_exchange_strong(expected, true, std::memory_order_acq_rel))
        return;

    localStop.store(false, std::memory_order_relaxed);
    resultReady.store(false, std::memory_order_relaxed);
    resultConsumed.store(false, std::memory_order_relaxed);
    externalStop = &searchStop;

    workerThread = std::thread(&CheckMateSolver::run, this, fen, allowedRootMoves);
}

void CheckMateSolver::stop_and_join() {
    localStop.store(true, std::memory_order_relaxed);
    if (workerThread.joinable())
        workerThread.join();
    launched.store(false, std::memory_order_relaxed);
    resultReady.store(false, std::memory_order_relaxed);
    resultConsumed.store(false, std::memory_order_relaxed);
    externalStop = nullptr;
    std::lock_guard<std::mutex> lk(resultMutex);
    verifiedPv.clear();
}

bool CheckMateSolver::poll_result(std::vector<Move>& outPv) {
    if (!resultReady.load(std::memory_order_acquire))
        return false;
    bool expected = false;
    if (!resultConsumed.compare_exchange_strong(expected, true, std::memory_order_acq_rel))
        return false;

    std::lock_guard<std::mutex> lk(resultMutex);
    if (verifiedPv.empty())
        return false;
    outPv = verifiedPv;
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
            // Defender-to-move position in check: every legal evasion must land
            // in the cached attacker proof tree.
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

void CheckMateSolver::run(std::string fen, std::vector<Move> allowedRootMoves) {
#ifdef _WIN32
    // Keep desktop/mouse/keyboard responsiveness strictly prioritized.
    SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_BELOW_NORMAL);
#endif

    auto     ctx = std::make_unique<SolverContext>(std::move(allowedRootMoves), &localStop, externalStop);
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
                verifiedPv = std::move(pv);
                if (!ctx->verifiedProofMoves.empty() && ctx->verifiedProofMoves.size() <= 65536)
                {
                    cachedProof = std::move(ctx->verifiedProofMoves);
                    hasCache.store(true, std::memory_order_release);
                }
                resultReady.store(true, std::memory_order_release);
                break;
            }
        }
    }
}

}  // namespace Stockfish
