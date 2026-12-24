/*
  Stockfish, a UCI chess playing engine derived from Glaurung 2.1
  Copyright (C) 2004-2026 The Stockfish developers (see AUTHORS file)

  Stockfish is free software: you can redistribute it and/or modify
  it under the terms of the GNU General Public License as published by
  the Free Software Foundation, either version 3 of the License, or
  (at your option) any later version.

  Stockfish is distributed in the hope that it will be useful,
  but WITHOUT ANY WARRANTY; without even the implied warranty of
  MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
  GNU General Public License for more details.

  You should have received a copy of the GNU General Public License
  along with this program.  If not, see <http://www.gnu.org/licenses/>.
*/

#ifndef SEARCH_H_INCLUDED
#define SEARCH_H_INCLUDED

#include <algorithm>
#include <array>
#include <atomic>
#include <cassert>
#include <functional>
#include <map>
#include <memory>
#include <string>
#include <string_view>
#include <vector>
#include <cstring>

#include "history.h"
#include "check_mate_solver.h"
#include "misc.h"
#include "nnue/nnue_accumulator.h"
#include "numa.h"
#include "position.h"
#include "score.h"
#include "timeman.h"
#include "types.h"

namespace Stockfish {

// Different node types, used as a template parameter
enum NodeType {
    NonPV,
    PV,
    Root
};

class TranspositionTable;
class ThreadPool;
class OptionsMap;

namespace Eval::NNUE {
class Network;
}

namespace Search {

// syzygy_extend_pv() may lead to PVs longer than MAX_PLY
struct RootPVMoves: public std::vector<Move> {
    RootPVMoves() { reserve(MAX_PLY); }
};

struct PVMoves {
    Move  moves[MAX_PLY + 1];
    usize length = 0;

    Move*       begin() { return moves; }
    const Move* begin() const { return moves; }
    Move*       end() { return moves + length; }
    const Move* end() const { return moves + length; }

    Move&       operator[](usize index) { return moves[index]; }
    const Move& operator[](usize index) const { return moves[index]; }

    bool  empty() const { return length == 0; }
    usize size() const { return length; }

    void clear() { length = 0; }

    void push_back(Move move) {
        assert(length < MAX_PLY + 1);
        moves[length++] = move;
    }

    void resize(usize newSize) {
        assert(newSize <= length);
        length = newSize;
    }

    void update(Move move, const PVMoves* childPv) {
        assert(childPv == nullptr || childPv->size() <= MAX_PLY);
        length = childPv ? childPv->length : 0;

        if (childPv)
            std::memcpy(moves + 1, childPv->moves, length * sizeof(Move));

        moves[0] = move;
        ++length;
    }

    PVMoves& operator=(const RootPVMoves& rhs) {
        length = std::min(rhs.size(), usize(MAX_PLY));
        std::memcpy(moves, rhs.data(), length * sizeof(Move));
        return *this;
    }
};

// Stack struct keeps track of the information we need to remember from nodes
// shallower and deeper in the tree during the search. Each search thread has
// its own array of Stack objects, indexed by the current ply.
struct Stack {
    PVMoves*                    pv;
    PieceToHistory*             continuationHistory;
    CorrectionHistory<PieceTo>* continuationCorrectionHistory;
    CaptureHistoryEntry*        captureEntry;
    int                         ply;
    Move                        currentMove;
    Move                        excludedMove;
    Value                       staticEval;
    int                         statScore;
    int                         moveCount;
    bool                        inCheck;
    bool                        ttPv;
    bool                        ttHit;
    bool                        followPV;
    uint8_t                     ccSacPly;
    int                         cutoffCnt;
    int                         reduction;
    int                         priorNMPFailHigh;
    Value                       evalRecord;
};


// RootMove struct is used for moves at the root of the tree. For each root move
// we store a score and a PV (really a refutation in the case of moves which
// fail low). Score is normally set at -VALUE_INFINITE for all non-pv moves.
struct RootMove {

    explicit RootMove(Move m) {
        pv.push_back(m);
        previousPV.push_back(m);
    }
    bool extract_ponder_from_tt(const TranspositionTable& tt, Position& pos);
    bool is_inexact() const { return inexactLower || inexactUpper; }
    bool is_exact_loss() const {
        return score != -VALUE_INFINITE && is_loss(score) && !is_inexact();
    }
    void unset_inexact() { inexactLower = inexactUpper = false; }
    bool operator==(const Move& m) const { return pv[0] == m; }
    // Sort in descending order
    bool operator<(const RootMove& m) const {
        return m.score != score ? m.score < score : m.previousScore < previousScore;
    }

    u64         effort           = 0;
    Value       score            = -VALUE_INFINITE;
    Value       previousScore    = -VALUE_INFINITE;
    Value       averageScore     = -VALUE_INFINITE;
    Value       meanSquaredScore = -VALUE_INFINITE * VALUE_INFINITE;
    Value       uciScore         = -VALUE_INFINITE;
    bool        inexactLower     = false;  // By default root scores are exact, unless flagged as a
    bool        inexactUpper     = false;  // one-sided bound here. See also `enum Bound` in types.h
    bool        previousScoreExact = false;
    int         selDepth           = 0;
    RootPVMoves pv, previousPV;
};

using RootMoves = std::vector<RootMove>;


// Skill structure is used to implement strength limit. If we have a UCI_Elo,
// we convert it to an appropriate skill level. The polynomial mapping comes from
// Stockfish (anchored there to CCRL 40/4); here it is rescaled to the
// [LowestElo, HighestElo] range of this engine and is a relative strength scale,
// not a calibrated Xiangqi rating.
// Attack Mode: how the engine converts its advantage.
//   BEST_MOVE   : normal search (no overhead at all).
//   BARE_KING   : once clearly winning, the evaluation seen by the search is
//                 dominated by the number of opponent pieces already captured,
//                 and a mate while the opponent still has pieces is worth less
//                 than capturing one more piece. The real mate score is only
//                 used against a bare king.
//   HUMAN_LIKE_BARE_KING : both of the above; the Human-like choice is made on
//                 the Bare King shaped scores.
//   HumanKiller (option only, no enum value): HUMAN_LIKE until a forced mate is
//                 found and intentionally missed once (choosing the first non-mate
//                 PV move with score >= KillerMinSafeCp), then BEST_MOVE (no PV6,
//                 full time-based Original / ImprovedMultiPV2 / ImprovedMultiPV3
//                 selection) until the next game.
//   FORCED_DRAW : keeps the score in the 0..DrawTargetCp (0..50 cp) band and
//                 never plays a move scored below 0 cp. When the best move is
//                 below 0 cp it switches to full BestMove search; otherwise if
//                 any searched root move reaches a 0 cp repetition draw it is
//                 played first; else when in 0..50 cp it plays a move in
//                 0..50 cp, and when above 50 cp it plays the non-negative move
//                 closest to 50 cp.
enum class AttackMode {
    BEST_MOVE,
    BARE_KING,
    HUMAN_LIKE,
    HUMAN_LIKE_BARE_KING,  // Bare King evaluation shaping + Human-like root choice
    FORCED_DRAW,
    IRON_PAWN              // Handicap iron center pawn (e3/e6): opponent may only capture with check
};

// Search Algorithm, chosen automatically by Engine::go() (no UCI option). Used
// when MultiPV is 1 and no Skill / Attack mode needs more lines; otherwise the
// plain search, "Original", is used.
//   IMPROVED_MULTIPV3: the main thread searches two extra root lines
//                 as in MultiPV 3, their depth capped at AltMaxDepthV3. Up to the
//                 cap the 2nd and 3rd best moves are examined with a full window
//                 instead of a reduced null window; beyond the cap the two lines
//                 take turns over the 2nd, 3rd, 4th, 5th ... root moves, one move
//                 each per iteration, at the capped depth, and pause once every
//                 root move has had its turn.
//   IMPROVED_MULTIPV2 : one extra line as in MultiPV 2, its depth capped at
//                 AltMaxDepthV2; beyond the cap it takes turns over the 3rd, 4th,
//                 5th ... root moves, one move per iteration, at the capped depth,
//                 and pauses once every root move has had its turn.
// The extra lines are not printed (GUIs and cloud front ends expect one line)
// and each is skipped while it is known to be more than AltWindowCp behind the
// main line or while the main line is already clearly winning. Promotion of an
// extra line happens through the normal principal variation search of the next
// iteration, which is the only sound judge between scores of different depths.
enum class SearchAlgorithm {
    ORIGINAL,
    IMPROVED_MULTIPV3,
    IMPROVED_MULTIPV2
};

struct LimitsType;

namespace Improved {
constexpr Depth AltMaxDepthV3  = 20;   // depth cap of the extra lines (Improved MultiPV 3)
constexpr Depth AltMaxDepthV2  = 20;   // depth cap of the extra line (Improved MultiPV 2)
constexpr int   AltWindowCp    = 150;  // second line skipped when this far behind (cp)
constexpr Depth AltRecheckEvery = 4;   // ... but re-checked at least every N plies
constexpr int   AltMaxAdvantageCp = 24000;  // no second line once the main line is this far ahead

constexpr usize MaxLines       = 3;    // main line + up to two extra lines
}

namespace Attack {
// Avoid_Repetition: value (for the side to move at ply 1) of a root move that
// repeats a position with no check / evasion in the cycle. Far above any
// evaluation or Bare King shaping, but below the mate range, so the root only
// plays such a move when every other move is mated.
constexpr Value AvoidRepetitionValue = 20000;
// Avoid_Repetition applies only while the best score is at least this (cp).
constexpr int AvoidRepetitionCp = 100;
// Avoid_Exchange: applies only while at least this far ahead (cp), matching
// Avoid_Repetition. Penalizes symmetric trading of major pieces (rook, knight,
// cannon) in internal Value units (~420 internal units ~= 100 cp in middlegame).
constexpr int   AvoidExchangeCp         = 100;
constexpr Value AvoidExchangeRook       = 480;  // ~115 cp per rook traded
constexpr Value AvoidExchangeMinor      = 280;  // ~67 cp per knight/cannon traded
constexpr Value AvoidExchangeMaxPenalty = 960;  // ~230 cp cap (safely below losing a piece)
// Avoid_Chasing: applies only while at least this far ahead (cp), matching
// Avoid_Exchange / Avoid_Repetition. Penalizes voluntary non-capture moves and
// lines that newly attack opponent major pieces (rook, knight, cannon).
constexpr int   AvoidChasingCp         = 100;
constexpr Value AvoidChasingRook       = 260;  // ~62 cp per rook chased
constexpr Value AvoidChasingMinor      = 180;  // ~43 cp per knight/cannon chased
constexpr Value AvoidChasingMaxPenalty = 480;  // ~115 cp per-move cap (safely below losing a piece)
// Which behaviours a mode switches on
constexpr bool bare_king(AttackMode m) {
    return m == AttackMode::BARE_KING || m == AttackMode::HUMAN_LIKE_BARE_KING;
}
constexpr bool human_like(AttackMode m) {
    return m == AttackMode::HUMAN_LIKE || m == AttackMode::HUMAN_LIKE_BARE_KING;
}

// Internal evaluation (side-to-move units) from which the Bare King shaping
// starts. 600 ~ cp 140 in the Elo score type, roughly 90% win probability.
constexpr Value Threshold = 600;
// Fixed value of each opponent piece already captured, on top of the (halved)
// NNUE evaluation.
constexpr Value PieceBonus = 500;
// A mate against a king that still has defenders is worth
// Threshold + PieceBonus * captured + EarlyMateBonus: one more capture (at least
// PieceBonus) is always preferred over it, while it still beats shuffling once
// the halved NNUE surplus over Threshold has fallen below this bonus.
constexpr Value EarlyMateBonus = 400;
// MultiPV lines examined by Forced Draw, and its upper target bound (cp).
constexpr usize DrawMultiPV  = 6;
constexpr int   DrawTargetCp = 50;

// Human-like: with the best move worth more than HumanMinAdvantage (normalised
// centipawns, Elo score type units) there is a 1 in HumanChance probability of
// playing, instead of the best move, the searched root move that is between
// HumanMinDrop and HumanMaxDrop centipawns worse, preferring the smallest drop.
constexpr usize HumanMultiPV      = 6;
constexpr int   HumanChance       = 5;
// Pity timer: after HumanChance - 1 eligible moves in a row without a worse
// move being played, the HumanChance-th eligible move skips the random roll
// and always plays one (e.g. HumanChance 5: 4 misses, the 5th is forced). When
// no move is HumanMinDrop..HumanMaxDrop worse (or on a recapture) it is
// postponed to the next eligible move, and so on until one fits.
constexpr int   HumanMinAdvantage = 150;
constexpr int   HumanMinDrop      = 50;
constexpr int   HumanMaxDrop      = 150;

// Avoid_Sixty_Move_Draw (see Engine::avoid_sixty_move_draw()): the root is first
// restricted to the captures, then to the offers, then all moves are searched. A
// tier is skipped once its best move is a forced loss or worse than
// -SixtyMaxDeficitCp normalised centipawns; a single candidate is searched to at
// least SixtyVerifyDepth before it is played.
constexpr int   SixtyMaxDeficitCp = 200;
constexpr Depth SixtyVerifyDepth  = 8;

// Draw play (Human-like, Human-like Bare King and Forced Draw): from game ply
// DrawPlayMinPly (move 30) on, with the best move worth 0..DrawPlayMaxCp
// normalised centipawns, the game is a draw anyway. A random searched root move
// that also keeps 0..DrawPlayMaxCp is then played, weighted towards moves that
// repeat a position (draw by repetition) and captures (exchanges), so that the
// draw is reached sooner and the play looks more human. A move scored below 0
// is never chosen.
constexpr int DrawPlayMinPly       = 60;
constexpr int DrawPlayMaxCp        = 50;
constexpr int DrawPlayRepeatWeight = 4;
constexpr int DrawPlayCaptureWeight = 2;

// Reads the "Attack Mode" combo option.
// HumanKiller / HumanSweeper: pure Human-like until a forced mate is
// intentionally missed once in this game (choosing the first non-mate PV
// candidate scoring >= KillerMinSafeCp), then full BestMove (HumanKiller) or
// full BareKing (HumanSweeper) — no PV6, time-based Original / ImprovedMultiPV2
// / ImprovedMultiPV3 — until the next game.
inline std::atomic<bool> killerFull{false};
constexpr int            KillerMinSafeCp = 150;  // minimum safe cp for intentional mate miss

AttackMode parse(const OptionsMap& options);
}

// Strength handicap. TianTian Skill Level, UCI_Elo (with UCI_LimitStrength)
// and Skill Level 0..19 (evenly 500..2850, see human_elo) use a human rating
// scale: the Chinese Xiangqi Association rating scale (rapid standard values
// 2550 GM, 2450 national master, 2350 CXA master, 2150 first class), with the
// TianTian Xiangqi ranks placed on it (see TianTian::Elo). On that scale the
// engine searches a limited number of nodes (so the strength does not depend on
// the hardware or the time control) and picks among the MultiPV lines with a
// probability falling with the score drop, the temperature rising as the rating
// falls. The lines are judged as a human sees them: only a few plies deep
// (deeper with the rating), so the errors are those of a human, a combination
// beyond the horizon is missed and a deeper loss is not seen; beginners also
// overlook captures and checks, mostly by cannons, knights and far rooks, like
// to capture and to give check, and relax when clearly ahead. A move that
// loses the exchange on its target square is played less and less often from
// TianTian Ama 3-1, never from Ama 5-1 up.
struct Skill {
    // Range of the human rating scale of UCI_Elo
    constexpr static int LowestElo  = 500;
    constexpr static int HighestElo = 2850;
    // Below this rating (TianTian Ama 5-1) a piece may be hung
    constexpr static int BlunderElo = 1450;

    Skill(int skill_level, int human_elo) :
        elo(human_elo),
        level(human_elo ? 0.0 : double(skill_level)) {}

    // Human rating from TianTian Skill Level, else UCI_Elo with UCI_LimitStrength,
    // else Skill Level 0..19, else 0 (full strength)
    static int human_elo(const OptionsMap& options);
    // Node budget per move of a human rating
    static u64 human_nodes(int elo);
    // MultiPV lines examined at a human rating
    static usize human_multipv(int elo) { return elo < 1300 ? 8 : elo < BlunderElo ? 7 : 5; }

    bool enabled() const { return elo || level < 20.0; }
    bool time_to_pick(Depth depth) const { return !elo && depth == 1 + int(level); }
    // Largest score drop from the best move a handicapped engine may play
    // (Skill Level: internal units, 2 pawns at level 0 down to about half a pawn
    // at level 19; human rating: normalised centipawns).
    int  max_drop() const;
    bool allowed(const Position& pos, const RootMoves& rootMoves, usize i) const;
    static bool recapture(const Position& pos, const RootMoves& rootMoves);
    Move pick_best(const Position& pos, const RootMoves& rootMoves, usize multiPV);

    int    elo;
    double level;
    Move   best = Move::none();
};

namespace TianTian {
// "TianTian Skill Level" combo values (None, then Pro3-3 down to Stu1-1) and
// their ratings on the human scale of Skill.
extern const char* const Names[45];
extern const int         Elo[45];
// Combo option string: "None var None var Pro3-3 ... var Stu1-1"
std::string combo();
}



// LimitsType struct stores information sent by the caller about the analysis required.
struct LimitsType {

    // Init explicitly due to broken value-initialization of non POD in MSVC
    LimitsType() {
        time[WHITE] = time[BLACK] = inc[WHITE] = inc[BLACK] = npmsec = movetime = TimePoint(0);
        movestogo = depth = mate = perft = infinite = 0;
        nodes                                       = 0;
        ponderMode = forceImproved = false;
        algo                       = SearchAlgorithm::IMPROVED_MULTIPV3;
        ponderAlgo                 = SearchAlgorithm::IMPROVED_MULTIPV3;
        algoReason                 = nullptr;
        egtbGen                    = 0;
        egtbUseDTC                 = false;
        engineMatch                = false;
    }

    bool use_time_management() const { return time[WHITE] || time[BLACK]; }

    std::vector<std::string> searchmoves;
    std::vector<std::string> banmoves;
    TimePoint                time[COLOR_NB], inc[COLOR_NB], npmsec, movetime, startTime;
    int                      movestogo, depth, mate, perft, infinite;
    u64                      nodes;
    bool                     ponderMode;
    bool                     forceImproved;  // bench: no info string Search Algorithm
    SearchAlgorithm          algo;           // chosen by Engine::go() for normal thinking
    SearchAlgorithm          ponderAlgo;     // chosen by Engine::go() while pondering
    const char*              algoReason;     // why (info string), nullptr in bench
    // Avoid_Sixty_Move_Draw: searchmoves holds its first tier (captures or offers);
    // sixtyOffers the offers to fall back to after the captures, then all moves.
    std::vector<std::string> sixtyOffers;
    bool                     sixtyGuard         = false;
    bool                     advantageDrawGuard = false;
    bool                     engineMatch        = false;  // true in detected engine match / league / Elo test
    // Cloud EGTB asynchronous query generation (0 = disabled for this search).
    u64                      egtbGen    = 0;
    bool                     egtbUseDTC = false;
    std::vector<std::string> egtbRuleBans;
};


// The UCI stores the uci options, thread pool, and transposition table.
// This struct is used to easily forward data to the Search::Worker class.
struct SharedState {
    SharedState(const OptionsMap&                                        optionsMap,
                ThreadPool&                                              threadPool,
                TranspositionTable&                                      transpositionTable,
                std::map<NumaIndex, SharedHistories>&                    sharedHists,
                const LazyNumaReplicatedSystemWide<Eval::NNUE::Network>& net) :
        options(optionsMap),
        threads(threadPool),
        tt(transpositionTable),
        sharedHistories(sharedHists),
        network(net) {}

    const OptionsMap&                                        options;
    ThreadPool&                                              threads;
    TranspositionTable&                                      tt;
    std::map<NumaIndex, SharedHistories>&                    sharedHistories;
    const LazyNumaReplicatedSystemWide<Eval::NNUE::Network>& network;
};

class Worker;

struct InfoShort {
    int   depth;
    Score score;
};

struct InfoFull: InfoShort {
    int              selDepth;
    usize            multiPV;
    std::string_view wdl;
    std::string_view bound;
    usize            timeMs;
    usize            nodes;
    usize            nps;
    usize            tbHits;
    std::string_view pv;
    int              hashfull;
    Value            value;  // internal score (side to move)
};

struct InfoIteration {
    int              depth;
    std::string_view currmove;
    usize            currmovenumber;
};

// SearchManager manages the search from the main thread. It is responsible for
// keeping track of the time, and storing data strictly related to the main thread.
class SearchManager {
   public:
    using UpdateShort    = std::function<void(const InfoShort&)>;
    using UpdateFull     = std::function<void(const InfoFull&)>;
    using UpdateIter     = std::function<void(const InfoIteration&)>;
    using UpdateBestmove = std::function<void(std::string_view, std::string_view)>;
    using UpdateStart    = std::function<void()>;

    struct UpdateContext {
        UpdateShort    onUpdateNoMoves;
        UpdateFull     onUpdateFull;
        UpdateIter     onIter;
        UpdateBestmove onBestmove;
        UpdateStart    onStart;
    };


    SearchManager(const UpdateContext& updateContext) :
        updates(updateContext) {}

    void check_time(Search::Worker& worker);
    void poll_cloud_egtb(Search::Worker& worker);
    void maybe_start_check_mate_solver(Search::Worker& worker, Depth depth);
    bool try_cached_check_mate(Search::Worker& worker);
    void store_check_mate_pv_to_tt(Search::Worker&          worker,
                                   const std::string&       fen,
                                   const std::vector<Move>& pv,
                                   bool                     isAttacker = true);
    bool apply_check_mate_pv(Search::Worker& worker,
                             const std::vector<Move>& pv,
                             bool isAttacker = true);
    bool poll_check_mate_solver(Search::Worker& worker);

    void output_pv(Search::Worker&           worker,
                   const ThreadPool&         threads,
                   const TranspositionTable& tt,
                   Depth                     depth);

    void clear();

    Stockfish::TimeManagement tm;
    double                    originalTimeAdjust;
    int                       callsCnt;
    std::atomic_bool          ponder;

    std::array<Value, 4> iterValue;
    double               previousTimeReduction;
    Value                bestPreviousScore;
    Value                bestPreviousAverageScore;
    bool                 stopOnPonderhit;

    // Human-like: eligible moves in a row on which no worse move was played
    int humanMissed = 0;
    // Human-like: plies to mate of the mating line played on the last move, 0 if none
    int humanMatePly = 0;

    // Cloud EGTB result received for the active search (main thread only).
    Move egtbMove   = Move::none();
    bool egtbLogged = false;

    // Analysis-only consecutive-check mate solver (main thread only).
    CheckMateSolver   checkMateSolver;
    bool              checkMateEvaluated  = false;
    bool              checkMateRootDone   = false;
    bool              checkMateFound      = false;
    bool              postSearchAdjusted  = false;
    int               guardDepthCap       = 0;
    int               analysisPvGuard     = 0;
    int               checkMateRelayCount = 0;
    std::vector<Key>  checkMateRelayTriedKeys;
    std::atomic<bool> checkMateReady{false};

    const UpdateContext& updates;
};

// Search::Worker is the class that does the actual search.
// It is instantiated once per thread, and it is responsible for keeping track
// of the search history, and storing data required for the search.
class Worker {
   public:
    Worker(
      SharedState&, std::unique_ptr<SearchManager>, usize, usize, usize, NumaReplicatedAccessToken);

    // Called at instantiation to initialize reductions tables.
    // Reset histories, usually before a new game.
    void clear();

    // Called when the program receives the UCI 'go' command.
    // It searches from the root position and outputs the "bestmove".
    void start_searching();

    bool is_mainthread() const { return threadIdx == 0; }

    void ensure_network_replicated();

    // Score of the best root move once the search is over (HumanKiller).
    Value best_root_score() const { return rootMoves.empty() ? VALUE_NONE : rootMoves[0].score; }

    // Public because they need to be updatable by the stats
    ButterflyHistory mainHistory;
    LowPlyHistory    lowPlyHistory;

    CapturePieceToHistory           captureHistory;
    CorrectionHistory<Continuation> continuationCorrectionHistory;

    TTMoveHistory    ttMoveHistory;
    SharedHistories& sharedHistory;
    ContinuationHistory (&continuationHistory)[2][2];

   private:
    bool iterative_deepening();

    void do_move(Position&  pos,
                 const Move move,
                 StateInfo& st,
                 const bool givesCheck,
                 const bool capture,
                 Stack&     ss);
    void do_null_move(Position& pos, StateInfo& st, Stack* const ss);
    void undo_move(Position& pos, const Move move);
    void undo_null_move(Position& pos);

    // This is the main search function, for both PV and non-PV nodes
    template<NodeType nodeType>
    Value
    search(Position& pos, Stack* ss, Value alpha, Value beta, Depth depth, const bool cutNode);

    // Quiescence search function, which is called by the main search
    template<NodeType nodeType>
    Value qsearch(Position& pos, Stack* ss, Value alpha, Value beta);

    int reduction(bool i, Depth d, int mn, int delta) const;

    // Pointer to the search manager, only allowed to be called by the main thread
    SearchManager* main_manager() const {
        assert(threadIdx == 0);
        assert(manager.get() != nullptr);
        return manager.get();
    }

    TimePoint elapsed() const;

    Value evaluate(const Position&);

    LimitsType limits;

    usize              pvIdx, pvLast;
    Value altScore[Improved::MaxLines]      = {};  // last exact score of each extra line
    Depth altScoreDepth[Improved::MaxLines] = {};  // ... and the iteration it was obtained in
    RelaxedAtomic<u64> nodes, bestMoveChanges;
    int                selDepth, nmpMinPly;

    Position  rootPos;
    StateInfo rootState;
    RootMoves rootMoves;
    Depth     rootDepth;
    int       sixtyTier    = 0;      // Avoid_Sixty_Move_Draw tier being searched
    bool      sixtyRestart = false;  // iterative_deepening() left to search the next tier
    Color     rootColor  = WHITE;
    AttackMode attackMode = AttackMode::BEST_MOVE;
    bool       avoidRepetition = false;
    bool       avoidRepetitionOpt = false;
    bool       avoidExchange = false;
    bool       avoidExchangeOpt = false;
    bool       avoidExchangeLockedOff = false;
    bool       avoidChasing = false;
    bool       avoidChasingOpt = false;
    bool       avoidChasingLockedOff = false;
    int        rootMajorOur = 0;
    int        rootMajorOpp = 0;
    bool       evalShaping = false;  // Bare King or Avoid_Exchange reshapes the evaluation

    // Bare King / Avoid_Exchange / Avoid_Chasing helpers.
    Value           attack_shape_eval(Value v, const Position& pos) const;
    Value           attack_shape_win(Value v, const Position& pos, int ply) const;
    static int      major_piece_weight(const Position& pos, Color c);
    static Bitboard major_attacked_bb(const Position& pos, Color c);
    Value           avoid_exchange_eval(Value v, const Position& pos) const;
    bool      seekMate     = false;
    bool      analysisMode = false;
    Value     rootDelta;

    PVMoves lastIterationIdxPV;

    usize                     threadIdx, numaThreadIdx, numaTotal;
    NumaReplicatedAccessToken numaAccessToken;

    // Reductions lookup table initialized at startup
    std::array<int, MAX_PLY + 10> reductions;  // [depth or moveNumber]

    // The main thread has a SearchManager, the others have a nullptr
    std::unique_ptr<SearchManager> manager;

    const OptionsMap&                                        options;
    ThreadPool&                                              threads;
    TranspositionTable&                                      tt;
    const LazyNumaReplicatedSystemWide<Eval::NNUE::Network>& network;

    // Used by NNUE
    Eval::NNUE::AccumulatorStack  accumulatorStack;
    Eval::NNUE::AccumulatorCaches refreshTable;

    friend class Stockfish::ThreadPool;
    friend class SearchManager;
};

struct ConthistBonus {
    int index;
    int weight;
};


}  // namespace Search

}  // namespace Stockfish

#endif  // #ifndef SEARCH_H_INCLUDED
