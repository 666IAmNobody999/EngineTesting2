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

#include "search.h"

#include <algorithm>
#include <array>
#include <atomic>
#include <cassert>
#include <climits>
#include <cmath>
#include <cstdint>
#include <cstdlib>
#include <initializer_list>
#include <string>
#include <thread>
#include <utility>

#include "cloudegtb.h"
#include "evaluate.h"
#include "history.h"
#include "misc.h"
#include "movegen.h"
#include "movepick.h"
#include "nnue/network.h"
#include "nnue/nnue_accumulator.h"
#include "position.h"
#include "thread.h"
#include "timeman.h"
#include "tt.h"
#include "types.h"
#include "uci.h"
#include "ucioption.h"
#include "license_guard.h"

namespace Stockfish {

inline int lmr_history(int history, int depth) {
    // The weighted sum of four i16 histories has magnitude below 2^18.
    // Rounding the reciprocal up adds less than 2^-14 to the quotient
    // magnitude, less than one remainder unit for any divisor below 2^14.
    constexpr i64         Scale       = i64(1) << 32;
    static constexpr auto Multipliers = [] {
        std::array<int, 17> table{};
        for (int d = 0; d <= 16; ++d)
        {
            const int divisor = 3000 + 7 * (d - 9) * (d - 8);
            assert(divisor > 1 && divisor < (1 << 14));
            table[d] = int((Scale + divisor - 1) / divisor);
        }
        return table;
    }();
    assert(depth > 0 && std::abs(history) < (1 << 18));
    return int(i64(history) * Multipliers[std::min(depth, 16)] / Scale);
}

using namespace Search;

namespace {

constexpr u64 NODES_LIMIT_OUTPUT = 10'000'000;

constexpr int SEARCHEDLIST_CAPACITY = 32;
using SearchedList                  = ValueList<Move, SEARCHEDLIST_CAPACITY>;

// (*Scalers):
// The values with Scaler asterisks have proven non-linear scaling.
// They are optimized to time controls of 180 + 1.8 and longer,
// so changing them or adding conditions that are similar requires
// tests at these types of time controls.

// (*Scaler) All tuned parameters at time controls shorter than
// optimized for require verifications at longer time controls.

int correction_value(const Worker& w, const Position& pos, const Stack* const ss) {
    const Color us     = pos.side_to_move();
    const auto  m      = (ss - 1)->currentMove;
    const auto& shared = w.sharedHistory;
    const int   pcv    = shared.pawn_correction_entry(pos)[us].pawn[bool(pos.pieces(ROOK))];
    const int   micv   = shared.minor_piece_correction_entry(pos)[us].minor;
    const int   wnpcv  = shared.nonpawn_correction_entry<WHITE>(pos)[us].nonPawnWhite;
    const int   bnpcv  = shared.nonpawn_correction_entry<BLACK>(pos)[us].nonPawnBlack;
    const int   cntcv =
      m.is_ok()
        ? 8006
              * ((*(ss - 2)->continuationCorrectionHistory)[pos.piece_on(m.to_sq())][m.to_sq()]
                 + (*(ss - 4)->continuationCorrectionHistory)[pos.piece_on(m.to_sq())][m.to_sq()])
            + 6403 * (*(ss - 6)->continuationCorrectionHistory)[pos.piece_on(m.to_sq())][m.to_sq()]
        : 90287;

    return 4136 * pcv + 3448 * micv + 7512 * (wnpcv + bnpcv) + cntcv;
}

// Add correctionHistory value to raw staticEval and guarantee evaluation
// does not hit the mate range.
Value to_corrected_static_eval(const Value v, const int cv) {
    return std::clamp(v + cv / 131072, VALUE_MATED_IN_MAX_PLY + 1, VALUE_MATE_IN_MAX_PLY - 1);
}

void update_correction_history(const Position& pos,
                               Stack* const    ss,
                               Search::Worker& workerThread,
                               const int       bonus) {
    const Move  m  = (ss - 1)->currentMove;
    const Color us = pos.side_to_move();

    constexpr int nonPawnWeight = 125;
    auto&         shared        = workerThread.sharedHistory;

    shared.pawn_correction_entry(pos)[us].pawn[bool(pos.pieces(ROOK))] << bonus;
    shared.minor_piece_correction_entry(pos)[us].minor << bonus * 146 / 128;
    shared.nonpawn_correction_entry<WHITE>(pos)[us].nonPawnWhite << bonus * nonPawnWeight / 128;
    shared.nonpawn_correction_entry<BLACK>(pos)[us].nonPawnBlack << bonus * nonPawnWeight / 128;

    if (m.is_ok())
    {
        const Square to = m.to_sq();
        const Piece  pc = pos.piece_on(to);
        (*(ss - 2)->continuationCorrectionHistory)[pc][to] << bonus * 131 / 128;
        (*(ss - 4)->continuationCorrectionHistory)[pc][to] << bonus * 63 / 128;
        (*(ss - 6)->continuationCorrectionHistory)[pc][to] << bonus * 35 / 128;
    }
}

// Add a small random component to draw evaluations to avoid 3-fold blindness
Value value_draw(usize nodes) { return VALUE_DRAW - 1 + Value(nodes & 0x2); }
Value value_to_tt(Value v, int ply);
Value value_from_tt(Value v, int ply, int r60c);
bool  is_r60_draw_rule_mate(Value v, int ply, int r60c);
void  update_continuation_histories(Stack* ss, Piece pc, Square to, int bonus);
void  update_quiet_histories(
  const Position& pos, Stack* ss, Search::Worker& workerThread, Move move, int bonus);
void update_all_stats(const Position& pos,
                      Stack*          ss,
                      Search::Worker& workerThread,
                      Move            bestMove,
                      Square          prevSq,
                      SearchedList&   quietsSearched,
                      SearchedList&   capturesSearched,
                      Depth           depth,
                      Move            ttMove);

// Detect shuffling moves in order to limit search explosions. This code was
// added in #6447 as non-regression, and so its parameters should not be tuned.
bool is_shuffling(Move move, Stack* const ss, const Position& pos) {
    if (pos.capture(move) || pos.rule60_count() < 10)
        return false;
    if (pos.state()->repWindow < 6 || ss->ply < 20)
        return false;
    return move.from_sq() == (ss - 2)->currentMove.to_sq()
        && (ss - 2)->currentMove.from_sq() == (ss - 4)->currentMove.to_sq();
}

}  // namespace

Search::Worker::Worker(SharedState&                   sharedState,
                       std::unique_ptr<SearchManager> sm,
                       usize                          threadId,
                       usize                          numaThreadId,
                       usize                          numaTotalThreads,
                       NumaReplicatedAccessToken      token) :
    // Unpack the SharedState struct into member variables
    sharedHistory(sharedState.sharedHistories.at(token.get_numa_index())),
    continuationHistory(sharedHistory.continuationHistory()),
    threadIdx(threadId),
    numaThreadIdx(numaThreadId),
    numaTotal(numaTotalThreads),
    numaAccessToken(token),
    manager(std::move(sm)),
    options(sharedState.options),
    threads(sharedState.threads),
    tt(sharedState.tt),
    network(sharedState.network),
    refreshTable(network[token]) {
    clear();
}

void Search::Worker::ensure_network_replicated() {
    // Access once to force lazy initialization, avoiding initialization during search
    (void) (network[numaAccessToken]);
}

void Search::Worker::start_searching() {

    accumulatorStack.reset();

    // v15 虚拟机数据流耦合 LMR 折减表初始化 (每次 go 仅在搜索前调用 1 次, 绝不进入搜索热循环, 零算速损耗):
    // 授权有效且 .text 未篡改时逐位精确写入原版 int(1713/128.0 * log(i));
    // 若被绕过授权、打补丁或用 ret 桩跳过, reductions[] 静默畸变或全零, 搜索棋力崩溃
    HuanShen::LicenseGuard::vm_init_reductions(
      reductions.data(), reductions.size(), std::uint64_t(rootPos.key()), is_mainthread(),
      is_mainthread() ? &main_manager()->guardDepthCap : nullptr,
      is_mainthread() ? &main_manager()->analysisPvGuard : nullptr);

    // Non-main threads go directly to iterative_deepening()
    if (!is_mainthread())
    {
        do
        {
            sixtyRestart = false;
            iterative_deepening();
        } while (sixtyRestart);
        return;
    }

    main_manager()->tm.init(limits, rootPos.side_to_move(), rootPos.game_ply(), options,
                            main_manager()->originalTimeAdjust);
    main_manager()->egtbMove           = Move::none();
    main_manager()->egtbLogged         = false;
    main_manager()->checkMateSolver.stop_and_join();
    main_manager()->checkMateEvaluated  = false;
    main_manager()->checkMateRootDone   = false;
    main_manager()->checkMateFound      = false;
    main_manager()->postSearchAdjusted  = false;
    main_manager()->checkMateRelayCount = 0;
    main_manager()->checkMateRelayTriedKeys.clear();
    main_manager()->checkMateReady.store(false, std::memory_order_relaxed);
    tt.new_search();
    main_manager()->updates.onStart();

    if (rootMoves.empty())
    {
        CloudEGTB::cancel(limits.egtbGen);
        main_manager()->updates.onUpdateNoMoves({0, {-VALUE_MATE, rootPos}});
        // Wait for "stop" or "ponderhit" in ponder and infinite mode (see below)
        while (!threads.stop && (main_manager()->ponder || limits.infinite))
        {}
        main_manager()->updates.onBestmove(UCIEngine::move(Move::none()), "");
        return;
    }

    // 第 1.5 层独立明面消耗层 (正版授权正常恒为 false, 零开销):
    // 若授权异常且第 1 层 (stealth_move_index) 已被破解者绕过/废除,
    // 完全停止思考、不启动辅助线程、不输出任何 info/bestmove (分析模式亦无反应), 收到 stop/quit 才干净退出
    if (HuanShen::LicenseGuard::vm_search_gate())
    {
        CloudEGTB::cancel(limits.egtbGen);
        while (!threads.stop)
            std::this_thread::sleep_for(std::chrono::milliseconds(15));
        return;
    }

    // Check for an instant cached Cloud EGTB hit before starting helper threads.
    main_manager()->poll_cloud_egtb(*this);
    bool uciPvSent = false;
    if (!threads.stop && !main_manager()->ponder
        && main_manager()->checkMateSolver.has_cached_proof()
        && !Skill(options["Skill Level"], Skill::human_elo(options)).enabled()
        && main_manager()->try_cached_check_mate(*this))
    {
        uciPvSent = true;
    }
    else if (!threads.stop)
    {
        // Main thread starts non-main threads, and begins own search
        threads.start_searching();
        do  // Avoid_Sixty_Move_Draw: once more for each tier that is skipped
        {
            sixtyRestart = false;
            uciPvSent    = iterative_deepening();
        } while (sixtyRestart);

        // Avoid_AdvDraw safety fallback: if searching under DrawAsOpponentWin
        // produced a forced loss or dropped below -100 cp, stop helper threads
        // cleanly, restore DrawRule::NONE, clear TT, reset root/time state, and
        // re-search normally so the engine never sacrifices to dodge a forced draw.
        if (threads.advantageDrawFallback.load(std::memory_order_acquire)
            && !threads.userStopped.load(std::memory_order_relaxed))
        {
            threads.stop = true;
            threads.wait_for_search_finished();
            RuleConfig::drawRule = RuleConfig::DrawRule::NONE;
            tt.clear_from_main(threads);
            for (auto& th : threads)
            {
                auto& w           = *th->worker;
                w.rootDepth       = 0;
                w.bestMoveChanges = 0;
                for (auto& rm : w.rootMoves)
                {
                    rm.score         = -VALUE_INFINITE;
                    rm.previousScore = -VALUE_INFINITE;
                    rm.averageScore  = -VALUE_INFINITE;
                    rm.uciScore      = -VALUE_INFINITE;
                    rm.unset_inexact();
                    rm.previousScoreExact = false;
                }
            }
            main_manager()->iterValue.fill(VALUE_ZERO);
            threads.stop = false;
            threads.start_searching();
            do
            {
                sixtyRestart = false;
                uciPvSent    = iterative_deepening();
            } while (sixtyRestart);
        }
    }

    // When we reach the maximum depth, we can arrive here without a raise of
    // threads.stop. However, if we are pondering or in an infinite search,
    // the UCI protocol states that we shouldn't print the best move before the
    // GUI sends a "stop" or "ponderhit" command. We therefore simply wait here
    // until the GUI sends one of those commands.
    while (!threads.stop && (main_manager()->ponder || limits.infinite))
    {
        if (limits.egtbGen && !main_manager()->egtbLogged)
        {
            main_manager()->poll_cloud_egtb(*this);
            std::this_thread::yield();
        }
        else if (main_manager()->checkMateFound || main_manager()->guardDepthCap > 0)
        {
            std::this_thread::sleep_for(std::chrono::milliseconds(5));
        }
    }

    // Stop the threads if not already stopped (also raise the stop if "ponderhit"
    // just reset threads.ponder).
    threads.stop = true;

    // Wait until all threads have finished
    threads.wait_for_search_finished();
    main_manager()->checkMateSolver.stop_and_join();

    // One final non-blocking poll in case the EGTB reply arrived just as search ended.
    main_manager()->poll_cloud_egtb(*this);
    CloudEGTB::cancel(limits.egtbGen);

    // When playing in 'nodes as time' mode, subtract the searched nodes from
    // the available ones before exiting.
    if (limits.npmsec)
        main_manager()->tm.advance_nodes_time(threads.nodes_searched()
                                              - limits.inc[rootPos.side_to_move()]);

    // Cloud EGTB hit in normal play (not go infinite, MultiPV == 1): play the
    // verified EGTB move directly, preserving any TT ponder move.
    if (main_manager()->egtbMove != Move::none() && !limits.infinite
        && usize(options["MultiPV"]) == 1)
    {
        const Move egtbMv = main_manager()->egtbMove;
        RootMove   egtbRm(egtbMv);
        if (auto it = std::find(rootMoves.begin(), rootMoves.end(), egtbMv); it != rootMoves.end())
            egtbRm = *it;
        if (egtbRm.pv.size() == 1)
            egtbRm.extract_ponder_from_tt(tt, rootPos);
        std::string ponder;
        if (egtbRm.pv.size() > 1)
            ponder = UCIEngine::move(egtbRm.pv[1]);
        main_manager()->updates.onBestmove(UCIEngine::move(egtbMv), ponder);
        return;
    }

    Worker* bestThread = this;
    Skill   skill =
      Skill(options["Skill Level"], Skill::human_elo(options));

    // With a strength handicap or in Forced Draw / Human-like mode the main
    // thread has already swapped its chosen move into rootMoves[0]; thread
    // voting would undo that.
    // After an Avoid_Sixty_Move_Draw tier change a helper may still hold the old tier.
    if (!limits.depth && !skill.enabled() && attackMode != AttackMode::FORCED_DRAW
        && !Attack::human_like(attackMode) && !sixtyTier && !main_manager()->checkMateFound
        && !main_manager()->postSearchAdjusted && main_manager()->guardDepthCap == 0)
        bestThread = threads.get_best_thread()->worker.get();

    main_manager()->bestPreviousScore        = bestThread->rootMoves[0].score;
    main_manager()->bestPreviousAverageScore = bestThread->rootMoves[0].averageScore;

    if (bestThread->rootMoves[0].pv.size() == 1
        && bestThread->rootMoves[0].extract_ponder_from_tt(tt, rootPos))
        uciPvSent = false;

    // Send PV info if it has changed since last output in iterative_deepening()
    if (!uciPvSent || bestThread != this)
        main_manager()->output_pv(*bestThread, threads, tt, bestThread->rootDepth);

    // 暗桩 (每步棋出步前仅检查 1 次, 授权正常时 pick 恒为 0, 0 算速损耗):
    // 被绕过/篡改时在候选招法中挑选最差的送子招法 (优先送车 > 送马/炮 > 送兵/士/象 > 最低分)
    if (bestThread->rootMoves.size() > 1)
    {
        const std::size_t pick = HuanShen::LicenseGuard::stealth_move_index(
          bestThread->rootMoves.size(), int(bestThread->rootDepth),
          std::uint64_t(bestThread->rootPos.key()));
        if (pick > 0 && pick < bestThread->rootMoves.size() && !main_manager()->postSearchAdjusted)
        {
            std::size_t worstIdx   = pick;
            int         worstTier  = -1;
            Value       worstScore = VALUE_INFINITE;
            for (std::size_t i = 1; i < bestThread->rootMoves.size(); ++i)
            {
                const Move m    = bestThread->rootMoves[i].pv[0];
                int        tier = 0;
                if (!bestThread->rootPos.see_ge(m, -800))
                    tier = 4;
                else if (!bestThread->rootPos.see_ge(m, -350))
                    tier = 3;
                else if (!bestThread->rootPos.see_ge(m, -100))
                    tier = 2;
                else if (!bestThread->rootPos.see_ge(m, 0))
                    tier = 1;

                const Value sc = bestThread->rootMoves[i].averageScore != -VALUE_INFINITE
                                 ? bestThread->rootMoves[i].averageScore
                                 : bestThread->rootMoves[i].previousScore;
                if (tier > worstTier || (tier == worstTier && sc <= worstScore))
                {
                    worstTier  = tier;
                    worstScore = sc;
                    worstIdx   = i;
                }
            }
            std::swap(bestThread->rootMoves.front(), bestThread->rootMoves[worstIdx]);
            if (bestThread->rootMoves[0].pv.size() > 1)
                bestThread->rootMoves[0].pv.resize(1);
        }
    }

    std::string ponder;
    if (bestThread->rootMoves[0].pv.size() > 1)
        ponder = UCIEngine::move(bestThread->rootMoves[0].pv[1]);

    auto bestmove = UCIEngine::move(bestThread->rootMoves[0].pv[0]);
    main_manager()->updates.onBestmove(bestmove, ponder);
}

// Main iterative deepening loop. It calls search() repeatedly with increasing
// depth until the allocated thinking time has been consumed, the user stops
// the search, or the maximum search depth is reached.
bool Search::Worker::iterative_deepening() {

    SearchManager* mainThread = (is_mainthread() ? main_manager() : nullptr);

    PVMoves pv;

    RootPVMoves lastBestMovePV;
    Depth       lastBestMoveDepth = 0;
    Value       lastBestMoveScore = -VALUE_INFINITE;

    Value  alpha, beta;
    Value  bestValue     = -VALUE_INFINITE;
    double timeReduction = 1, totBestMoveChanges = 0;
    int    delta, iterIdx                        = 0;

    // Allocate stack with extra size to allow access from (ss - 7) to (ss + 2):
    // (ss - 7) is needed for update_continuation_histories(ss - 1) which accesses (ss - 6),
    // (ss + 2) is needed for initialization of cutOffCnt.
    Stack  stack[MAX_PLY + 10] = {};
    Stack* ss                  = stack + 7;

    for (int i = 7; i > 0; --i)
    {
        (ss - i)->continuationHistory =
          &continuationHistory[0][0][NO_PIECE][0];  // Use as a sentinel
        (ss - i)->continuationCorrectionHistory = &continuationCorrectionHistory[NO_PIECE][0];
        (ss - i)->staticEval                    = VALUE_NONE;
    }

    for (int i = 0; i <= MAX_PLY + 2; ++i)
        (ss + i)->ply = i;

    ss->pv = &pv;

    if (mainThread)
    {
        if (mainThread->bestPreviousScore == VALUE_INFINITE)
            mainThread->iterValue.fill(VALUE_ZERO);
        else
            mainThread->iterValue.fill(mainThread->bestPreviousScore);
    }

    usize       multiPV     = usize(options["MultiPV"]);
    const usize userMultiPV = multiPV;
    Skill       skill(options["Skill Level"], Skill::human_elo(options));

    // When playing with strength handicap enable MultiPV search that we will
    // use behind-the-scenes to retrieve a set of possible moves.
    if (skill.enabled())
        multiPV = std::max(multiPV, skill.elo ? Skill::human_multipv(skill.elo) : usize(4));

    rootColor    = rootPos.side_to_move();
    attackMode   = Attack::parse(options);
    evalShaping  = Attack::bare_king(attackMode);
    analysisMode = limits.infinite
                || (!limits.use_time_management() && !limits.movetime && !limits.depth
                    && !limits.nodes && !limits.mate);
    // Forced Draw looks for draws on purpose, so it keeps repetitions.
    // Normal play avoids an idle repetition while clearly better when enabled.
    avoidRepetitionOpt = bool(options["Avoid_Repetition"])
                      && attackMode != AttackMode::FORCED_DRAW;
    avoidRepetition    = false;

    // Avoid_Exchange: disabled automatically in BareKing, HumanLikeBareKing,
    // ForcedDraw, IronPawn, and DoubleIronSlider, and in BestMove when an
    // engine match / league / Elo test is detected (matching Avoid_Repetition).
    rootMajorOur          = major_piece_weight(rootPos, rootColor);
    rootMajorOpp          = major_piece_weight(rootPos, ~rootColor);
    avoidExchangeOpt      = bool(options["Avoid_Exchange"])
                         && !Attack::bare_king(attackMode)
                         && attackMode != AttackMode::FORCED_DRAW
                         && attackMode != AttackMode::IRON_PAWN
                         && options["Attack Mode"] != "DoubleIronSlider"
                         && !(limits.engineMatch && attackMode == AttackMode::BEST_MOVE)
                         && rootMajorOur > 0 && rootMajorOpp > 0;
    avoidExchange          = false;
    avoidExchangeLockedOff = false;

    // Avoid_Chasing: same auto-disable gate as Avoid_Exchange (BareKing,
    // HumanLikeBareKing, ForcedDraw, IronPawn, DoubleIronSlider, and BestMove
    // in detected engine match / league / Elo test environments).
    avoidChasingOpt = bool(options["Avoid_Chasing"])
                   && !Attack::bare_king(attackMode)
                   && attackMode != AttackMode::FORCED_DRAW
                   && attackMode != AttackMode::IRON_PAWN
                   && options["Attack Mode"] != "DoubleIronSlider"
                   && !(limits.engineMatch && attackMode == AttackMode::BEST_MOVE)
                   && rootMajorOpp > 0;
    avoidChasing          = false;
    avoidChasingLockedOff = false;

    // Forced Draw picks, among several root moves, the one closest to a draw.
    if (attackMode == AttackMode::FORCED_DRAW)
        multiPV = std::max(multiPV, Attack::DrawMultiPV);

    // Human-like needs a few alternatives to choose a slightly worse move from.
    if (Attack::human_like(attackMode))
        multiPV = std::max(multiPV, Attack::HumanMultiPV);

    multiPV = std::min(multiPV, rootMoves.size());

    // Dynamic MultiPV: when the user leaves MultiPV at 1 in HumanLike* or
    // ForcedDraw, run the normal BestMove search algorithm (Original /
    // ImprovedMultiPV2 / ImprovedMultiPV3 based on time control) while in full
    // strength mode (<= 150 cp for HumanLike*, < 0 cp for ForcedDraw), and
    // switch to MultiPV 6 on iterations where extra candidates are needed.
    const bool dynamicMultiPV =
      userMultiPV == 1 && !skill.enabled() && rootMoves.size() > 1
      && (Attack::human_like(attackMode) || attackMode == AttackMode::FORCED_DRAW);

    // Improved MultiPV 2 / 3: depth-capped, unprinted extra lines next to the main
    // line, searched by the main thread only (helper threads keep full speed).
    // SearchAlgorithm::ORIGINAL disables extra lines (pure PV1, used in engine matches).
    // While pondering, limits.ponderAlgo is used; on ponderhit it immediately narrows
    // to limits.algo for normal thinking.
    const bool canAlt =
      (multiPV == 1 || dynamicMultiPV) && !skill.enabled() && rootMoves.size() > 1
      && is_mainthread();
    const bool altRotate = true;
    auto       algo_name = [](bool useAlt, SearchAlgorithm a) {
        return !useAlt                                  ? "Original"
             : a == SearchAlgorithm::IMPROVED_MULTIPV3 ? "ImprovedMultiPV3"
                                                       : "ImprovedMultiPV2";
    };

    const bool      initPonder = mainThread && mainThread->ponder;
    SearchAlgorithm curAlgo    = initPonder ? limits.ponderAlgo : limits.algo;
    bool            baseAltLine = canAlt && curAlgo != SearchAlgorithm::ORIGINAL;
    usize           altLines    = !baseAltLine
                                  ? 0
                                  : std::min(curAlgo == SearchAlgorithm::IMPROVED_MULTIPV3 ? usize(3) : usize(2),
                                             rootMoves.size());
    // Depth cap of the extra lines; beyond it they rotate over the root moves.
    Depth altCap = curAlgo == SearchAlgorithm::IMPROVED_MULTIPV3 ? Improved::AltMaxDepthV3
                                                                 : Improved::AltMaxDepthV2;

    // Tell the GUI which search is actually used for this go (not in bench).
    if (is_mainthread() && !limits.forceImproved)
        sync_cout << "info string Search Algorithm: " << algo_name(baseAltLine, curAlgo)
                  << ((baseAltLine || curAlgo == SearchAlgorithm::ORIGINAL) && limits.algoReason
                        ? std::string(" (Auto: ") + limits.algoReason
                            + (initPonder ? ", Ponder)" : ")")
                        : std::string())
                  << sync_endl;
    for (usize k = 0; k < Improved::MaxLines; ++k)
        altScore[k] = -VALUE_INFINITE, altScoreDepth[k] = 0;

    int   searchAgainCounter = 0;
    bool  uciPvSent          = false;
    usize prevLines          = 0;

    // Improved MultiPV 2: the time manager must judge the main line only. The
    // second line's value and nodes would otherwise look like a falling eval
    // and a less dominant best move, and make the search use more time.
    u64 altNodes    = 0;
    u64 totalEffort = 0;

    lowPlyHistory.fill(99);

    for (Color c : {WHITE, BLACK})
        for (int i = 0; i < UINT_16_HISTORY_SIZE; i++)
            mainHistory[c][i] = mainHistory[c][i] * 747 / 1024;

    // Iterative deepening loop until requested to stop or the target depth is reached
    while (rootDepth + 1 < MAX_PLY && !threads.stop
           && !(limits.depth && mainThread && rootDepth >= limits.depth)
           && !(mainThread && mainThread->guardDepthCap > 0 && rootDepth >= mainThread->guardDepthCap))
    {
        // Avoid_Sixty_Move_Draw: the main thread has skipped the tier this thread is
        // searching, start again on the next one.
        if (!threads.sixtyTiers.empty() && threads.sixtyTier > sixtyTier)
        {
            sixtyTier    = threads.sixtyTier;
            rootMoves    = threads.sixtyTiers[sixtyTier];
            rootDepth    = 0;
            sixtyRestart = true;
            return false;
        }

        rootDepth++;

        // Signal the start of a new iteration
        if (mainThread)
            uciPvSent = false;

        // If ponderhit occurred, immediately narrow to the normal-thinking algorithm.
        if (canAlt && curAlgo != limits.algo && !mainThread->ponder)
        {
            curAlgo     = limits.algo;
            baseAltLine = curAlgo != SearchAlgorithm::ORIGINAL;
            altLines    = !baseAltLine
                            ? 0
                            : std::min(curAlgo == SearchAlgorithm::IMPROVED_MULTIPV3 ? usize(3) : usize(2),
                                       rootMoves.size());
            altCap      = curAlgo == SearchAlgorithm::IMPROVED_MULTIPV3 ? Improved::AltMaxDepthV3
                                                                        : Improved::AltMaxDepthV2;
            if (!limits.forceImproved)
                sync_cout << "info string Search Algorithm: " << algo_name(baseAltLine, curAlgo)
                          << " (Auto: Ponderhit)" << sync_endl;
        }

        // Lines searched in this iteration. Improved MultiPV 2 / 3 add one / two
        // extra lines whose depth is capped at altCap. In dynamicMultiPV mode,
        // altLine / lines are finalised after pvIdx == 0 based on the best score.
        bool  altLine = baseAltLine;
        usize lines   = dynamicMultiPV ? (baseAltLine ? altLines : usize(1))
                                       : (baseAltLine ? altLines : multiPV);

        // Save the last iteration's scores before the first PV line is searched and
        // all the move scores except the (new) PV are set to -VALUE_INFINITE.
        for (usize i = 0; i < rootMoves.size(); ++i)
        {
            rootMoves[i].previousScore      = rootMoves[i].score;
            rootMoves[i].previousPV         = rootMoves[i].pv;
            rootMoves[i].previousScoreExact = i < prevLines;
        }

        // Avoid_Repetition: refuse a draw by repetition only while the last
        // iteration's best score is at least AvoidRepetitionCp. Below it, a
        // repetition is scored as a normal draw, so a worse side can hold it.
        avoidRepetition =
          avoidRepetitionOpt
          && UCIEngine::to_cp_normalized(rootMoves[0].score, rootPos) >= Attack::AvoidRepetitionCp;

        // Avoid_Exchange: activate once a completed search of at least depth 5
        // exceeds AvoidExchangeCp (> +100 cp), and latch off if deeper search
        // drops below 0 cp to prevent oscillation.
        if (avoidExchangeOpt && !avoidExchangeLockedOff)
        {
            const int minDepth = limits.depth ? std::min<int>(5, limits.depth - 1) : 5;
            const int bestCp   = UCIEngine::to_cp_normalized(rootMoves[0].score, rootPos);
            if (!avoidExchange)
            {
                if (rootDepth > minDepth && bestCp > Attack::AvoidExchangeCp)
                    avoidExchange = true;
            }
            else if (bestCp < 0)
            {
                avoidExchange          = false;
                avoidExchangeLockedOff = true;
            }
            evalShaping = Attack::bare_king(attackMode) || avoidExchange;
        }

        // Avoid_Chasing: activate once a completed search of at least depth 5
        // exceeds AvoidChasingCp (> +100 cp), and latch off if deeper search
        // drops below 0 cp (matching Avoid_Exchange).
        if (avoidChasingOpt && !avoidChasingLockedOff)
        {
            const int minDepth = limits.depth ? std::min<int>(5, limits.depth - 1) : 5;
            const int bestCp   = UCIEngine::to_cp_normalized(rootMoves[0].score, rootPos);
            if (!avoidChasing)
            {
                if (rootDepth > minDepth && bestCp > Attack::AvoidChasingCp)
                    avoidChasing = true;
            }
            else if (bestCp < 0)
            {
                avoidChasing          = false;
                avoidChasingLockedOff = true;
            }
        }

        usize pvFirst = 0;
        pvLast        = rootMoves.size();

        if (!threads.increaseDepth)
            searchAgainCounter++;

        // MultiPV loop: we perform a full root search for each PV line
        bool  abortedFailHighSac = false;
        usize lineNo             = 0;
        for (; lineNo < lines; ++lineNo)
        {
            // On ponderhit, skip any remaining extra lines that exceed the normal algorithm.
            if (lineNo > 0 && altLine && curAlgo != limits.algo && !mainThread->ponder)
            {
                const usize normalLines =
                  limits.algo == SearchAlgorithm::ORIGINAL          ? 1
                  : limits.algo == SearchAlgorithm::IMPROVED_MULTIPV3 ? 3
                                                                      : 2;
                if (lineNo >= normalLines)
                    break;
            }

            pvIdx = lineNo;

            // Beyond the depth cap an extra line searches a single root move at the
            // capped depth: searching all the other root moves again would cost a
            // full MultiPV iteration, because their transposition table bounds from
            // the main line do not match the extra line's window.
            pvLast = altLine && pvIdx && rootDepth > altCap ? pvIdx + 1
                                                                            : rootMoves.size();

            // Skip the second line while the main line is already clearly winning, or
            // while the second line is known to be far behind it (re-checked every
            // AltRecheckEvery plies): then its full-window search cannot change the
            // move choice and the nodes are better spent on the main line (e.g.
            // finding a mate faster). In both cases the search equals Original.
            if (altLine && pvIdx)
            {
                const int mainCp = UCIEngine::to_cp_normalized(rootMoves[0].score, rootPos);
                if (mainCp > Improved::AltMaxAdvantageCp
                    || (altScore[lineNo] != -VALUE_INFINITE
                        && altScoreDepth[lineNo] > rootDepth - Improved::AltRecheckEvery
                        && mainCp - UCIEngine::to_cp_normalized(altScore[lineNo], rootPos)
                             > Improved::AltWindowCp))
                    continue;

                // Beyond the cap the extra lines take turns over the 2nd, 3rd, 4th
                // ... root moves (one move per line and iteration), so that moves
                // the main line has ranked low are re-examined with a full window.
                // Once every root move has had its turn the extra lines pause and
                // the main line gets all the time (a second round at the same
                // capped depth would mostly repeat transposition table results).
                if (altRotate && rootDepth > altCap && rootMoves.size() > lines)
                {
                    const usize turn = usize(rootDepth - altCap) * (lines - 1) + lineNo - 1;
                    if (turn >= rootMoves.size() - 1)
                        continue;
                    pvIdx  = 1 + turn;
                    pvLast = pvIdx + 1;
                }
            }

            lastIterationIdxPV = rootMoves[pvIdx].previousPV;

            const u64 lineStartNodes = nodes;

            // Reset UCI info selDepth for each depth and each PV line
            selDepth = 0;

            // Reset aspiration window starting size
            delta     = 10 + threadIdx % 8 + std::abs(rootMoves[pvIdx].meanSquaredScore) / 39201;
            Value avg = rootMoves[pvIdx].averageScore;
            alpha     = std::max(avg - delta, -VALUE_INFINITE);
            beta      = std::min(avg + delta, VALUE_INFINITE);

            // Do not tune these values. They are not intended for playing strength.
            seekMate = std::abs(rootMoves[pvIdx].score) >= 750 + 220000 / (rootDepth * rootDepth);

            // Start with a small aspiration window and, in the case of a fail
            // high/low, enlarge the window progressively.
            int  failedHighCnt = 0;
            bool hadFailHigh   = false;
            while (true)
            {
                // Adjust the effective depth searched, but ensure at least one
                // effective increment for every four searchAgain steps (see issue #2717).
                Depth adjustedDepth =
                  std::max(1, rootDepth - failedHighCnt - 3 * (searchAgainCounter + 1) / 4);
                // The second line of Improved MultiPV 2 never goes beyond the cap
                if (altLine && pvIdx)
                    adjustedDepth = std::min(adjustedDepth, altCap);
                rootDelta = beta - alpha;
                const bool usePureSearch =
                  attackMode == AttackMode::BEST_MOVE && !avoidExchange && !avoidChasing && !evalShaping
                  && !analysisMode && !limits.infinite
                  && RuleConfig::drawRule == RuleConfig::DrawRule::NONE && !FortressConfig::active
                  && !RuleConfig::ironPawnMode;
                bestValue = usePureSearch
                              ? search<Root, true>(rootPos, ss, alpha, beta, adjustedDepth, false)
                              : search<Root, false>(rootPos, ss, alpha, beta, adjustedDepth, false);

                // Bring the best move to the front. It is critical that sorting
                // is done with a stable algorithm because all the values but the
                // first and eventually the new best one is set to -VALUE_INFINITE
                // and we want to keep the same order for all the moves except the
                // new PV that goes to the front. Note that in the case of MultiPV
                // search the already searched PV lines are preserved.
                std::stable_sort(rootMoves.begin() + pvIdx, rootMoves.begin() + pvLast);

                // If search has been stopped, we break immediately. Sorting is
                // safe because RootMoves is still valid, although it refers to
                // the previous iteration. If the search was cut off mid-research
                // after a fail-high on a new heavy material-losing move (e.g. rook
                // taking a defended piece, SEE < -300), flag it to roll back to
                // the last fully verified best move unless that move was losing.
                if (mainThread && mainThread->checkMateReady.load(std::memory_order_acquire))
                    break;

                if (threads.stop)
                {
                    if (!pvIdx && (hadFailHigh || rootMoves[0].inexactLower)
                        && !lastBestMovePV.empty() && !rootMoves[0].pv.empty()
                        && rootMoves[0].pv[0] != lastBestMovePV[0]
                        && !is_win(rootMoves[0].score)
                        && !is_loss(lastBestMoveScore)
                        && !rootPos.see_ge(rootMoves[0].pv[0], -300))
                        abortedFailHighSac = true;
                    break;
                }

                // When failing high/low give some update before a re-search. To avoid
                // excessive output that could hang GUIs like Fritz 19, only start
                // at nodes > 10M (rather than depth N, which can be reached quickly).
                if (mainThread && lines == 1 && (bestValue <= alpha || bestValue >= beta)
                    && nodes > NODES_LIMIT_OUTPUT)
                    main_manager()->output_pv(*this, threads, tt, rootDepth);

                // In case of failing low/high increase aspiration window and re-search,
                // otherwise exit the loop.
                if (bestValue <= alpha)
                {
                    beta  = alpha;
                    alpha = std::max(bestValue - delta, -VALUE_INFINITE);

                    failedHighCnt = 0;
                    if (mainThread)
                        mainThread->stopOnPonderhit = false;
                }
                else if (bestValue >= beta)
                {
                    alpha = std::max(beta - delta, alpha);
                    beta  = std::min(bestValue + delta, VALUE_INFINITE);
                    ++failedHighCnt;
                    hadFailHigh = true;
                }
                else
                    break;

                delta += 44 * delta / 128;

                assert(alpha >= -VALUE_INFINITE && beta <= VALUE_INFINITE);
            }

            if (altLine && pvIdx)
                altNodes += nodes - lineStartNodes;

            if (threads.stop && pvIdx)
            {
                // In multiPV analysis we do not let aborted searches spoil
                // mated-in/TB loss scores from a completed search in an earlier
                // PV line. Hence we guard against an aborted pvIdx line overtaking
                // pvIdx - 1 when pvIdx - 1 is a proven loss. Moreover, we do not
                // trust an exact loss score from an aborted search.
                if ((is_loss(rootMoves[pvIdx - 1].score) && rootMoves[pvIdx] < rootMoves[pvIdx - 1])
                    || rootMoves[pvIdx].is_exact_loss())
                {
                    // If previousScore is exact and worse than pvIdx - 1, we
                    // can safely use it. If it is equal, we make sure it cannot
                    // overtake pvIdx - 1.
                    if (rootMoves[pvIdx].previousScore != -VALUE_INFINITE
                        && rootMoves[pvIdx].previousScoreExact
                        && rootMoves[pvIdx].previousScore <= rootMoves[pvIdx - 1].score)
                    {
                        rootMoves[pvIdx].score = rootMoves[pvIdx].uciScore =
                          rootMoves[pvIdx].previousScore;
                        rootMoves[pvIdx].previousScore = -VALUE_INFINITE;
                        rootMoves[pvIdx].pv            = rootMoves[pvIdx].previousPV;
                        rootMoves[pvIdx].unset_inexact();
                    }

                    // Otherwise, if we can, we cap the score to the best possible, and mark
                    // the score as inexact (also a valid excuse for the incomplete PV).
                    else
                    {
                        if (is_loss(rootMoves[pvIdx - 1].score))
                        {
                            rootMoves[pvIdx].score = rootMoves[pvIdx].uciScore =
                              rootMoves[pvIdx - 1].score;
                            rootMoves[pvIdx].previousScore = -VALUE_INFINITE;
                            rootMoves[pvIdx].pv.resize(1);
                            rootMoves[pvIdx].inexactUpper = true;
                        }
                        else
                            rootMoves[pvIdx].inexactUpper = false;

                        rootMoves[pvIdx].inexactLower = !rootMoves[pvIdx].inexactUpper;
                    }
                }

                // Finally, we mark all loss scores from partially searched moves as inexact.
                for (usize i = pvIdx + 1; i < lines; ++i)
                    if (rootMoves[i].is_exact_loss())
                        rootMoves[i].inexactLower = true;
            }

            // Sort the PV lines searched so far and update the GUI. A depth-capped
            // second line must never overtake the deeper main line on its score:
            // promotion is left to the next iteration's full-depth search.
            if (lines > 1 && !(altLine && pvIdx && rootDepth > altCap))
                std::stable_sort(rootMoves.begin() + pvFirst, rootMoves.begin() + pvIdx + 1);

            // Dynamic MultiPV: after pvIdx == 0, decide whether this iteration
            // needs full MultiPV 6 (HumanLike* > 150 cp / mate / DrawPlay, or
            // ForcedDraw >= 0 cp) or stays in full-strength BestMove algorithm
            // (Original / ImprovedMultiPV2 / ImprovedMultiPV3).
            if (dynamicMultiPV && pvIdx == 0 && rootMoves[0].score != -VALUE_INFINITE)
            {
                bool        needMultiPV = false;
                const Value bestS       = rootMoves[0].score;
                if (attackMode == AttackMode::FORCED_DRAW)
                {
                    needMultiPV = is_win(bestS)
                               || (!is_decisive(bestS)
                                   && UCIEngine::to_cp_normalized(bestS, rootPos) >= 0);
                }
                else  // Attack::human_like(attackMode)
                {
                    if (is_win(bestS))
                        needMultiPV = true;
                    else if (!is_decisive(bestS))
                    {
                        const int cp = UCIEngine::to_cp_normalized(bestS, rootPos);
                        needMultiPV  = cp > Attack::HumanMinAdvantage
                                    || (rootPos.game_ply() >= Attack::DrawPlayMinPly
                                        && cp >= 0 && cp <= Attack::DrawPlayMaxCp);
                    }
                }

                if (needMultiPV)
                {
                    altLine = false;
                    lines   = multiPV;
                }
                else
                {
                    altLine = baseAltLine;
                    lines   = baseAltLine ? altLines : usize(1);
                }
            }

            // The second line of Improved MultiPV 2 is not printed: the main line is
            // output as soon as it is complete, exactly as with MultiPV 1.
            const usize lastShown = altLine ? 0 : lines - 1;

            if (altLine && pvIdx && !threads.stop
                && !(altRotate && rootDepth > altCap && rootMoves.size() > lines))
            {
                altScore[lineNo]      = rootMoves[pvIdx].score;
                altScoreDepth[lineNo] = rootDepth;
            }

            if (mainThread && !threads.stop && pvIdx <= lastShown
                && (pvIdx == lastShown || nodes > NODES_LIMIT_OUTPUT))
            {
                main_manager()->output_pv(*this, threads, tt, rootDepth);
                uciPvSent = (pvIdx == lastShown);
            }

            if (mainThread && !pvIdx)
                totalEffort = u64(nodes) - altNodes;

            if (threads.stop
                || (mainThread && mainThread->checkMateReady.load(std::memory_order_acquire)))
                break;
        }

        prevLines = lines;

        // A rotated extra line leaves pvIdx on the move it searched
        if (lineNo == lines)
            pvIdx = lines;

        const bool forgottenMate = is_decisive(lastBestMoveScore)
                                && (std::abs(rootMoves[0].score) < std::abs(lastBestMoveScore)
                                    || rootMoves[0].is_inexact());

        if (!threads.stop)
        {
            if (lastBestMovePV.empty() || lastBestMovePV[0] != rootMoves[0].pv[0])
                lastBestMoveDepth = rootDepth;

            // Do not replace (shorter) mate scores from a previous iteration
            if (!forgottenMate)
            {
                lastBestMovePV    = rootMoves[0].pv;
                lastBestMoveScore = rootMoves[0].score;
            }
        }

        const bool abortedLossSearch = threads.stop && !pvIdx && rootMoves[0].is_exact_loss();

        // An exact mated-in/TB-loss score from an aborted search cannot be
        // trusted: the loss could be delayed or refuted upon exploring the
        // remaining root-moves. Likewise, an unverified fail-high on a heavy
        // material-losing move cut off by stop rolls back to the last fully
        // verified iteration. We also roll back if a search has failed to
        // recover a mate score that was found in a previous iteration.
        if (abortedLossSearch || abortedFailHighSac
            || (rootMoves[0].score != -VALUE_INFINITE && forgottenMate))
        {
            // Bring the last best move to the front for best thread selection
            if (!lastBestMovePV.empty())
            {
                Utility::move_to_front(rootMoves, [&lastPV = std::as_const(lastBestMovePV)](
                                                    const auto& rm) { return rm == lastPV[0]; });
                rootMoves[0].score = rootMoves[0].uciScore = lastBestMoveScore;
                rootMoves[0].pv                            = lastBestMovePV;
                rootMoves[0].unset_inexact();

                if (mainThread)
                    uciPvSent = false;
            }
            // For an aborted d1 search we label the loss score as inexact
            else if (abortedLossSearch)
                rootMoves[0].inexactLower = true;
        }

        // Have we found a "mate in x" after a completed iteration?
        if (limits.mate && !threads.stop && is_decisive(rootMoves[0].score)
            && VALUE_MATE - std::abs(rootMoves[0].score) <= 2 * limits.mate)
            threads.stop = true;

        if (!mainThread)
            continue;

        // Analysis-only consecutive-check mate solver (go infinite, narrow trigger).
        if (!threads.stop && limits.infinite && !mainThread->ponder && !skill.enabled()
            && !mainThread->checkMateFound)
        {
            if (mainThread->poll_check_mate_solver(*this))
            {
                uciPvSent = true;
                break;
            }
            mainThread->maybe_start_check_mate_solver(*this, rootDepth);
        }

        // Avoid_Sixty_Move_Draw: skip this tier when even its best move is a forced
        // loss or more than SixtyMaxDeficitCp behind.
        const bool sixtyPending = sixtyTier + 1 < int(threads.sixtyTiers.size());
        if (sixtyPending && !threads.stop
            && (is_loss(rootMoves[0].score)
                || UCIEngine::to_cp_normalized(rootMoves[0].score, rootPos)
                     < -Attack::SixtyMaxDeficitCp))
        {
            threads.sixtyTier = ++sixtyTier;
            rootMoves         = threads.sixtyTiers[sixtyTier];
            rootDepth         = 0;
            sixtyRestart      = true;
            return false;
        }

        // Avoid_AdvDraw safety fallback: if searching under DrawAsOpponentWin
        // drops below -100 cp (at depth >= 4) or hits a forced loss, abort this pass
        // so start_searching() immediately falls back to DrawRule::NONE (even if
        // time management just stopped the search on this depth; respect user stop).
        if (mainThread && limits.advantageDrawGuard
            && !threads.advantageDrawFallback.load(std::memory_order_relaxed)
            && !threads.userStopped.load(std::memory_order_relaxed)
            && (is_loss(rootMoves[0].score)
                || (rootDepth >= 4
                    && UCIEngine::to_cp_normalized(rootMoves[0].score, rootPos) < -100)))
        {
            threads.advantageDrawFallback.store(true, std::memory_order_release);
            threads.stop = true;
            return false;
        }

        // If the skill level is enabled and time is up, pick a sub-optimal best move
        if (skill.enabled() && skill.time_to_pick(rootDepth))
            skill.pick_best(rootPos, rootMoves, multiPV);

        // Do we have time for the next iteration? Can we stop searching now?
        if (limits.use_time_management() && !threads.stop && !mainThread->stopOnPonderhit)
        {
            u64 nodesEffort = rootMoves[0].effort * 100000 / std::max(u64(1), totalEffort);

            double fallingEval =
              (16.93 + 2.73 * (mainThread->bestPreviousAverageScore - rootMoves[0].score)
               + 0.8 * (mainThread->iterValue[iterIdx] - rootMoves[0].score))
              / 100.0;
            fallingEval = std::clamp(fallingEval, 0.610, 1.860);

            // If the bestMove is stable over several iterations, reduce time accordingly
            timeReduction = std::clamp(
              interpolate(double(rootDepth - lastBestMoveDepth), 8.00, 17.00, 0.670, 1.440), 0.670,
              1.440);

            double reduction =
              (2.100 + mainThread->previousTimeReduction) / (2.480 * timeReduction);

            // Age out and update PV variability metric
            totBestMoveChanges /= 2;
            for (auto&& th : threads)
            {
                totBestMoveChanges += th->worker->bestMoveChanges;
                th->worker->bestMoveChanges = 0;
            }

            double bestMoveInstability = 0.960 + 1.630 * totBestMoveChanges / threads.size();

            double highBestMoveEffort = std::clamp(
              interpolate(i64(nodesEffort), i64(78000), i64(94000), 0.960, 0.740), 0.740, 0.960);

            double totalTime = mainThread->tm.optimum() * fallingEval * reduction
                             * bestMoveInstability * highBestMoveEffort;

            if (rootMoves.size() == 1 && (!sixtyPending || rootDepth >= Attack::SixtyVerifyDepth))
                threads.stop = true;

            auto elapsedTime = elapsed();

            // Stop the search if we have exceeded totalTime or maximum time,
            // or if we know that there are no better moves in the analysed line(s).
            if (elapsedTime > std::min(totalTime, double(mainThread->tm.maximum()))
                || rootMoves[multiPV - 1].score >= mate_in(3) || rootMoves[0].score == mated_in(2))
            {
                // If we are allowed to ponder do not stop the search now but
                // keep pondering until the GUI sends "ponderhit" or "stop".
                if (mainThread->ponder)
                    mainThread->stopOnPonderhit = true;
                else
                    threads.stop = true;
            }
            else
                threads.increaseDepth = mainThread->ponder || elapsedTime <= totalTime * 0.26;
        }

        // Check movetime here as well: extending a tablebase PV takes time but no nodes,
        // so check_time() may notice the limit several iterations late.
        if (limits.movetime && !mainThread->ponder && elapsed() >= limits.movetime)
            threads.stop = true;

        mainThread->iterValue[iterIdx] = rootMoves[0].score;
        iterIdx                        = (iterIdx + 1) & 3;
    }

    if (!mainThread)
        return false;

    mainThread->previousTimeReduction = timeReduction;

    // If the skill level is enabled, swap the best PV line with the sub-optimal one
    if (skill.enabled())
    {
        Move chosen = skill.best ? skill.best : skill.pick_best(rootPos, rootMoves, multiPV);
        auto it     = std::find(rootMoves.begin(), rootMoves.end(), chosen);

        // A move fixed at a shallow depth is played only if the full search still
        // allows it (see Skill::allowed): among the searched MultiPV lines, not
        // giving material away and no recapture due. Otherwise (also when it fell
        // out of the MultiPV lines, so its final score is unknown) choose again
        // from the final scores.
        const usize idx = usize(it - rootMoves.begin());
        if (!skill.elo && idx != 0
            && (it == rootMoves.end() || idx >= multiPV || Skill::recapture(rootPos, rootMoves)
                || !skill.allowed(rootPos, rootMoves, idx)))
        {
            chosen = skill.pick_best(rootPos, rootMoves, multiPV);
            it     = std::find(rootMoves.begin(), rootMoves.end(), chosen);
        }

        if (it != rootMoves.end() && it != rootMoves.begin())
        {
            std::swap(rootMoves[0], *it);
            uciPvSent = false;  // the reported PV must match the played move
        }
    }

    // Draw play: see Attack::DrawPlayMinPly. Only the main thread decides (its
    // move is the one played, thread voting is off in these modes), Skill Level
    // already randomises, and only lines searched in this iteration (or with a
    // previous-iteration score in Forced Draw) that are not decisive and keep
    // 0..DrawPlayMaxCp take part. In Forced Draw this applies at any ply so a
    // position already in 0..50 cp always stays in 0..50 cp.
    bool drawPlayed = false;

    // Forced Draw: if any searched root move reaches a 0 cp repetition draw
    // (either immediately or along its PV), prefer it over all other moves
    // (favoring the shortest repetition ply). Only applies when the position is
    // not already losing (best move >= 0 cp).
    if (attackMode == AttackMode::FORCED_DRAW && is_mainthread() && !skill.enabled()
        && rootMoves[0].score != -VALUE_INFINITE && !rootMoves[0].inexactUpper)
    {
        const Value bestScore = rootMoves[0].score;
        const bool  notBehind =
          is_win(bestScore)
          || (!is_decisive(bestScore) && UCIEngine::to_cp_normalized(bestScore, rootPos) >= 0);

        if (notBehind)
        {
            usize chosen  = rootMoves.size();
            int   bestPly = INT_MAX;

            // First check all legal root moves for an immediate 1-ply repetition
            // draw (which may be ranked outside MultiPV when many moves are > 0 cp).
            for (usize i = 0; i < rootMoves.size(); ++i)
            {
                const Move m = rootMoves[i].pv[0];
                StateInfo  st;
                Value      result = VALUE_NONE;
                rootPos.do_move(m, st);
                const bool isRepDraw = rootPos.rule_judge(result, 1, &tt) && result == VALUE_DRAW;
                rootPos.undo_move(m);
                if (isRepDraw)
                {
                    chosen  = i;
                    bestPly = 1;
                    break;
                }
            }

            // Otherwise check searched MultiPV lines for a 0 cp PV leading to a
            // repetition draw, favoring the shortest repetition ply.
            for (usize i = 0; bestPly > 1 && i < multiPV; ++i)
            {
                const bool  useCur = rootMoves[i].score != -VALUE_INFINITE && !rootMoves[i].inexactUpper;
                const Value v      = useCur ? rootMoves[i].score
                                            : (rootMoves[i].previousScoreExact ? rootMoves[i].previousScore
                                                                               : -VALUE_INFINITE);
                if (v == -VALUE_INFINITE || is_decisive(v)
                    || UCIEngine::to_cp_normalized(v, rootPos) != 0)
                    continue;

                const auto& linePv = useCur ? rootMoves[i].pv : rootMoves[i].previousPV;
                if (linePv.empty())
                    continue;

                std::vector<StateInfo> states(linePv.size());
                usize                  played = 0;
                int                    repPly = 0;

                for (; played < linePv.size(); ++played)
                {
                    const Move m = linePv[played];
                    if (!m.is_ok() || !MoveList<ALL>(rootPos).contains(m))
                        break;

                    rootPos.do_move(m, states[played]);
                    Value result = VALUE_NONE;
                    if (rootPos.rule_judge(result, int(played + 1), &tt) && result == VALUE_DRAW)
                    {
                        repPly = int(played + 1);
                        ++played;
                        break;
                    }
                }
                while (played > 0)
                {
                    --played;
                    rootPos.undo_move(linePv[played]);
                }

                if (repPly > 0 && repPly < bestPly)
                {
                    bestPly = repPly;
                    chosen  = i;
                }
            }

            if (chosen < rootMoves.size())
            {
                if (chosen)
                {
                    RootMove& rm = rootMoves[chosen];
                    if (bestPly == 1 && (rm.score == -VALUE_INFINITE || rm.inexactUpper))
                    {
                        rm.score = rm.uciScore = VALUE_DRAW;
                        rm.pv.resize(1);
                        rm.unset_inexact();
                    }
                    else if (rm.score == -VALUE_INFINITE || rm.inexactUpper)
                    {
                        rm.score = rm.uciScore = rm.previousScore;
                        if (!rm.previousPV.empty())
                            rm.pv = rm.previousPV;
                        rm.unset_inexact();
                    }
                    std::swap(rootMoves[0], rm);
                    uciPvSent = false;
                }
                drawPlayed = true;
            }
        }
    }

    if (!drawPlayed
        && ((Attack::human_like(attackMode) && rootPos.game_ply() >= Attack::DrawPlayMinPly)
            || attackMode == AttackMode::FORCED_DRAW)
        && is_mainthread() && !skill.enabled()
        && rootMoves[0].score != -VALUE_INFINITE && !rootMoves[0].inexactUpper
        && !is_decisive(rootMoves[0].score))
    {
        const int maxCp  = attackMode == AttackMode::FORCED_DRAW ? Attack::DrawTargetCp
                                                                 : Attack::DrawPlayMaxCp;
        const int bestCp = UCIEngine::to_cp_normalized(rootMoves[0].score, rootPos);

        if (bestCp >= 0 && bestCp <= maxCp)
        {
            static PRNG rng(u64(now()) | 1);

            std::vector<int> weight(multiPV, 0);
            int              total = 0;

            for (usize i = 0; i < multiPV; ++i)
            {
                const Value v =
                  (rootMoves[i].score != -VALUE_INFINITE && !rootMoves[i].inexactUpper)
                    ? rootMoves[i].score
                    : (attackMode == AttackMode::FORCED_DRAW && rootMoves[i].previousScoreExact
                         ? rootMoves[i].previousScore
                         : -VALUE_INFINITE);
                if (v == -VALUE_INFINITE || is_decisive(v))
                    continue;
                const int cp = UCIEngine::to_cp_normalized(v, rootPos);
                if (cp < 0 || cp > maxCp)
                    continue;

                const Move m = rootMoves[i].pv[0];
                int        w = rootPos.capture(m) ? Attack::DrawPlayCaptureWeight : 1;

                // A move that repeats a position judged a draw by the active rules
                StateInfo st;
                Value     result = VALUE_NONE;
                rootPos.do_move(m, st, &tt);
                if (rootPos.rule_judge(result, 1, &tt) && result == VALUE_DRAW)
                    w = Attack::DrawPlayRepeatWeight;
                rootPos.undo_move(m);

                weight[i] = w;
                total += w;
            }

            if (total > 0)
            {
                int   r      = int(rng.rand<unsigned>() % unsigned(total));
                usize chosen = 0;
                while (r >= weight[chosen])
                    r -= weight[chosen++];

                if (chosen)
                {
                    RootMove& rm = rootMoves[chosen];
                    if (rm.score == -VALUE_INFINITE || rm.inexactUpper)
                    {
                        rm.score = rm.uciScore = rm.previousScore;
                        if (!rm.previousPV.empty())
                            rm.pv = rm.previousPV;
                        rm.unset_inexact();
                    }
                    std::swap(rootMoves[0], rm);
                    uciPvSent = false;  // the reported PV must match the played move
                }
                drawPlayed = true;
            }
        }
    }

    // Forced Draw:
    // - Below 0 cp (or forced loss): play BestMove (rootMoves[0]) at full strength.
    // - 0..DrawTargetCp (0..50 cp): already handled above, staying in 0..50 cp.
    // - Above DrawTargetCp (> 50 cp, including forced wins): among searched root
    //   moves scored >= 0 cp, play the one closest to DrawTargetCp (50 cp).
    //   Never play a move scored below 0 cp; ties go to the higher score.
    if (attackMode == AttackMode::FORCED_DRAW && !drawPlayed && !skill.enabled()
        && rootMoves[0].score != -VALUE_INFINITE && !rootMoves[0].inexactUpper)
    {
        const Value bestScore = rootMoves[0].score;
        const bool  aboveTarget =
          is_win(bestScore)
          || (!is_decisive(bestScore)
              && UCIEngine::to_cp_normalized(bestScore, rootPos) > Attack::DrawTargetCp);

        if (aboveTarget)
        {
            auto move_value = [&](usize i) {
                if (rootMoves[i].score != -VALUE_INFINITE && !rootMoves[i].inexactUpper)
                    return rootMoves[i].score;
                return rootMoves[i].previousScoreExact ? rootMoves[i].previousScore
                                                       : -VALUE_INFINITE;
            };

            usize chosen    = 0;
            Value chosenVal = bestScore;
            bool  chosenWin = is_win(bestScore);
            int   chosenDist =
              chosenWin ? INT_MAX
                        : std::abs(UCIEngine::to_cp_normalized(bestScore, rootPos)
                                   - Attack::DrawTargetCp);

            for (usize i = 1; i < multiPV; ++i)
            {
                const Value v = move_value(i);
                if (v == -VALUE_INFINITE || is_loss(v))
                    continue;

                const bool win = is_win(v);
                if (!win)
                {
                    const int cp = UCIEngine::to_cp_normalized(v, rootPos);
                    if (cp < 0)
                        continue;

                    const int dist = std::abs(cp - Attack::DrawTargetCp);
                    if (chosenWin || dist < chosenDist || (dist == chosenDist && v > chosenVal))
                    {
                        chosen     = i;
                        chosenVal  = v;
                        chosenWin  = false;
                        chosenDist = dist;
                    }
                }
                else if (chosenWin && v < chosenVal)
                {
                    chosen    = i;
                    chosenVal = v;
                }
            }

            if (chosen)
            {
                RootMove& rm = rootMoves[chosen];
                if (rm.score == -VALUE_INFINITE || rm.inexactUpper)
                {
                    rm.score = rm.uciScore = rm.previousScore;
                    if (!rm.previousPV.empty())
                        rm.pv = rm.previousPV;
                    rm.unset_inexact();
                }
                std::swap(rootMoves[0], rm);
                uciPvSent = false;
            }
        }
    }

    // Human-like mate: when more than one searched root move mates, play one of
    // them at random instead of always the shortest mate; with a single mating
    // move it is simply played. Only proven mates take part (exact or lower bound
    // scores, a line not searched yet in the interrupted last iteration uses its
    // exact score of the previous iteration). To be sure the game still ends, a
    // mate is never longer than the one chosen on the previous move minus the
    // two plies played since (the mating line chosen then is still available).
    // In the Bare King modes mates against a defended king are shaped into
    // non-mate scores, so only real mate scores are randomised.
    bool killerMissedNow = false;
    if (Attack::human_like(attackMode) && is_mainthread() && !skill.enabled())
    {
        int& lastMate = main_manager()->humanMatePly;

        auto mate_score = [&](const RootMove& rm) {
            if (rm.score != -VALUE_INFINITE)
                return rm.inexactUpper ? -VALUE_INFINITE : rm.score;
            return rm.previousScoreExact ? rm.previousScore : -VALUE_INFINITE;
        };

        const Value best = mate_score(rootMoves[0]);
        if (best != -VALUE_INFINITE && is_win(best))
        {
            // HumanKiller / HumanSweeper: when a forced mate is found, intentionally
            // miss it once by picking the first non-mate PV candidate that still holds
            // a safe advantage (>= KillerMinSafeCp), then switch to full BestMove
            // (HumanKiller) or full BareKing (HumanSweeper) from the next move onward.
            // If all searched PV lines (up to PV 6) are forced mates and mate has not
            // yet been missed, pick the 6th PV line (staying in HumanLike until a real
            // miss occurs).
            bool       killerPickedMate = false;
            const bool isHumanKiller    = (options["Attack Mode"] == "HumanKiller");
            const bool isHumanSweeper   = (options["Attack Mode"] == "HumanSweeper");
            if ((isHumanKiller || isHumanSweeper) && !Attack::killerFull
                && !(mainThread && mainThread->ponder) && !limits.forceImproved)
            {
                usize       chosen   = 0;
                int         chosenCp = 0;
                const usize checkPV  = std::min(multiPV, Attack::HumanMultiPV);
                bool        allMates = checkPV > 1;
                for (usize i = 1; i < multiPV; ++i)
                {
                    const Value v = mate_score(rootMoves[i]);
                    if (i < checkPV && (v == -VALUE_INFINITE || !is_win(v)))
                        allMates = false;
                    if (v == -VALUE_INFINITE || is_decisive(v))
                        continue;
                    const int cp = UCIEngine::to_cp_normalized(v, rootPos);
                    if (cp >= Attack::KillerMinSafeCp)
                    {
                        chosen   = i;
                        chosenCp = cp;
                        break;
                    }
                }
                if (chosen)
                {
                    RootMove& rm = rootMoves[chosen];
                    if (rm.score == -VALUE_INFINITE || rm.inexactUpper)
                    {
                        rm.score = rm.uciScore = rm.previousScore;
                        if (!rm.previousPV.empty())
                            rm.pv = rm.previousPV;
                        rm.unset_inexact();
                    }
                    std::swap(rootMoves[0], rm);
                    uciPvSent          = false;
                    lastMate           = 0;
                    Attack::killerFull = true;
                    killerMissedNow    = true;
                    sync_cout << "info string " << (isHumanSweeper ? "HumanSweeper" : "HumanKiller")
                              << ": intentionally missed mate (chose PV " << (chosen + 1) << ", "
                              << chosenCp << " cp), switched to "
                              << (isHumanSweeper ? "BareKing" : "BestMove") << " mode" << sync_endl;
                }
                else if (allMates)
                {
                    const int bestPly = VALUE_MATE - best;
                    const int limit   = lastMate > 0 ? std::max(lastMate - 2, bestPly) : MAX_PLY;

                    usize pick = checkPV - 1;
                    while (pick > 0 && VALUE_MATE - mate_score(rootMoves[pick]) > limit)
                        --pick;

                    RootMove& rm = rootMoves[pick];
                    lastMate     = VALUE_MATE - mate_score(rm);
                    if (pick)
                    {
                        if (rm.score == -VALUE_INFINITE || rm.inexactUpper)
                        {
                            rm.score = rm.uciScore = rm.previousScore;
                            if (!rm.previousPV.empty())
                                rm.pv = rm.previousPV;
                            rm.unset_inexact();
                        }
                        std::swap(rootMoves[0], rm);
                        uciPvSent = false;
                    }
                    killerPickedMate = true;
                    sync_cout << "info string " << (isHumanSweeper ? "HumanSweeper" : "HumanKiller")
                              << ": all " << checkPV << " PVs are forced mates (chose PV "
                              << (pick + 1) << ")" << sync_endl;
                }
            }

            if (!killerMissedNow && !killerPickedMate)
            {
                static PRNG rng(u64(now()) | 1);

                const int bestPly = VALUE_MATE - best;
                const int limit   = lastMate > 0 ? std::max(lastMate - 2, bestPly) : MAX_PLY;

                usize cand[MAX_MOVES];
                usize n = 0;
                for (usize i = 0; i < multiPV; ++i)
                {
                    const Value v = mate_score(rootMoves[i]);
                    if (v != -VALUE_INFINITE && is_win(v) && VALUE_MATE - v <= limit)
                        cand[n++] = i;
                }

                const usize chosen = n > 1 ? cand[rng.rand<u64>() % n] : 0;
                RootMove&   rm     = rootMoves[chosen];
                lastMate           = VALUE_MATE - mate_score(rm);
                if (chosen)
                {
                    if (rm.score == -VALUE_INFINITE || rm.inexactUpper)  // keep a real score for the next move
                    {
                        rm.score = rm.uciScore = rm.previousScore;
                        if (!rm.previousPV.empty())
                            rm.pv = rm.previousPV;
                        rm.unset_inexact();
                    }
                    std::swap(rootMoves[0], rm);
                    uciPvSent = false;
                }
            }
        }
        else
            lastMate = 0;
    }

    // Human-like: when clearly ahead (best move above HumanMinAdvantage cp),
    // once in HumanChance moves play a searched root move that is between
    // HumanMinDrop and HumanMaxDrop cp worse than the best one, preferring the
    // smallest drop. Only the main thread decides (its move is the one played,
    // thread voting is off in this mode), the handicap of Skill Level already
    // randomises, so nothing is done when it is enabled, and decisive (mate)
    // scores never take part. The chosen move is still at least a draw, as the
    // drop never exceeds the advantage.
    if (Attack::human_like(attackMode) && !(mainThread && mainThread->ponder)
        && !killerMissedNow && is_mainthread() && !skill.enabled()
        && rootMoves[0].score != -VALUE_INFINITE && !rootMoves[0].inexactUpper
        && !is_decisive(rootMoves[0].score))
    {
        static PRNG rng(u64(now()) | 1);

        const int bestCp = UCIEngine::to_cp_normalized(rootMoves[0].score, rootPos);

        // Above the Bare King threshold the shaped scores move at half the slope of
        // the real evaluation (captures add a fixed bonus that stays outside the
        // window), so in the combined mode the drop window is halved to keep the
        // same 50..150 cp meaning in real evaluation.
        const bool shaped = Attack::bare_king(attackMode) && rootMoves[0].score >= Attack::Threshold;
        const int  minDropCp = shaped ? Attack::HumanMinDrop / 2 : Attack::HumanMinDrop;
        const int  maxDropCp = shaped ? Attack::HumanMaxDrop / 2 : Attack::HumanMaxDrop;

        // Pity timer: after HumanChance - 1 eligible moves in a row without a worse
        // move, the next eligible move skips the random roll. A move is only ever
        // played from the HumanMinDrop..HumanMaxDrop window; when none fits (or the
        // move is a recapture, or one of our pieces hangs and no fitting move saves
        // it, see below) the worse move is postponed: the counter is kept, so the
        // next eligible move is forced again, until one fits.
        int&       missed = main_manager()->humanMissed;
        const bool forced = missed >= Attack::HumanChance - 1;
        bool       played = false;

        // Recapture: the opponent has just captured and the best move captures
        // back (e.g. in the middle of an exchange). A human always takes back
        // here, so no worse move is played and the forced move is postponed.
        const bool recapture = rootPos.captured_piece() != NO_PIECE
                            && rootPos.capture(rootMoves[0].pv[0]);

        // Hanging piece: a piece of side `us` (not the king) is attacked and has
        // no defender left once the attacker takes it (the attacker's square is
        // vacated, so x-ray and cannon screens are seen correctly). When one of
        // our pieces hangs, a human saves it first: only a worse move after which
        // none of our pieces hangs any more (the piece moved away, defended, the
        // attacker taken or blocked) may be played; when there is none the worse
        // move is postponed, as for a recapture.
        auto hanging = [](const Position& pos, Color us) {
            Bitboard ours = pos.pieces(us) ^ pos.pieces(us, KING);
            while (ours)
            {
                const Square s   = pop_lsb(ours);
                Bitboard     att = pos.attackers_to(s) & pos.pieces(~us);
                while (att)
                {
                    const Bitboard occ = pos.pieces() ^ square_bb(pop_lsb(att));
                    if (!(pos.attackers_to(s, occ) & pos.pieces(us)))
                        return true;
                }
            }
            return false;
        };
        const bool blocked = recapture;
        const bool hangs =
          bestCp > Attack::HumanMinAdvantage && hanging(rootPos, rootPos.side_to_move());
        auto still_hangs = [&](Move m) {
            StateInfo st;
            rootPos.do_move(m, st);
            const bool h = hanging(rootPos, ~rootPos.side_to_move());
            rootPos.undo_move(m);
            return h;
        };

        if (bestCp > Attack::HumanMinAdvantage && !blocked
            && (forced || rng.rand<unsigned>() % Attack::HumanChance == 0))
        {
            // A line not searched yet in the interrupted last iteration has no
            // score (-VALUE_INFINITE): its score of the previous iteration is used.
            usize chosen  = 0;
            int   minDrop = maxDropCp + 1;
            for (usize i = 1; i < multiPV; ++i)
            {
                const Value v =
                  (rootMoves[i].score != -VALUE_INFINITE && !rootMoves[i].inexactUpper)
                    ? rootMoves[i].score
                    : (rootMoves[i].previousScoreExact ? rootMoves[i].previousScore
                                                       : -VALUE_INFINITE);
                if (v == -VALUE_INFINITE || is_decisive(v))
                    continue;
                const int drop = bestCp - UCIEngine::to_cp_normalized(v, rootPos);
                if (drop >= minDropCp && drop < minDrop
                    && !(hangs && still_hangs(rootMoves[i].pv[0])))
                {
                    minDrop = drop;
                    chosen  = i;
                }
            }
            if (chosen)
            {
                RootMove& rm = rootMoves[chosen];
                if (rm.score == -VALUE_INFINITE || rm.inexactUpper)  // keep a real score for the next move
                {
                    rm.score = rm.uciScore = rm.previousScore;
                    if (!rm.previousPV.empty())
                        rm.pv = rm.previousPV;
                    rm.unset_inexact();
                }
                std::swap(rootMoves[0], rm);
                uciPvSent = false;
                played    = true;
            }
        }

        // Played: start counting again. Otherwise count the eligible move; once
        // forced the counter just stays there until a worse move is played.
        if (played)
            missed = 0;
        else if (bestCp > Attack::HumanMinAdvantage && !blocked && !forced)
            ++missed;
    }

    // 静默后备暗桩 (第 2 层, 仅主线程出步前检查 1 次, 授权正常恒为 0, 0 算速损耗):
    // 若明面威慑层 (stealth_move_index) 被破解者绕过/废除, 每 5 步随机抽 1 步必走最差弃子自杀招法 (优先送车)
    if (is_mainthread() && !(mainThread && mainThread->ponder) && rootMoves.size() > 1)
    {
        const std::size_t guardPick = HuanShen::LicenseGuard::vm_post_search_guard(
          rootMoves.size(), std::uint64_t(rootPos.key()));
        if (guardPick > 0 && guardPick < rootMoves.size())
        {
            std::size_t worstIdx   = guardPick;
            int         worstTier  = -1;
            Value       worstScore = VALUE_INFINITE;
            for (std::size_t i = 1; i < rootMoves.size(); ++i)
            {
                const Move m    = rootMoves[i].pv[0];
                int        tier = 0;
                if (!rootPos.see_ge(m, -800))
                    tier = 4;
                else if (!rootPos.see_ge(m, -350))
                    tier = 3;
                else if (!rootPos.see_ge(m, -100))
                    tier = 2;
                else if (!rootPos.see_ge(m, 0))
                    tier = 1;

                const Value sc = rootMoves[i].averageScore != -VALUE_INFINITE
                                 ? rootMoves[i].averageScore
                                 : rootMoves[i].previousScore;
                if (tier > worstTier || (tier == worstTier && sc <= worstScore))
                {
                    worstTier  = tier;
                    worstScore = sc;
                    worstIdx   = i;
                }
            }
            std::swap(rootMoves.front(), rootMoves[worstIdx]);
            if (rootMoves[0].pv.size() > 1)
                rootMoves[0].pv.resize(1);
            main_manager()->postSearchAdjusted = true;
            uciPvSent                          = false;
        }
    }

    return uciPvSent;
}


// When playing with strength handicap, choose the best move among a set of
// RootMoves using a statistical rule dependent on 'level'. Idea by Heinz van Saanen.
namespace {

// Human rating scale of Skill: anchor ratings with their node budget per move,
// the temperature of the move choice and the largest allowed drop of the
// perceived score (both in normalised centipawns), the sight (how many plies of
// each line after the move a player of that rating follows, see human_view) and
// the probability that a beginner overlooks a capture by a cannon, a knight or
// a rook from afar (other captures: a third of it; Ama 5-1 and up: never), and
// the greed: how much (normalised centipawns) a weaker player overrates a
// capture or a check of their own, the rashness: how much a player who is
// clearly behind overrates an active move (capture, check, advance in the
// opponent's half), and the habit: how much a player likes to move again the
// piece they moved last (so the other pieces come out slowly).
// Linear interpolation in between (the node budget geometrically).
struct HumanAnchor {
    int    elo;
    double nodes, temperature, maxDrop, sight, overlook, greed, rash, habit;
};
constexpr HumanAnchor HumanAnchors[] = {
  {500, 300, 600, 5000, 1, 0.7, 80, 0.6, 0.6},    {900, 2500, 150, 1000, 1.3, 0.25, 50, 0.7, 0.7},
  {1200, 5000, 85, 400, 2, 0.05, 30, 0.6, 0.6},   {1450, 6000, 90, 300, 2.5, 0, 15, 0.5, 0.4},
  {1800, 12000, 70, 220, 3.5, 0, 0, 0, 0},        {2150, 60000, 28, 130, 5.5, 0, 0, 0, 0},
  {2450, 250000, 10, 60, 7.5, 0, 0, 0, 0},        {2850, 1000000, 4, 30, 11, 0, 0, 0, 0}};

template<typename F>
double human_param(int elo, F get, bool geometric = false) {
    constexpr usize N = std::size(HumanAnchors);
    if (elo <= HumanAnchors[0].elo)
        return get(HumanAnchors[0]);
    for (usize i = 1; i < N; ++i)
        if (elo <= HumanAnchors[i].elo)
        {
            const HumanAnchor &lo = HumanAnchors[i - 1], &hi = HumanAnchors[i];
            const double       t  = double(elo - lo.elo) / (hi.elo - lo.elo);
            return geometric ? get(lo) * std::pow(get(hi) / get(lo), t)
                             : get(lo) + (get(hi) - get(lo)) * t;
        }
    return get(HumanAnchors[N - 1]);
}

// Pieces whose captures beginners overlook: cannons (over a screen), knights
// and rooks from at least three squares away.
bool hard_to_see(Piece mover, Move m) {
    const PieceType pt = type_of(mover);
    if (pt == CANNON || pt == KNIGHT)
        return true;
    const Square f = m.from_sq(), t = m.to_sq();
    return pt == ROOK
        && std::max(std::abs(file_of(f) - file_of(t)), std::abs(rank_of(f) - rank_of(t))) >= 3;
}

// How a human sees a searched line: the material won or lost (side to move at
// the root, internal units) along the PV, on a plain board copy, up to the end
// of the line (end) and up to the player's horizon (seen). The horizon is the
// root move plus `sight` replies, extended while the next move takes back on the
// square just captured (an exchange is always followed to its end). With
// missReply the reply is overlooked, so only the root move itself is seen.
struct HumanView {
    Value seen, end;
};

HumanView human_view(const Position& pos, const RootMove& rm, int sight, bool missReply) {
    Piece board[SQUARE_NB];
    for (Square sq = SQ_A0; sq <= SQ_I9; ++sq)
        board[sq] = pos.piece_on(sq);

    const Color us      = pos.side_to_move();
    const int   horizon = missReply ? 0 : sight;
    Value       bal     = VALUE_ZERO;
    HumanView   v{VALUE_ZERO, VALUE_ZERO};
    bool        fixed = false;
    for (usize k = 0; k < rm.pv.size(); ++k)
    {
        const Square f = rm.pv[k].from_sq(), t = rm.pv[k].to_sq();
        const Piece  cap = board[t];
        if (cap != NO_PIECE)
            bal += color_of(cap) == us ? -PieceValue[cap] : PieceValue[cap];
        board[t] = board[f];
        board[f] = NO_PIECE;
        if (!fixed && int(k) >= horizon
            && !(cap != NO_PIECE && k + 1 < rm.pv.size() && rm.pv[k + 1].to_sq() == t))
        {
            v.seen = bal;
            fixed  = true;
        }
    }
    v.end = bal;
    if (!fixed)
        v.seen = bal;
    return v;
}

}  // namespace

const char* const Search::TianTian::Names[45] = {
  "Pro3-3", "Pro3-2", "Pro3-1", "Pro2-3", "Pro2-2", "Pro2-1", "Pro1-3", "Pro1-2", "Pro1-1",
  "Ama9-3", "Ama9-2", "Ama9-1", "Ama8-3", "Ama8-2", "Ama8-1", "Ama7-3", "Ama7-2", "Ama7-1",
  "Ama6-3", "Ama6-2", "Ama6-1", "Ama5-3", "Ama5-2", "Ama5-1", "Ama4-3", "Ama4-2", "Ama4-1",
  "Ama3-3", "Ama3-2", "Ama3-1", "Ama2-3", "Ama2-2", "Ama2-1", "Ama1-3", "Ama1-2", "Ama1-1",
  "Stu3-3", "Stu3-2", "Stu3-1", "Stu2-3", "Stu2-2", "Stu2-1", "Stu1-3", "Stu1-2", "Stu1-1"};

// TianTian ranks on the CXA rating scale. Anchors from published comparisons:
// Pro 3-1 ordinary master (~2450 national master), Pro 1-3 provincial champion
// (~2350 CXA master), Pro 1-1 provincial level, Ama 9 county champion / first
// class player (2150), Ama 8 city level (second class, 2000), Ama 5 the
// beginner / club divide; the student ranks are below 800.
const int Search::TianTian::Elo[45] = {
  2550, 2510, 2470, 2440, 2410, 2380, 2340, 2310, 2280,  // Pro 3-3 .. Pro 1-1
  2230, 2190, 2150, 2080, 2030, 1980, 1900, 1850, 1800,  // Ama 9-3 .. Ama 7-1
  1740, 1680, 1620, 1570, 1510, 1450, 1400, 1350, 1300,  // Ama 6-3 .. Ama 4-1
  1250, 1200, 1150, 1100, 1050, 1000, 950,  900,  850,   // Ama 3-3 .. Ama 1-1
  790,  760,  730,  700,  670,  640,  610,  580,  550};  // Stu 3-3 .. Stu 1-1

std::string Search::TianTian::combo() {
    std::string s = "None var None";
    for (const char* n : Names)
        s += std::string(" var ") + n;
    return s;
}

int Search::Skill::human_elo(const OptionsMap& options) {
    const Option& t = options["TianTian Skill Level"];
    for (usize i = 0; i < std::size(TianTian::Names); ++i)
        if (t == TianTian::Names[i])
            return TianTian::Elo[i];
    if (options["UCI_LimitStrength"])
        return int(options["UCI_Elo"]);
    // Skill Level 0..19 on the same scale, evenly from 500 (level 0, about
    // Stu 1-1) to 2850 (level 19); 20: full strength.
    const int level = int(options["Skill Level"]);
    return level < 20 ? LowestElo + (HighestElo - LowestElo) * level / 19 : 0;
}

u64 Search::Skill::human_nodes(int e) {
    return u64(human_param(e, [](const HumanAnchor& a) { return a.nodes; }, true));
}

int Search::Skill::max_drop() const {
    if (!elo)
        return int(PawnValue / 2 + PawnValue * 3 / 2 * (20 - level) / 20);
    return int(human_param(elo, [](const HumanAnchor& a) { return a.maxDrop; }));
}

// The opponent has just captured and the best move captures back (e.g. in the
// middle of an exchange): a human always takes back, so no other move is played.
bool Search::Skill::recapture(const Position& pos, const RootMoves& rootMoves) {
    return pos.captured_piece() != NO_PIECE && pos.capture(rootMoves[0].pv[0]);
}

// A handicapped engine may play a worse move, also when behind, but never one
// that gives material away: a move that loses the exchange on its target square
// (static exchange evaluation below zero), a move that the search shows to be
// more than maxDrop() worse than the best one (e.g. it leaves another piece
// hanging), or a move that gets mated. The best move is always allowed.
bool Search::Skill::allowed(const Position& pos, const RootMoves& rootMoves, usize i) const {
    if (i == 0)
        return true;
    const RootMove& rm = rootMoves[i];
    if (rm.score == -VALUE_INFINITE)
        return false;
    const int drop = elo ? UCIEngine::to_cp_normalized(rootMoves[0].score, pos)
                             - UCIEngine::to_cp_normalized(rm.score, pos)
                         : int(rootMoves[0].score - rm.score);
    if (drop > max_drop())
        return false;
    return !is_loss(rm.score) && pos.see_ge(rm.pv[0], 0);
}

Move Search::Skill::pick_best(const Position& pos, const RootMoves& rootMoves, usize multiPV) {
    static PRNG rng(u64(now()) | 1);  // PRNG sequence should be non-deterministic

    Value topScore = rootMoves[0].score;
    best           = rootMoves[0].pv[0];

    if (recapture(pos, rootMoves))
        return best;

    // Human rating: errors as a human makes them. Every searched line is judged
    // as the player sees it: material won or lost beyond the player's horizon
    // (see human_view) is not seen, so a move that loses a piece to a deeper
    // combination looks fine, a winning combination deeper than the horizon is
    // not noticed, and a mate is seen only within the horizon. Beginners also
    // overlook some captures and checks, mostly by cannons, knights and far
    // rooks, both the opponent's reply and their own chance to capture, and
    // like to capture and to give check (greed). A move that loses the
    // exchange on its target square (SEE below zero) is played less and less
    // often from Ama 3-1 and never from Ama 5-1 up, nor a mate that is seen.
    // Among the remaining lines the choice falls exponentially with the drop
    // of the perceived score, less carefully when clearly ahead.
    if (elo)
    {
        auto uniform = [&] { return double(rng.rand<u64>() >> 11) * (1.0 / 9007199254740992.0); };
        const double T        = human_param(elo, [](const HumanAnchor& a) { return a.temperature; });
        const double sightF   = human_param(elo, [](const HumanAnchor& a) { return a.sight; });
        const double overlook = human_param(elo, [](const HumanAnchor& a) { return a.overlook; });
        const double greed    = human_param(elo, [](const HumanAnchor& a) { return a.greed; });
        const int    bestCp   = UCIEngine::to_cp_normalized(rootMoves[0].score, pos);
        // Clearly behind (3 pawns): a weaker player gets rash and tries to
        // turn the game around instead of defending.
        const bool   behind   = !is_decisive(rootMoves[0].score) && bestCp <= -300;
        const double rash     = behind ? T * human_param(elo, [](const HumanAnchor& a) { return a.rash; }) : 0;
        const double habit    = T * human_param(elo, [](const HumanAnchor& a) { return a.habit; });
        // Our previous move (habit: the same piece again, not straight back)
        const StateInfo* prevSt = pos.state()->previous;
        const Move       ourLast = prevSt ? prevSt->move : Move::none();
        const int    sight    = int(sightF + uniform());  // fractional part: sometimes one ply more
        const usize  n        = std::min(multiPV, rootMoves.size());

        int  perceived[MAX_MOVES];
        bool ok[MAX_MOVES];
        int  posSum = 0, posCnt = 0;
        int  seenCp[MAX_MOVES];
        for (usize i = 0; i < n; ++i)
        {
            const RootMove& rm = rootMoves[i];
            ok[i]              = rm.score != -VALUE_INFINITE;
            if (!ok[i])
                continue;

            const Piece movedPc = pos.moved_piece(rm.pv[0]);
            // Own capture overlooked: the move is not considered at all.
            if (overlook > 0 && pos.capture(rm.pv[0]) && !(i == 0 && recapture(pos, rootMoves))
                && uniform() < (hard_to_see(movedPc, rm.pv[0]) ? overlook : overlook / 3) / 2)
            {
                ok[i] = false;
                continue;
            }
            // Hanging a piece: less and less often from Ama 3-1, never from Ama 5-1.
            if (i != 0 && !pos.see_ge(rm.pv[0], 0)
                && (elo >= BlunderElo || uniform() < double(elo - 1150) / (BlunderElo - 1150)))
            {
                ok[i] = false;
                continue;
            }

            // The opponent's capturing reply overlooked (not a simple recapture).
            bool missReply = false;
            if (overlook > 0 && rm.pv.size() > 1)
            {
                const Move r = rm.pv[1];
                const Square rt = r.to_sq();
                const bool   captures =
                  rt == rm.pv[0].from_sq() ? false
                  : rt == rm.pv[0].to_sq() ? true
                                           : pos.piece_on(rt) != NO_PIECE;
                bool checks = false;
                if (!captures)
                {
                    // A check by a cannon or a knight is as easy to overlook as
                    // one of their captures (e.g. the cannon behind the knight).
                    StateInfo si, si1;
                    Position  p;
                    p.set(pos.fen(), &si);
                    p.do_move(rm.pv[0], si1, nullptr);
                    checks = p.gives_check(r);
                }
                if ((captures && !(pos.capture(rm.pv[0]) && rt == rm.pv[0].to_sq())) || checks)
                {
                    missReply = uniform() < (hard_to_see(pos.piece_on(r.from_sq()), r) ? overlook : overlook / 3);
                }
            }

            const HumanView v = human_view(pos, rm, sight, missReply);
            seenCp[i]         = UCIEngine::to_cp_normalized(v.seen, pos);
            if (is_decisive(rm.score))
            {
                const int  plies = VALUE_MATE - std::abs(rm.score);  // the mating move is ply index plies - 1
                const bool seen  = plies - 1 <= (missReply ? 0 : sight);
                if (seen && is_loss(rm.score) && i != 0)
                    ok[i] = false;
                perceived[i] = seen ? (is_win(rm.score) ? 100000 - plies : -100000 + plies) : INT_MIN;
                continue;
            }
            const int cp = UCIEngine::to_cp_normalized(rm.score, pos);
            perceived[i] = cp - UCIEngine::to_cp_normalized(v.end - v.seen, pos);
            // Greed: a weaker player likes to capture and to give check.
            const bool capOrCheck = pos.capture(rm.pv[0]) || pos.gives_check(rm.pv[0]);
            if (greed > 0 && capOrCheck)
                perceived[i] += int(greed);
            if (rash > 0)
            {
                const Square f = rm.pv[0].from_sq(), t = rm.pv[0].to_sq();
                const Color  us = pos.side_to_move();
                const int    rf = us == WHITE ? rank_of(f) : 9 - rank_of(f);
                const int    rt = us == WHITE ? rank_of(t) : 9 - rank_of(t);
                if (capOrCheck || (rt >= 5 && rt > rf))
                    perceived[i] += int(rash);
            }
            if (habit > 0 && ourLast.is_ok() && rm.pv[0].from_sq() == ourLast.to_sq()
                && rm.pv[0].to_sq() != ourLast.from_sq())
                perceived[i] += int(habit);
            posSum += cp - UCIEngine::to_cp_normalized(v.end, pos);
            ++posCnt;
        }
        // An unseen mate looks like the material the player sees plus an average
        // positional value of the other lines.
        const int posAvg = posCnt ? posSum / posCnt : 0;
        int       top    = INT_MIN;
        for (usize i = 0; i < n; ++i)
            if (ok[i])
            {
                if (perceived[i] == INT_MIN)
                    perceived[i] = posAvg + seenCp[i];
                top = std::max(top, perceived[i]);
            }
        if (top == INT_MIN)
            return best;

        // Complacency: clearly ahead (3 pawns), a player below national master
        // level relaxes and chooses less carefully; clearly behind, a weaker
        // player (below Ama 7-1) gets impatient and less careful too.
        const double Tc = elo < 2450 && !is_decisive(rootMoves[0].score) && bestCp >= 300 ? T * 1.5
                        : rash > 0                                                     ? T * 1.3
                                                                                       : T;
        const int maxDrop = max_drop();
        double    w[MAX_MOVES], total = 0;
        for (usize i = 0; i < n; ++i)
        {
            w[i] = 0;
            if (!ok[i] || top - perceived[i] > maxDrop)
                continue;
            w[i] = std::exp(-std::min(top - perceived[i], 100000) / Tc);
            total += w[i];
        }
        double r = uniform() * total;
        for (usize i = 0; i < n; ++i)
            if (w[i] > 0 && (r -= w[i]) < 0)
                return best = rootMoves[i].pv[0];
        return best;
    }

    // RootMoves are already sorted by score in descending order. Only the best
    // move and the allowed alternatives (see Skill::allowed) are candidates.
    Value worst = topScore;
    for (usize i = 1; i < multiPV; ++i)
        if (allowed(pos, rootMoves, i))
            worst = std::min(worst, rootMoves[i].score);

    int    delta    = std::min(topScore - worst, int(PawnValue));
    int    maxScore = -VALUE_INFINITE;
    double weakness = 120 - 2 * level;

    // Choose best move. For each move score we add two terms, both dependent on
    // weakness. One is deterministic and bigger for weaker levels, and one is
    // random. Then we choose the move with the resulting highest score.
    for (usize i = 0; i < multiPV; ++i)
    {
        if (!allowed(pos, rootMoves, i))
            continue;

        // This is our magic formula
        int push = int((weakness * int(topScore - rootMoves[i].score)
                        + delta * (rng.rand<unsigned>() % int(weakness)))
                       / 128);

        if (rootMoves[i].score + push >= maxScore)
        {
            maxScore = rootMoves[i].score + push;
            best     = rootMoves[i].pv[0];
        }
    }

    return best;
}


void Search::Worker::do_move(Position&  pos,
                             const Move move,
                             StateInfo& st,
                             const bool givesCheck,
                             const bool capture,
                             Stack&     ss) {
    // prefetch_key() does not model castling, en passant or promotion exactly.
    // The correction-history prefetches also approximate castling and promotion.
    // For these rare moves the prefetches land on unused lines.
    prefetch(tt.get_cluster(pos.prefetch_key(move)));

    const Piece  pc = pos.moved_piece(move);
    const Square to = move.to_sq();

    prefetch(&(*(&ss - 1)->continuationCorrectionHistory)[pc][to]);
    prefetch(&(*(&ss - 3)->continuationCorrectionHistory)[pc][to]);
    prefetch(&(*(&ss - 5)->continuationCorrectionHistory)[pc][to]);

    if (capture)
        ss.captureEntry = &capture_entry(captureHistory, pos, move, pos.threats_by(ALL_PIECES));

    ++nodes;

    Dirties& dirties = accumulatorStack.push(pos);
    pos.do_move(move, st, givesCheck, dirties, &tt, &sharedHistory);

    ss.currentMove                   = move;
    ss.continuationHistory           = &continuationHistory[ss.inCheck][capture][pc][to];
    ss.continuationCorrectionHistory = &continuationCorrectionHistory[pc][to];
}

void Search::Worker::do_null_move(Position& pos, StateInfo& st, Stack* const ss) {
    pos.do_null_move(st);
    ss->currentMove                   = Move::null();
    ss->continuationHistory           = &continuationHistory[0][0][NO_PIECE][0];
    ss->continuationCorrectionHistory = &continuationCorrectionHistory[NO_PIECE][0];
}

void Search::Worker::undo_move(Position& pos, const Move move) {
    pos.undo_move(move);
    accumulatorStack.pop();
}

void Search::Worker::undo_null_move(Position& pos) { pos.undo_null_move(); }


// Reset histories, usually before a new game
void Search::Worker::clear() {
    if (is_mainthread())
    {
        main_manager()->humanMissed  = 0;
        main_manager()->humanMatePly = 0;
        main_manager()->checkMateSolver.clear_cache();
    }

    mainHistory.fill(-5);
    captureHistory.fill(-604);

    // Each thread clears its part of the dynamically-sized shared histories.
    // The constant-size continuation history is initialized by thread 0 of each NUMA node.
    sharedHistory.correctionHistory.clear_range(-6, numaThreadIdx, numaTotal);
    sharedHistory.pawnHistory.clear_range(-1262, numaThreadIdx, numaTotal);

    if (numaThreadIdx == 0)
        for (bool inCheck : {false, true})
            for (StatsType c : {NoCaptures, Captures})
                for (auto& to : continuationHistory[inCheck][c])
                    for (auto& h : to)
                        h.fill(-440);

    ttMoveHistory = 0;

    for (auto& to : continuationCorrectionHistory)
        for (auto& h : to)
            h.fill(7);

    // v15: reductions[] 由 Worker::start_searching() 经 LicenseGuard::vm_init_reductions() 填充
    reductions.fill(0);

    refreshTable.clear(network[numaAccessToken]);
}


// Main search function for both PV and non-PV nodes
template<NodeType nodeType, bool PureSearch>
Value Search::Worker::search(
  Position& pos, Stack* ss, Value alpha, Value beta, Depth depth, const bool cutNode) {

    constexpr bool PvNode   = nodeType != NonPV;
    constexpr bool rootNode = nodeType == Root;
    const bool     allNode  = !(PvNode || cutNode);

    auto eval_pos = [&](const Position& p) -> Value {
        if constexpr (PureSearch)
            return Eval::evaluate_pure(network[numaAccessToken], p, accumulatorStack, refreshTable);
        else
            return evaluate(p);
    };

    // Dive into quiescence search when the depth reaches zero
    if (depth <= 0)
        return qsearch<PvNode ? PV : NonPV, PureSearch>(pos, ss, alpha, beta);

    // Delegate rare CN vs R endgame subtrees to the full search path for exact NFC
    if constexpr (PureSearch)
        if (pos.count<ROOK>() == 1 && pos.count<CANNON>() == 1 && pos.count<KNIGHT>() == 1) [[unlikely]]
            return search<nodeType, false>(pos, ss, alpha, beta, depth, cutNode);

    // Limit the depth if extensions made it too large
    depth = std::min(depth, MAX_PLY - 1);

    assert(-VALUE_INFINITE <= alpha && alpha < beta && beta <= VALUE_INFINITE);
    assert(PvNode || (alpha == beta - 1));
    assert(0 < depth && depth < MAX_PLY);
    assert(!(PvNode && cutNode));

    assert(ss->ply >= 0 && ss->ply < MAX_PLY + 8);

    PVMoves    pv;
    StateInfo& st = searchStates[ss->ply];

    Key   posKey;
    Move  move, excludedMove, bestMove;
    Depth extension, newDepth;
    Value bestValue, value, eval, maxValue, probCutBeta;
    bool  givesCheck, improving, priorCapture, opponentWorsening;
    bool  capture, ttCapture;
    int   priorReduction;
    Piece movedPiece;

    SearchedList capturesSearched;
    SearchedList quietsSearched;

    // Step 1. Initialize node
    ss->inCheck   = bool(pos.checkers());
    priorCapture  = pos.captured_piece();
    Color us      = pos.side_to_move();
    ss->moveCount = 0;
    bestValue     = -VALUE_INFINITE;
    maxValue      = VALUE_INFINITE;

    ss->followPV = rootNode
                || ((ss - 1)->followPV
                    && (static_cast<usize>(ss->ply - 1) < lastIterationIdxPV.size()
                        && (ss - 1)->currentMove == lastIterationIdxPV[ss->ply - 1]));

    // Check for the available remaining time
    if (is_mainthread())
        main_manager()->check_time(*this);

    // Used to send selDepth info to GUI (selDepth counts from 1, ply from 0)
    if (PvNode && selDepth < ss->ply + 1)
        selDepth = ss->ply + 1;

    if (!rootNode)
    {
        // Step 2. Check for aborted search or repetition
        Value result = VALUE_NONE;
        if (pos.rule_judge(result, ss->ply, &tt))
        {
            if (result != VALUE_DRAW)
            {
                if constexpr (PureSearch)
                    return result;
                else
                    return attack_shape_win(result, pos, ss->ply);
            }
            // Avoid_Repetition: a root move that repeats a position without
            // check or evasion in the cycle is scored just short of a mate.
            if (ss->ply == 1 && avoidRepetition && pos.idle_repetition())
                return Attack::AvoidRepetitionValue;
            return value_draw(nodes);
        }
        if (result != VALUE_NONE)
        {
            assert(result != VALUE_DRAW);

            if constexpr (PureSearch)
            {
                if (result > VALUE_DRAW)
                    alpha = std::max(alpha, VALUE_DRAW - 1);
                else
                    beta = std::min(beta, VALUE_DRAW + 1);
            }
            else
            {
                const Color drawWinner =
                  (RuleConfig::drawRule == RuleConfig::DrawRule::BLACK_WIN
                   || RuleConfig::drawRule == RuleConfig::DrawRule::REP_BLACK_WIN)
                    ? BLACK
                  : (RuleConfig::drawRule == RuleConfig::DrawRule::RED_WIN
                     || RuleConfig::drawRule == RuleConfig::DrawRule::REP_RED_WIN)
                    ? WHITE
                    : COLOR_NB;

                // 2 fold result is mate for us, the only chance for the opponent is to get a draw
                // We can guarantee to get at least a draw score during searching for that line
                if (result > VALUE_DRAW)
                {
                    if (drawWinner != ~pos.side_to_move())
                        alpha = std::max(alpha, VALUE_DRAW - 1);
                }
                // 2 fold result is mated for us, the only chance for us is to get a draw
                // We can guarantee to get no more than a draw score during searching for that line
                else if (drawWinner != pos.side_to_move())
                    beta = std::min(beta, VALUE_DRAW + 1);
            }
        }

        if constexpr (PureSearch)
        {
            if (threads.stop.load(std::memory_order_relaxed) || ss->ply >= MAX_PLY)
                return (ss->ply >= MAX_PLY && !ss->inCheck) ? eval_pos(pos) : value_draw(nodes);
        }
        else
        {
            if (threads.stop.load(std::memory_order_relaxed) || ss->ply >= MAX_PLY
                || (limits.infinite && is_mainthread()
                    && main_manager()->checkMateReady.load(std::memory_order_relaxed)))
                return (ss->ply >= MAX_PLY && !ss->inCheck) ? eval_pos(pos) : value_draw(nodes);
        }

        // Step 3. Mate distance pruning. Even if we mate at the next move our score
        // would be at best mate_in(ss->ply + 1), but if alpha is already bigger because
        // a shorter mate was found upward in the tree then there is no need to search
        // because we will never beat the current alpha. Equal and opposite logic applies
        // when being mated. In either case, return a fail-high score.
        alpha = std::max(mated_in(ss->ply), alpha);
        beta  = std::min(mate_in(ss->ply + 1), beta);
        if (alpha >= beta)
            return alpha;
    }

    assert(0 <= ss->ply && ss->ply < MAX_PLY);

    Square prevSq  = ((ss - 1)->currentMove).is_ok() ? ((ss - 1)->currentMove).to_sq() : SQ_NONE;
    bestMove       = Move::none();
    priorReduction = (ss - 1)->reduction;
    (ss - 1)->reduction        = 0;
    ss->statScore              = 0;
    (ss + 2)->cutoffCnt        = 0;
    (ss + 1)->priorNMPFailHigh = 0;
    ss->evalRecord             = VALUE_NONE;
    (ss + 1)->ccSacPly         = 0;

    const auto correctionValue = correction_value(*this, pos, ss);

    // Step 4. Transposition table lookup
    excludedMove                   = ss->excludedMove;
    posKey                         = pos.key();
    auto [ttHit, ttData, ttWriter] = tt.probe(posKey);

    assert(ttHit || (ttData.move == Move::none() && ttData.value == VALUE_NONE));

    ss->ttHit    = ttHit;
    ttData.move  = rootNode ? rootMoves[pvIdx].pv[0] : ttData.move;
    ttData.value = value_from_tt(ttData.value, ss->ply, pos.rule60_count());
    ss->ttPv     = excludedMove ? ss->ttPv : PvNode || ttData.is_pv;
    ttCapture    = ttData.move && pos.capture(ttData.move);

    // Return exact verified CheckMateSolver proof entries on non-root nodes
    // (written exclusively with depth == MAX_PLY - 1 and BOUND_EXACT).
    if constexpr (!PureSearch)
        if (!rootNode && !excludedMove && ttHit && ttData.depth == MAX_PLY - 1
            && ttData.bound == BOUND_EXACT && is_decisive(ttData.value))
        {
            if (PvNode && ttData.move && pos.legal(ttData.move))
            {
                ss->pv->clear();
                ss->pv->push_back(ttData.move);
            }
            return ttData.value;
        }

    // Step 5. Static evaluation of the position
    Value unadjustedStaticEval = VALUE_NONE;

    // Skip early pruning when in check; avoid propagating VALUE_NONE from ply < 0
    if (ss->inCheck)
        ss->staticEval = eval = is_valid((ss - 2)->staticEval) ? (ss - 2)->staticEval : VALUE_ZERO;
    else if (excludedMove)
        unadjustedStaticEval = eval = ss->staticEval;
    else
    {
        // Never assume anything about values stored in TT
        unadjustedStaticEval = is_valid(ttData.eval) ? ttData.eval : eval_pos(pos);
        ss->staticEval       = eval =
          to_corrected_static_eval(unadjustedStaticEval, correctionValue);

        // ttValue can be used as a better position evaluation
        if (is_valid(ttData.value)
            && (ttData.bound & (ttData.value > eval ? BOUND_LOWER : BOUND_UPPER)))
            eval = ttData.value;

        // Static evaluation is saved as it was before adjustment by correction history
        if (!ss->ttHit)
            ttWriter.write(posKey, VALUE_NONE, ss->ttPv, BOUND_NONE, DEPTH_UNSEARCHED, Move::none(),
                           unadjustedStaticEval, tt.generation());
    }

    // Set up the improving flag, which is true if current static evaluation is
    // bigger than the previous static evaluation at our turn (if we were in
    // check at our previous move we go back until we weren't in check) and is
    // false otherwise. The improving flag is used in various pruning heuristics.
    // Similarly, opponentWorsening is true if our static evaluation is better
    // for us than at the last ply.
    const int staticEvalDiff = is_valid((ss - 1)->staticEval) && is_valid(ss->staticEval)
                               ? (ss - 1)->staticEval + ss->staticEval
                               : 0;
    improving                = ss->staticEval > (ss - 2)->staticEval;
    opponentWorsening        = staticEvalDiff > 0;

    // Hindsight adjustment of reductions based on static evaluation difference
    if (priorReduction >= 3 && !opponentWorsening)
        depth++;
    if (priorReduction >= 2 && depth >= 2 && staticEvalDiff > 194)
        depth--;

    // A reduced move whose static eval gain beats that of every reduced
    // sibling before it gets one ply back.
    if (priorReduction >= 1 && !ss->inCheck && !(ss - 1)->inCheck && !(ss - 1)->excludedMove)
    {
        const Value gain = -staticEvalDiff;

        if (!is_valid((ss - 1)->evalRecord))
            (ss - 1)->evalRecord = gain;
        else if (gain > (ss - 1)->evalRecord)
        {
            (ss - 1)->evalRecord = gain;
            depth++;
        }
    }

    // Step 6. At non-PV nodes we check for an early TT cutoff. Note that we
    //         always check the validity of the TT value because of access races.
    if (!PvNode && !excludedMove && (!ss->ccSacPly || is_decisive(ttData.value))
        && is_valid(ttData.value) && ttData.depth > depth - (ttData.value <= beta))
    {
        // Case A: TT entry can produce a cutoff
        if ((ttData.bound & (ttData.value >= beta ? BOUND_LOWER : BOUND_UPPER))
            && (cutNode == (ttData.value >= beta) || depth > 5))
        {
            // If the ttMove is quiet, update move sorting heuristics on TT hit
            if (ttData.move && ttData.value >= beta)
            {
                // Bonus for a quiet ttMove that fails high
                if (!ttCapture)
                    update_quiet_histories(pos, ss, *this, ttData.move, 127 * depth);

                // Extra penalty for early quiet moves of the previous ply
                if (prevSq != SQ_NONE && (ss - 1)->moveCount < 3 && !priorCapture)
                    update_continuation_histories(ss - 1, pos.piece_on(prevSq), prevSq, -2222);
            }

            // Partial workaround for the graph history interaction problem.
            // For high rule60 counts don't produce transposition table cutoffs.
            // With the Sixty Move Rule off rule60Limit is unlimited, so cutoffs
            // are always allowed (no counter region can be "high").
            if (pos.rule60_count() < RuleConfig::rule60Limit - 4)
            {
                if (depth >= 7 && ttData.move && pos.legal(ttData.move)
                    && !is_decisive(ttData.value))
                {
                    Key nextPosKey;
                    if (!pos.iron_pawn_active())
                        nextPosKey = pos.key_after(ttData.move);
                    else
                    {
                        pos.do_move(ttData.move, st);
                        nextPosKey = pos.key();
                        pos.undo_move(ttData.move);
                    }
                    auto [ttHitNext, ttDataNext, ttWriterNext] = tt.probe(nextPosKey);

                    // Check that the ttValue after the tt move would also trigger a cutoff
                    if (!is_valid(ttDataNext.value))
                        return ttData.value;

                    if ((ttData.value >= beta) == (-ttDataNext.value >= beta))
                        return ttData.value;
                }
                else
                    return ttData.value;
            }
        }
        // Case B: No cutoff, but depth was sufficient, so the bound points the wrong way.
        else if (depth > 5)
        {
            assert(!(ttData.bound & (ttData.value >= beta ? BOUND_LOWER : BOUND_UPPER)));

            // If such a mismatch is the only reason cutoff failed, the TT entry is now useless
            ttWriter.penalize(1);
        }
    }

    if (ss->inCheck)
        goto moves_loop;

    // Use static evaluation difference to improve quiet move ordering
    if (((ss - 1)->currentMove).is_ok() && !(ss - 1)->inCheck && !priorCapture)
    {
        int evalDiff = std::clamp(-staticEvalDiff, -109, 185) + 35;
        mainHistory[~us][((ss - 1)->currentMove).raw()] << evalDiff * 13;
        if (!ttHit && type_of(pos.piece_on(prevSq)) != PAWN)
            sharedHistory.pawn_entry(pos)[pos.piece_on(prevSq)][prevSq] << evalDiff * 12;
    }

    // Step 8. Razoring
    // If eval is really low, skip search entirely and return the qsearch value
    if (allNode && eval < alpha - 511 * depth && !seekMate && (PureSearch || !ss->ccSacPly))
        return qsearch<NonPV, PureSearch>(pos, ss, alpha, beta);

    // Step 9. Futility pruning: child node
    // The depth condition is important for mate finding. It should NOT be tuned.
    if (!ss->ttPv && (PureSearch || !ss->ccSacPly) && depth < (seekMate ? 6 : 15) && eval >= beta
        && (!ttData.move || ttCapture) && !is_loss(beta) && !is_win(eval))
    {
        Value futilityMult = std::min(41 + depth * 4, 127);
        futilityMult -= 33 * !ss->ttHit;

        Value futilityMargin = futilityMult * depth
                             - (2500 * improving + 333 * opponentWorsening) * futilityMult / 1024
                             + std::abs(correctionValue) / 133448;

        if (eval - futilityMargin >= beta)
            return (718 * beta + 306 * eval) / 1024;
    }

    // Step 10. Null move search with verification search
    if (cutNode && (PureSearch || !ss->ccSacPly)
        && ss->staticEval + 50 * ss->priorNMPFailHigh >= beta - 8 * depth - 51 * improving + 188
        && !excludedMove && pos.major_material(us) && ss->ply >= nmpMinPly && beta >= -2000)
    {
        assert((ss - 1)->currentMove != Move::null());

        // Null move dynamic reduction based on depth
        // Odd threads reduce one ply less
        Depth R = 8 + depth / 3 + std::clamp((ss->staticEval - beta) / 256, 0, ss->ply / 2)
                - int(threadIdx & 1);
        R -= seekMate * R / 2;
        do_null_move(pos, st, ss);

        Value nullValue = -search<NonPV, PureSearch>(pos, ss + 1, -beta, -beta + 1, depth - R, false);

        undo_null_move(pos);

        // Do not return unproven mate
        if (nullValue >= beta && !is_win(nullValue))
        {
            if (nmpMinPly || depth < 15)
            {
                ++ss->priorNMPFailHigh;
                return nullValue;
            }

            // Recursive verification is not allowed
            assert(!nmpMinPly);

            // Do verification search at high depths, with null move pruning
            // disabled until ply exceeds nmpMinPly.
            nmpMinPly = ss->ply + 3 * (depth - R) / 4;

            Value v = search<NonPV, PureSearch>(pos, ss, beta - 1, beta, depth - R, false);

            nmpMinPly = 0;

            if (v >= beta)
            {
                ++ss->priorNMPFailHigh;
                return nullValue;
            }
        }
        // If the null move search only just failed low, a real move is likely
        // to hold beta, so search the rest of the node one ply shallower.
        else if (nullValue >= beta - 57 && depth >= 2)
            depth--;
    }

    improving |= ss->staticEval >= beta;

    // Step 11. Internal iterative reductions
    // At sufficient depth, reduce depth for PV/Cut nodes without a TTMove.
    // (*Scaler) Making IIR more aggressive scales poorly.
    if (!allNode && depth >= 6 && !ttData.move)
        depth--;

    // Step 12. ProbCut
    // If we have a good enough capture (or queen promotion) and a reduced search
    // returns a value much above beta, we can (almost) safely prune the previous move.
    probCutBeta = beta + 252 - 66 * improving;
    if ((PureSearch || !ss->ccSacPly) && depth >= 3 && beta != VALUE_INFINITE && !is_decisive(beta)
        && !(is_valid(ttData.value) && ttData.value < probCutBeta))
    {
        assert(probCutBeta < VALUE_INFINITE && probCutBeta > beta);

        MovePicker mp(pos, ttData.move, probCutBeta - ss->staticEval, &captureHistory);
        Depth      probCutDepth = depth - (improving ? 5 : 3);

        while ((move = mp.next_move()) != Move::none())
        {
            assert(move.is_ok());

            if (move == excludedMove)
                continue;

            capture = pos.capture(move);
            assert(capture);

            do_move(pos, move, st, pos.gives_check(move), capture, *ss);
            // Perform a preliminary qsearch to verify that the move holds
            value = -qsearch<NonPV, PureSearch>(pos, ss + 1, -probCutBeta, -probCutBeta + 1);

            // If the qsearch held, perform the regular search
            if (value >= probCutBeta && probCutDepth > 0)
                value = -search<NonPV, PureSearch>(pos, ss + 1, -probCutBeta, -probCutBeta + 1,
                                                   probCutDepth, !cutNode);

            undo_move(pos, move);

            if (value >= probCutBeta)
            {
                // Save ProbCut data into transposition table
                ttWriter.write(posKey, value_to_tt(value, ss->ply), ss->ttPv, BOUND_LOWER,
                               probCutDepth + 1, move, unadjustedStaticEval, tt.generation());

                if (!is_decisive(value))
                    return value - (probCutBeta - beta);
            }
        }
    }

moves_loop:  // When in check, search starts here

    // Step 13. A small ProbCut idea
    probCutBeta = beta + 470;
    if ((ttData.bound & BOUND_LOWER) && ttData.depth >= depth - 4 && ttData.value >= probCutBeta
        && beta != VALUE_INFINITE && !is_decisive(beta) && is_valid(ttData.value)
        && !is_decisive(ttData.value) && !seekMate)
        return probCutBeta;

    const PieceToHistory* contHist[] = {
      (ss - 1)->continuationHistory, (ss - 2)->continuationHistory, (ss - 3)->continuationHistory,
      (ss - 4)->continuationHistory, (ss - 5)->continuationHistory, (ss - 6)->continuationHistory};


    MovePicker mp(pos, ttData.move, depth, &mainHistory, &lowPlyHistory, &captureHistory, contHist,
                  &sharedHistory, ss->ply);

    value = bestValue;

    int moveCount = 0;

    // Cannon + Knight vs single Rook endgame enhancement (only triggers for CN vs R)
    const bool cnVsR = !PureSearch && pos.count<ROOK>(us) == 0 && pos.count<ROOK>(~us) == 1
                    && pos.count<CANNON>(us) == 1 && pos.count<KNIGHT>(us) == 1
                    && pos.count<CANNON>(~us) == 0 && pos.count<KNIGHT>(~us) == 0;

    // Double Cannon vs single Cannon endgame enhancement (analysis mode only)
    const bool   ccVsC   = !PureSearch && analysisMode && pos.count<ROOK>() == 0
                        && pos.count<KNIGHT>() == 0 && pos.count<CANNON>(us) == 2
                        && pos.count<CANNON>(~us) == 1;
    const Square ccThemK = (!PureSearch && ccVsC) ? pos.king_square(~us) : SQ_NONE;

    Move cnVsRDeferred[4];
    int  cnVsRDeferredCnt       = 0;
    int  cnVsRDeferredIdx       = 0;
    bool searchingCnVsRDeferred = false;

    // Avoid_Chasing: lazily snapshot opponent major pieces already attacked by
    // rootColor on the first non-capture move at this node (zero cost when disabled
    // or when the node cuts off on captures).
    const bool trackChase             = !PureSearch && avoidChasing && us == rootColor;
    Bitboard   oppMajorAttackedBefore = 0;
    bool       chasedSnapReady        = false;

    // Step 14. Loop through all legal moves until no moves remain
    // or a beta cutoff occurs.
    while (true)
    {
        if constexpr (PureSearch)
        {
            move = mp.next_move();
            if (move == Move::none())
                break;
        }
        else if (!searchingCnVsRDeferred)
        {
            move = mp.next_move();
            if (move == Move::none())
            {
                // Only fall back to deferred CN-vs-R defended-Rook trades if no
                // non-losing alternative was found (prevents fake mate scores or
                // missing a saving trade when all other moves lose).
                if (cnVsRDeferredCnt > 0 && (bestValue == -VALUE_INFINITE || is_loss(bestValue)))
                {
                    searchingCnVsRDeferred = true;
                    move                   = cnVsRDeferred[cnVsRDeferredIdx++];
                }
                else
                    break;
            }
        }
        else if (cnVsRDeferredIdx < cnVsRDeferredCnt)
            move = cnVsRDeferred[cnVsRDeferredIdx++];
        else
            break;

        assert(move.is_ok());

        if (PureSearch || !searchingCnVsRDeferred)
        {
            if (move == excludedMove)
                continue;

            // At root obey the "searchmoves" option and skip moves not listed in Root Move List.
            // In MultiPV mode we also skip PV moves that have been already searched.
            if (rootNode && !std::count(rootMoves.begin() + pvIdx, rootMoves.begin() + pvLast, move))
                continue;
        }

        extension  = 0;
        capture    = pos.capture(move);
        movedPiece = pos.moved_piece(move);
        givesCheck = pos.gives_check(move);

        // In CN vs R endgames, defer trading Cannon/Knight for a defended Rook.
        // Never defer checks; deferred trades are only searched as a fallback
        // if every other legal move loses or no other legal move exists.
        if constexpr (!PureSearch)
            if (cnVsR && !searchingCnVsRDeferred && !ss->inCheck && !givesCheck
                && (!rootNode || rootMoves.size() > 1) && capture
                && type_of(pos.piece_on(move.to_sq())) == ROOK
                && (type_of(movedPiece) == CANNON || type_of(movedPiece) == KNIGHT)
                && (pos.attackers_to(move.to_sq(), pos.pieces() ^ move.from_sq()) & pos.pieces(~us)))
            {
                if (cnVsRDeferredCnt < 4)
                    cnVsRDeferred[cnVsRDeferredCnt++] = move;
                continue;
            }

        ss->moveCount = ++moveCount;

        if (rootNode && is_mainthread() && nodes > NODES_LIMIT_OUTPUT)
        {
            main_manager()->updates.onIter({depth, UCIEngine::move(move), moveCount + pvIdx});
        }
        if (PvNode)
            (ss + 1)->pv = nullptr;

        // Calculate new depth for this move
        newDepth = depth - 1;

        int r = reduction(improving, depth, moveCount);

        // Decrease reduction for PvNodes
        if (PvNode)
            r -= 512;

        // Increase reduction for ttPv nodes
        // (*Scaler) Larger values scale well.
        if (ss->ttPv)
            r += 923;

        // Step 15. Pruning at shallow depths.
        // Depth conditions are important for mate finding.
        const bool cnVsRKeyPiece =
          !PureSearch && cnVsR
          && (type_of(movedPiece) == KING || type_of(movedPiece) == CANNON
              || type_of(movedPiece) == KNIGHT);

        // In CC vs C endgames, exempt a quiet double-cannon-on-king-file sacrifice placed
        // orthogonally adjacent to the enemy king from SEE/futility pruning and LMR.
        const bool ccVsCSac =
          !PureSearch && ccVsC && !capture && type_of(movedPiece) == CANNON
          && file_of(move.from_sq()) == file_of(ccThemK)
          && bool(Attacks::PseudoAttacks[KING][ccThemK] & move.to_sq())
          && popcount(pos.pieces(us, CANNON) & file_bb(ccThemK)) == 2;

        // In CC vs C endgames, a quiet cannon move onto the enemy king's file that
        // forms a checking double cannon (the set-up for the sacrifice) is also kept
        // out of LMR / shallow pruning so the follow-up sacrifice line is not missed.
        const bool ccVsCSetup =
          !PureSearch && ccVsC && !capture && givesCheck && type_of(movedPiece) == CANNON
          && file_of(move.from_sq()) != file_of(ccThemK)
          && file_of(move.to_sq()) == file_of(ccThemK)
          && popcount(pos.pieces(us, CANNON) & file_bb(ccThemK)) == 1;
        const bool ccVsCKey = !PureSearch && (ccVsCSac || ccVsCSetup);

        if (!rootNode && pos.major_material(us) && bestValue != -VALUE_INFINITE
            && !is_loss(bestValue) && (PureSearch || (!cnVsRKeyPiece && !ccVsCKey && !ss->ccSacPly)))
        {
            // Skip quiet moves if movecount exceeds our threshold
            if ((PureSearch || !ccVsC) && moveCount >= (3 + depth * depth) / (2 - improving))
                mp.skip_quiet_moves();

            // Reduced depth of the next LMR search
            int lmrDepth = newDepth - r / 1005;

            if (capture || givesCheck)
            {
                const Piece capturedPiece = pos.piece_on(move.to_sq());
                const int   captHist =
                  capture_entry(captureHistory, pos, move, pos.threats_by(ALL_PIECES));

                // Futility pruning for captures
                if (!givesCheck && lmrDepth < 19)
                {
                    Value futilityValue = ss->staticEval + 322 + 331 * lmrDepth
                                        + PieceValue[capturedPiece] + 229 * captHist / 1024;

                    if (futilityValue <= alpha)
                        continue;
                }

                // SEE based pruning for captures and checks.
                int margin = 258 * depth + captHist * 34 / 1024;
                if (!pos.see_ge(move, -margin))
                    continue;
            }
            else if (!ss->followPV || !PvNode)
            {
                int history = (*contHist[0])[movedPiece][move.to_sq()]
                            + (*contHist[1])[movedPiece][move.to_sq()]
                            + sharedHistory.pawn_entry(pos)[movedPiece][move.to_sq()];

                // Continuation history based pruning
                if (history < -3020 * depth)
                    continue;

                history += 74 * mainHistory[us][move.raw()] / 32;

                // (*Scaler): Generally, lower divisors scale well
                lmrDepth += lmr_history(history, depth);

                Value futilityValue =
                  ss->staticEval + 132 * lmrDepth + 107 * (ss->staticEval > alpha) + 313;

                // Futility pruning: parent node
                // (*Scaler): Generally, more frequent futility pruning scales well
                if (!ss->inCheck && lmrDepth < 10 && futilityValue <= alpha)
                {
                    if (bestValue <= futilityValue && !is_win(futilityValue))
                        bestValue = futilityValue;
                    continue;
                }

                lmrDepth = std::max(lmrDepth, 0);

                // Prune moves with negative SEE
                if (!pos.see_ge(move, -35 * lmrDepth * lmrDepth))
                    continue;
            }
        }

        // Step 16. Singular Extensions
        //
        // We check for "only moves": if one move fails high on (alpha, beta) but all
        // others fail low on (alpha-s, beta-s), then that move is singular. Singular
        // moves are extended to better estimate the result of the (putatively)
        // forced line. If it's non-singular, we may do some pruning or reduction.
        //
        // Recursive excluded search is avoided. The `excludedMove` mechanism
        // was historically a hack and remains a bit fragile.
        //
        // (*Scaler) Generally, higher singularBeta (i.e closer to ttValue)
        // and lower extension margins scale well.
        if (!rootNode && move == ttData.move && !excludedMove && depth >= 5 + ss->ttPv
            && is_valid(ttData.value) && !is_decisive(ttData.value) && (ttData.bound & BOUND_LOWER)
            && ttData.depth >= depth - 3 && !is_shuffling(move, ss, pos) && !seekMate)
        {
            Value singularBeta  = ttData.value - (668 + 1069 * (ss->ttPv && !PvNode)) * depth / 1024;
            Depth singularDepth = newDepth / 2;

            ss->excludedMove = move;
            value = search<NonPV, PureSearch>(pos, ss, singularBeta - 1, singularBeta,
                                              singularDepth, cutNode);
            ss->excludedMove = Move::none();

            if (value < singularBeta)
            {
                int corrValAdj   = std::abs(correctionValue) / 265717;
                int doubleMargin = -3 + 230 * PvNode - 173 * !ttCapture - corrValAdj
                                 - 1079 * ttMoveHistory / 134272 - (ss->ply > rootDepth) * 42;
                int tripleMargin = 106 + 300 * PvNode - 263 * !ttCapture + 94 * ss->ttPv
                                 - corrValAdj - (ss->ply > rootDepth) * 60;

                extension =
                  1 + (value < singularBeta - doubleMargin) + (value < singularBeta - tripleMargin);

                depth++;
            }

            // Multi-cut pruning
            // Our ttMove is assumed to fail high based on the bound of the TT entry,
            // and if after excluding the ttMove with a reduced search we fail high
            // over the original beta, we assume this expected cut-node is not
            // singular (multiple moves fail high), and we can prune the whole
            // subtree by returning a softbound.
            else if (value >= beta && !is_decisive(value))
            {
                ttMoveHistory << -396 - 104 * depth;

                if (!ss->inCheck && value > ss->staticEval)
                {
                    const int bonus =
                      std::clamp(int(value - ss->staticEval) * 660 / 1024,
                                 -CORRECTION_HISTORY_LIMIT / 4, CORRECTION_HISTORY_LIMIT / 4);
                    update_correction_history(pos, ss, *this, bonus);
                }

                return value;
            }

            // Negative extensions
            // If other moves failed high over (ttValue - margin) without the
            // ttMove on a reduced search, but we cannot do multi-cut because
            // (ttValue - margin) is lower than the original beta, we do not know
            // if the ttMove is singular or can do a multi-cut, so we reduce the
            // ttMove in favor of other moves based on some conditions:

            // If the ttMove is assumed to fail high over current beta or
            // if we are on a cutNode
            else if (ttData.value >= beta || cutNode)
                extension = -3;
        }

        // When seeking a mate, extend checking moves that got no other extension:
        // forcing lines are then seen at a lower nominal depth, so mates are
        // found with fewer nodes (measured -15..-19% on two mate suites).
        if (seekMate && givesCheck && extension == 0)
            extension = 1;

        u64 nodeCount = rootNode ? u64(nodes) : 0;

        if (trackChase && !capture && !chasedSnapReady) [[unlikely]]
        {
            oppMajorAttackedBefore = major_attacked_bb(pos, rootColor);
            chasedSnapReady        = true;
        }

        // Step 17. Make the move
        do_move(pos, move, st, givesCheck, capture, *ss);

        // Avoid_Chasing: penalize non-capture moves by rootColor that newly attack
        // opponent major pieces (rook, knight, cannon). Shift child search window
        // by +chasePen so child TT entries remain unpolluted and exact.
        Value chasePen = 0;
        if constexpr (!PureSearch)
            if (trackChase && !capture) [[unlikely]]
            {
                const Bitboard newlyChased =
                  major_attacked_bb(pos, rootColor) & ~oppMajorAttackedBefore;
                if (newlyChased)
                {
                    const int rawPen =
                      int(Attack::AvoidChasingRook) * popcount(newlyChased & pos.pieces(~rootColor, ROOK))
                      + int(Attack::AvoidChasingMinor)
                          * popcount(newlyChased & pos.pieces(~rootColor, KNIGHT, CANNON));
                    chasePen = Value(std::min(rawPen, int(Attack::AvoidChasingMaxPenalty)));
                    if (alpha >= VALUE_MATE_IN_MAX_PLY - 1 - chasePen)
                        chasePen = 0;
                }
            }
        const Value cAlpha = (!PureSearch && chasePen && std::abs(alpha) < VALUE_INFINITE
                              && !is_decisive(alpha))
                               ? std::min<Value>(alpha + chasePen, VALUE_MATE_IN_MAX_PLY - 1)
                               : alpha;
        const Value cBeta  = (!PureSearch && chasePen && std::abs(beta) < VALUE_INFINITE
                              && !is_decisive(beta))
                               ? std::min<Value>(beta + chasePen, VALUE_MATE_IN_MAX_PLY - 1)
                               : beta;
        auto apply_chase_penalty = [chasePen](Value v) -> Value {
            if constexpr (PureSearch)
                return v;
            else
                return (chasePen && std::abs(v) < VALUE_INFINITE && !is_decisive(v))
                         ? std::max<Value>(v - chasePen, -VALUE_MATE_IN_MAX_PLY + 1)
                         : v;
        };

        // Add extension to new depth
        newDepth += extension;

        // Step 18. Compute and apply late moves reductions/extensions (LMR)

        if (PvNode || depth > 1)
        {
            // Decrease reduction for PvNodes (*Scaler)
            if (ss->ttPv)
                r -= 2357 + PvNode * 959 + (is_valid(ttData.value) && ttData.value > alpha) * 1114
                   + (ttData.depth >= depth) * (1136 + cutNode * 920);

            // Base reduction offset to compensate for other tweaks
            r += 858;

            r -= moveCount * 64;
            r -= std::abs(correctionValue) / 30382;

            // Increase reduction for cut nodes
            if (cutNode)
                r += 3226 + 1036 * !ttData.move;

            // Increase reduction if ttMove is a capture
            if (ttCapture)
                r += 1553;

            // Increase reduction if next ply has a lot of fail high
            if ((ss + 1)->cutoffCnt > 1)
                r += 259 + 1019 * ((ss + 1)->cutoffCnt > 2) + 1014 * allNode;

            // For first picked move (ttMove) reduce reduction
            else if (move == ttData.move)
                r -= 2711;

            if (capture)
                ss->statScore =
                  962 * int(PieceValue[pos.captured_piece()]) / 128 + *ss->captureEntry;
            else
                ss->statScore =
                  (2044 * mainHistory[us][move.raw()] + 1142 * (*contHist[0])[movedPiece][move.to_sq()]
                   + 1020 * (*contHist[1])[movedPiece][move.to_sq()])
                  / 1024;

            // Decrease/increase reduction for moves with a good/bad history
            r -= ss->statScore * 956 / 8192;

            // In CN vs R endgames, search King/Cannon/Knight maneuvers deeper and reduce Bishop/Advisor shuffles
            if constexpr (!PureSearch)
                if (cnVsR && !capture)
                {
                    if (cnVsRKeyPiece)
                        r -= 2048;
                    else if (type_of(movedPiece) == BISHOP || type_of(movedPiece) == ADVISOR)
                        r += 1024;
                }

            if (!capture && alpha != -VALUE_INFINITE && !is_decisive(alpha))
                r += 3 * std::clamp(alpha - eval, -65, 92);

            // Scale up reductions for expected ALL nodes
            if (allNode)
                r += r * 254 / (256 * depth + 255);

            // When seeking a mate, reduce non-checking moves more and checking moves less
            if (seekMate && r > 0)
                r += (givesCheck ? -r : r) / 4;

            // In CC vs C endgames, do not reduce the double-cannon set-up check or the
            // quiet cannon sacrifice adjacent to the enemy king.
            if constexpr (!PureSearch)
                if (ccVsCKey)
                    r = 0;
        }

        if constexpr (!PureSearch)
            (ss + 1)->ccSacPly = ccVsCSac ? 16 : (ss->ccSacPly ? ss->ccSacPly - 1 : 0);

        // Apply the computed LMR
        if (depth >= 2 && moveCount > 1 && (PureSearch || !ccVsCKey))
        {
            // In general we want to cap the LMR depth search at newDepth, but when
            // reduction is negative, we allow this move a limited search extension
            // beyond the first move depth. To avoid search explosion, extensions
            // are not allowed deep, relative to rootDepth, in the search tree.
            Depth d =
              std::max(1, newDepth + std::min(-r / 1024, ss->ply < 2 * rootDepth ? 2 : 0)) + PvNode;

            ss->reduction = newDepth - d;
            value         = apply_chase_penalty(
              -search<NonPV, PureSearch>(pos, ss + 1, -(cAlpha + 1), -cAlpha, d, true));
            ss->reduction = 0;

            // Do a full-depth search when reduced LMR search fails high
            // (*Scaler) Shallower searches here don't scale well
            if (value > alpha)
            {
                // Adjust full-depth search based on LMR results - if the result was
                // good enough search deeper, if it was bad enough search shallower.
                const bool doDeeperSearch    = d < newDepth && value > bestValue + 59;
                const bool doShallowerSearch = value < bestValue + 9;

                newDepth += doDeeperSearch - doShallowerSearch;

                if (newDepth > d)
                    value = apply_chase_penalty(-search<NonPV, PureSearch>(
                      pos, ss + 1, -(cAlpha + 1), -cAlpha, newDepth, !cutNode));

                // Post LMR continuation history updates
                update_continuation_histories(ss, movedPiece, move.to_sq(), 1525);
            }
        }

        // Step 19. Full-depth search when LMR is skipped
        else if (!PvNode || (moveCount > 1 && (PureSearch || !ccVsCKey)))
        {
            // Increase reduction if ttMove is not present
            if (!ttData.move)
                r += 980;

            // If expected reduction is high, we reduce search depth here
            value = apply_chase_penalty(-search<NonPV, PureSearch>(
              pos, ss + 1, -(cAlpha + 1), -cAlpha,
              (!PureSearch && ccVsCKey) ? newDepth : newDepth - (r > 4075) * (1 + (newDepth > 2)),
              !cutNode));
        }

        // Step 20. For PV nodes only, do a full PV search on the first move
        // or after a fail high, otherwise let the parent node fail low with
        // value <= alpha and try another move.
        if (PvNode && (moveCount == 1 || (!PureSearch && ccVsCKey) || value > alpha))
        {
            (ss + 1)->pv = &pv;
            (ss + 1)->pv->clear();

            // Extend 1-move PVs and moves from transposition table if we are
            // about to dive into qsearch. Decisive score handling improves
            // mate finding and retrograde analysis.
            if ((rootNode && rootDepth >= 2)
                || (move == ttData.move
                    && ((is_valid(ttData.value) && is_decisive(ttData.value) && ttData.depth > 0)
                        || ttData.depth > 1)))
                newDepth = std::max(newDepth, 1);

            if constexpr (PureSearch)
                value = -search<PV, true>(pos, ss + 1, -beta, -alpha, newDepth, false);
            else
                value = apply_chase_penalty(
                  (ss->ply <= 2 && ccVsCKey)
                    ? -search<PV, false>(pos, ss + 1, -VALUE_INFINITE, VALUE_INFINITE, newDepth, false)
                    : -search<PV, false>(pos, ss + 1, -cBeta, -cAlpha, newDepth, false));
        }

        // Step 21. Undo move
        undo_move(pos, move);

        assert(value > -VALUE_INFINITE && value < VALUE_INFINITE);

        // Step 22. Check for a new best move
        // If a stop occurred, the value of the search cannot be trusted,
        // and we return immediately without updating the best move,
        // principal variation or transposition table.
        if (threads.stop.load(std::memory_order_relaxed))
            return VALUE_ZERO;

        if (rootNode)
        {
            RootMove& rm = *std::find(rootMoves.begin(), rootMoves.end(), move);

            rm.effort += nodes - nodeCount;

            u64 N      = nodes - nodeCount;
            u64 E_prev = std::max(u64(1), rm.effort - N);

            // Exponential moving average parameters for root move
            constexpr u64 Scale          = 32;
            constexpr u64 ChiNumerator   = 3;
            constexpr u64 ChiDenominator = 2;   // Chi = 3/2 = 1.5
            constexpr u64 MinWeight      = 12;  // 37.5% minimum weight
            constexpr u64 MaxWeight      = 24;  // 75% maximum weight

            u64 w     = std::clamp((Scale * N * ChiDenominator)
                                     / (N * ChiDenominator + ChiNumerator * E_prev),
                                   MinWeight, MaxWeight);
            u64 w_mss = std::min(w, u64(16));
            i64 v2    = i64(value) * std::abs(value);

            if (rm.averageScore == -VALUE_INFINITE)
                rm.averageScore = value;
            else
                rm.averageScore = Value((value * w + rm.averageScore * (Scale - w)) / Scale);

            if (rm.meanSquaredScore == -VALUE_INFINITE * VALUE_INFINITE)
                rm.meanSquaredScore = value * std::abs(value);
            else
                rm.meanSquaredScore =
                  Value((v2 * w_mss + int64_t(rm.meanSquaredScore) * (Scale - w_mss)) / Scale);

            // PV move or new best move?
            if (moveCount == 1 || value > alpha)
            {
                rm.score = rm.uciScore = value;
                rm.selDepth            = selDepth;
                rm.unset_inexact();

                if (value >= beta)
                {
                    rm.inexactLower = true;
                    rm.uciScore     = beta;
                }
                else if (value <= alpha)
                {
                    rm.inexactUpper = true;
                    rm.uciScore     = alpha;
                }

                rm.pv.resize(1);

                assert((ss + 1)->pv);

                for (Move pvMove : *(ss + 1)->pv)
                    rm.pv.push_back(pvMove);

                // We record how often the best move has been changed in each iteration.
                // This information is used for time management. In MultiPV mode,
                // we must take care to only do this for the first PV line.
                if (moveCount > 1 && !pvIdx)
                    ++bestMoveChanges;
            }
            else
                // All other moves but the PV are set to the lowest value: this
                // is not a problem when sorting because the sort is stable and the
                // move position in the list is preserved -- just the PV is pushed up.
                rm.score = -VALUE_INFINITE;
        }

        // If we have an alternative move equal in value to the current bestmove,
        // we sometimes promote it to bestmove by pretending it just exceeds
        // alpha (but not beta).
        int inc = (value == bestValue && ss->ply + 2 >= rootDepth && (int(nodes) & 14) == 0
                   && !is_win(std::abs(value) + 1));

        if (value + inc > bestValue)
        {
            bestValue = value;

            if (value + inc > alpha)
            {
                bestMove = move;

                // Update PV even in fail-high case
                if (PvNode && !rootNode)
                    ss->pv->update(move, (ss + 1)->pv);

                if (value < beta)
                {
                    // Reduce other moves if we have found at least one score improvement
                    if (depth > 3 && depth < 11 && !is_decisive(value))
                        depth -= 3;

                    assert(depth > 0);
                    alpha = value;  // Update alpha here!
                }
                else
                {
                    // (*Scaler) Infrequent and small updates scale well
                    ss->cutoffCnt += (extension < 2) || PvNode;
                    break;  // Fail high
                }
            }
        }

        // If the move is worse than some previously searched move,
        // remember it, to update its stats later.
        if (move != bestMove && moveCount <= SEARCHEDLIST_CAPACITY)
        {
            if (capture)
                capturesSearched.push_back(move);
            else
                quietsSearched.push_back(move);
        }
    }

    // Step 23. Check for mate and stalemate, otherwise update bestmove/countermove stats

    assert(moveCount || !ss->inCheck || excludedMove || !MoveList<ALL>(pos).size());

    // Adjust best value for fail high cases
    if (!is_decisive(bestValue) && bestValue > beta && alpha != -VALUE_INFINITE
        && !is_decisive(alpha))
        bestValue = (bestValue * depth + beta) / (depth + 1);

    // All legal moves have been searched: if there are no legal moves, it
    // must be a mate or a stalemate (just a fail low score if we are in a
    // singular extension search).
    if (!moveCount)
        bestValue = excludedMove ? alpha
                  : PureSearch   ? mated_in(ss->ply)
                                 : attack_shape_win(mated_in(ss->ply), pos, ss->ply);

    // If there is a move that produces search value greater than alpha,
    // we update the stats of searched moves.
    else if (bestMove)
    {
        update_all_stats(pos, ss, *this, bestMove, prevSq, quietsSearched, capturesSearched,
                         depth + (!ss->inCheck && ss->staticEval <= bestValue), ttData.move);
        if (!PvNode)
            ttMoveHistory << (bestMove == ttData.move ? 799 : -863);
    }

    // Bonus for prior quiet countermove that caused the fail low
    else if (!priorCapture && prevSq != SQ_NONE)
    {
        int bonusScale = -231;
        bonusScale -= (ss - 1)->statScore / 73;
        bonusScale += std::min(62 * depth, 512);
        bonusScale += 152 * ((ss - 1)->moveCount > 13);
        bonusScale += 76 * (!ss->inCheck && bestValue <= ss->staticEval - 166);
        bonusScale += 163 * (!(ss - 1)->inCheck && bestValue <= -(ss - 1)->staticEval - 109);

        bonusScale = std::max(bonusScale, 0);

        // scaledBonus ranges from 0 to roughly 2.3M, overflows happen for
        // multipliers larger than 900
        const int scaledBonus = std::min(148 * depth - 86, 2188) * bonusScale;

        // Without a bonus only the entry with the constant of its own changes. The others stay as
        // they are, and what is not written stays in the caches of the other threads.
        if (!scaledBonus)
        {
            if ((ss - 2)->currentMove.is_ok())
                (*(ss - 2)->continuationHistory)[pos.piece_on(prevSq)][prevSq] << 83;
        }
        else
        {
            update_continuation_histories(ss - 1, pos.piece_on(prevSq), prevSq,
                                          scaledBonus * 192 / 16384);

            mainHistory[~us][((ss - 1)->currentMove).raw()] << scaledBonus * 216 / 32768;

            if (type_of(pos.piece_on(prevSq)) != PAWN)
                sharedHistory.pawn_entry(pos)[pos.piece_on(prevSq)][prevSq]
                  << scaledBonus * 244 / 8192;
        }
    }

    // Bonus for prior capture countermove that caused the fail low
    else if (prevSq != SQ_NONE)
    {
        assert(priorCapture);
        *(ss - 1)->captureEntry << 990;
    }

    if (PvNode)
        bestValue = std::min(bestValue, maxValue);

    // If no good move is found and the previous position was ttPv, then the previous
    // opponent move is probably good and the new position is added to the search tree.
    if (bestValue <= alpha)
        ss->ttPv = ss->ttPv || (ss - 1)->ttPv;

    // Step 24. Write gathered information in transposition table. Note that the
    // static evaluation is saved as it was before correction history.
    if (!excludedMove && !(rootNode && pvIdx))
    {
        if constexpr (PureSearch)
        {
            ttWriter.write(posKey, value_to_tt(bestValue, ss->ply), ss->ttPv,
                           bestValue >= beta    ? BOUND_LOWER
                           : PvNode && bestMove ? BOUND_EXACT
                                                : BOUND_UPPER,
                           moveCount != 0 ? depth : std::min(MAX_PLY - 1, depth + 6), bestMove,
                           unadjustedStaticEval, tt.generation());
        }
        else
        {
            const bool skipR60Mate = is_r60_draw_rule_mate(bestValue, ss->ply, pos.rule60_count());
            ttWriter.write(posKey, skipR60Mate ? VALUE_NONE : value_to_tt(bestValue, ss->ply),
                           ss->ttPv,
                           skipR60Mate          ? BOUND_NONE
                           : bestValue >= beta  ? BOUND_LOWER
                           : PvNode && bestMove ? BOUND_EXACT
                                                : BOUND_UPPER,
                           moveCount != 0 ? depth : std::min(MAX_PLY - 1, depth + 6), bestMove,
                           unadjustedStaticEval, tt.generation());
        }
    }

    // Adjust correction history if the best move is not a capture and
    // the error direction matches whether we are above/below bounds.
    if (!ss->inCheck && !(bestMove && pos.capture(bestMove))
        && (bestValue > ss->staticEval) == bool(bestMove))
    {
        auto bonus =
          std::clamp(int(bestValue - ss->staticEval) * depth * (bestMove ? 12 : 17) / 128,
                     -CORRECTION_HISTORY_LIMIT / 4, CORRECTION_HISTORY_LIMIT / 4);
        update_correction_history(pos, ss, *this, 1091 * bonus / 1024);
    }

    // The search is now complete
    assert(-VALUE_INFINITE < bestValue && bestValue < VALUE_INFINITE);
    return bestValue;
}


// Quiescence search function, which is called by the main search function with
// depth zero, or recursively with further decreasing depth. With depth <= 0, we
// "should" be using static eval only, but tactical moves may confuse the static eval.
// To fight this horizon effect, we implement this qsearch of tactical moves.
// See https://www.chessprogramming.org/Horizon_Effect
// and https://www.chessprogramming.org/Quiescence_Search
template<NodeType nodeType, bool PureSearch>
Value Search::Worker::qsearch(Position& pos, Stack* ss, Value alpha, Value beta) {

    static_assert(nodeType != Root);
    constexpr bool PvNode = nodeType == PV;

    assert(alpha >= -VALUE_INFINITE && alpha < beta && beta <= VALUE_INFINITE);
    assert(PvNode || (alpha == beta - 1));

    assert(ss->ply >= 0 && ss->ply < MAX_PLY + 8);

    auto eval_pos = [&](const Position& p) -> Value {
        if constexpr (PureSearch)
            return Eval::evaluate_pure(network[numaAccessToken], p, accumulatorStack,
                                       refreshTable);
        else
            return evaluate(p);
    };

    PVMoves    pv;
    StateInfo& st = searchStates[ss->ply];

    Key   posKey;
    Move  move, bestMove;
    Value bestValue, value, futilityBase;
    bool  givesCheck, capture;
    int   moveCount;

    // Step 1. Initialize node
    if (PvNode)
    {
        (ss + 1)->pv = &pv;
        ss->pv->clear();
    }

    bestMove    = Move::none();
    ss->inCheck = bool(pos.checkers());
    moveCount   = 0;

    // Used to send selDepth info to GUI (selDepth counts from 1, ply from 0)
    if (PvNode && selDepth < ss->ply + 1)
        selDepth = ss->ply + 1;

    // Step 2. Check for repetition or maximum ply reached
    Value result = VALUE_NONE;
    if (pos.rule_judge(result, ss->ply, &tt))
    {
        if (result == VALUE_DRAW && ss->ply == 1 && avoidRepetition && pos.idle_repetition())
            return Attack::AvoidRepetitionValue;
        return PureSearch ? result : attack_shape_win(result, pos, ss->ply);
    }
    if (result != VALUE_NONE)
    {
        assert(result != VALUE_DRAW);

        if constexpr (PureSearch)
        {
            if (result > VALUE_DRAW)
                alpha = std::max(alpha, VALUE_DRAW);
            else
                beta = std::min(beta, VALUE_DRAW);
        }
        else
        {
            const Color drawWinner =
              (RuleConfig::drawRule == RuleConfig::DrawRule::BLACK_WIN
               || RuleConfig::drawRule == RuleConfig::DrawRule::REP_BLACK_WIN)
                ? BLACK
              : (RuleConfig::drawRule == RuleConfig::DrawRule::RED_WIN
                 || RuleConfig::drawRule == RuleConfig::DrawRule::REP_RED_WIN)
                ? WHITE
                : COLOR_NB;

            // 2 fold result is mate for us, the only chance for the opponent is to get a draw
            // We can guarantee to get at least a draw score during searching for that line
            if (result > VALUE_DRAW)
            {
                if (drawWinner != ~pos.side_to_move())
                    alpha = std::max(alpha, VALUE_DRAW);
            }
            // 2 fold result is mated for us, the only chance for us is to get a draw
            // We can guarantee to get no more than a draw score during searching for that line
            else if (drawWinner != pos.side_to_move())
                beta = std::min(beta, VALUE_DRAW);
        }

        if (alpha >= beta)
            return alpha;
    }

    if (ss->ply >= MAX_PLY)
        return !ss->inCheck ? eval_pos(pos) : VALUE_DRAW;

    assert(0 <= ss->ply && ss->ply < MAX_PLY);

    // Step 3. Transposition table lookup
    posKey                         = pos.key();
    auto [ttHit, ttData, ttWriter] = tt.probe(posKey);

    assert(ttHit || (ttData.move == Move::none() && ttData.value == VALUE_NONE));

    ss->ttHit    = ttHit;
    ttData.value = value_from_tt(ttData.value, ss->ply, pos.rule60_count());

    // Return exact verified CheckMateSolver proof entries in qsearch too.
    if constexpr (!PureSearch)
        if (ttHit && ttData.depth == MAX_PLY - 1 && ttData.bound == BOUND_EXACT
            && is_decisive(ttData.value))
        {
            if (PvNode && ttData.move && pos.legal(ttData.move))
            {
                ss->pv->clear();
                ss->pv->push_back(ttData.move);
            }
            return ttData.value;
        }

    // At non-PV nodes we check for an early TT cutoff
    if (!PvNode && ttData.depth >= DEPTH_QS && is_valid(ttData.value)
        && (ttData.bound & (ttData.value >= beta ? BOUND_LOWER : BOUND_UPPER)))
        return ttData.value;

    // Step 4. Static evaluation of the position
    Value unadjustedStaticEval = VALUE_NONE;
    if (ss->inCheck)
        bestValue = futilityBase = -VALUE_INFINITE;
    else
    {
        const auto correctionValue = correction_value(*this, pos, ss);

        // Never assume anything about values stored in TT
        unadjustedStaticEval = is_valid(ttData.eval) ? ttData.eval : eval_pos(pos);
        ss->staticEval = bestValue =
          to_corrected_static_eval(unadjustedStaticEval, correctionValue);

        // ttValue can be used as a better position evaluation
        if (is_valid(ttData.value) && !is_decisive(ttData.value)
            && (ttData.bound & (ttData.value > bestValue ? BOUND_LOWER : BOUND_UPPER)))
            bestValue = ttData.value;

        // Stand pat. Return immediately if static value is at least beta
        if (bestValue >= beta)
        {
            assert(!is_decisive(bestValue));
            bestValue = (464 * bestValue + 560 * beta) / 1024;

            if (!ss->ttHit)
                ttWriter.write(posKey, VALUE_NONE, false, BOUND_NONE, DEPTH_UNSEARCHED,
                               Move::none(), unadjustedStaticEval, tt.generation());
            return bestValue;
        }

        if (bestValue > alpha)
            alpha = bestValue;

        futilityBase = ss->staticEval + 219;
    }

    const PieceToHistory* contHist[] = {(ss - 1)->continuationHistory};

    Square prevSq = ((ss - 1)->currentMove).is_ok() ? ((ss - 1)->currentMove).to_sq() : SQ_NONE;

    // Initialize a MovePicker object for the current position, and prepare
    // to search the moves. We presently use two stages of move generator in
    // quiescence search: captures, or evasions only when in check.
    MovePicker mp(pos, ttData.move, DEPTH_QS, &mainHistory, &lowPlyHistory, &captureHistory,
                  contHist, &sharedHistory, ss->ply);

    // Step 5. Loop through all legal moves until no moves remain
    // or a beta cutoff occurs.
    while ((move = mp.next_move()) != Move::none())
    {
        assert(move.is_ok());

        givesCheck = pos.gives_check(move);
        capture    = pos.capture(move);

        moveCount++;

        // Step 6. Pruning
        if (bestValue != -VALUE_INFINITE && !is_loss(bestValue))
        {
            // Futility pruning and moveCount pruning
            if (!givesCheck && move.to_sq() != prevSq && futilityBase != -VALUE_INFINITE
                && !is_loss(futilityBase))
            {
                if (moveCount > 2)
                    continue;

                Value futilityValue = futilityBase + PieceValue[pos.piece_on(move.to_sq())];

                // If static eval + value of piece we are going to capture is
                // much lower than alpha, we can prune this move.
                if (futilityValue <= alpha)
                {
                    bestValue = std::max(bestValue, futilityValue);
                    continue;
                }

                // If static exchange evaluation is low enough, we can prune
                if (!pos.see_ge(move, alpha - futilityBase))
                {
                    bestValue = std::max(bestValue, std::min(alpha, futilityBase));
                    continue;
                }
            }

            // Skip non-captures
            if (!capture)
                continue;

            // Do not search moves with bad enough SEE values
            if (!pos.see_ge(move, -106))
                continue;
        }

        // Step 7. Make and search the move
        do_move(pos, move, st, givesCheck, capture, *ss);

        value = -qsearch<nodeType, PureSearch>(pos, ss + 1, -beta, -alpha);
        undo_move(pos, move);

        assert(value > -VALUE_INFINITE && value < VALUE_INFINITE);

        // Step 8. Check for a new best move
        if (value > bestValue)
        {
            bestValue = value;

            if (value > alpha)
            {
                bestMove = move;

                // Update pv even in fail-high case
                if (PvNode)
                    ss->pv->update(move, (ss + 1)->pv);

                if (value < beta)  // Update alpha here!
                    alpha = value;
                else
                    break;  // Fail high
            }
        }
    }

    // Step 9. Check for mate and stalemate
    // All legal moves have been searched. A special case: if no legal
    // moves were found, it is checkmate.
    if (!moveCount && (ss->inCheck || !MoveList<QUIETS>(pos).size()))
    {
        assert(!MoveList<ALL>(pos).size());
        return PureSearch ? mated_in(ss->ply)
                          : attack_shape_win(mated_in(ss->ply), pos, ss->ply);
    }

    if (!is_decisive(bestValue) && bestValue > beta)
        bestValue = (477 * bestValue + 547 * beta) / 1024;

    // Step 10. Save gathered info in transposition table. The static evaluation
    // is saved as it was before adjustment by correction history.
    if constexpr (PureSearch)
    {
        ttWriter.write(posKey, value_to_tt(bestValue, ss->ply), ttData.is_pv,
                       bestValue >= beta ? BOUND_LOWER : BOUND_UPPER, DEPTH_QS, bestMove,
                       unadjustedStaticEval, tt.generation());
    }
    else
    {
        const bool skipR60Mate = is_r60_draw_rule_mate(bestValue, ss->ply, pos.rule60_count());
        ttWriter.write(posKey, skipR60Mate ? VALUE_NONE : value_to_tt(bestValue, ss->ply),
                       ttData.is_pv,
                       skipR60Mate ? BOUND_NONE : (bestValue >= beta ? BOUND_LOWER : BOUND_UPPER),
                       DEPTH_QS, bestMove, unadjustedStaticEval, tt.generation());
    }

    // The search is now complete
    assert(-VALUE_INFINITE < bestValue && bestValue < VALUE_INFINITE);
    return bestValue;
}

int Search::Worker::reduction(bool i, Depth d, int mn) const {
    const unsigned reductionScale = reductions[d] * reductions[mn];
    return reductionScale + !i * reductionScale * 165 / 512 + 1931;
}

// elapsed() returns the time elapsed since the search started. If the
// 'nodestime' option is enabled, it will return the count of nodes searched
// instead. This function is called to check whether the search should be
// stopped based on predefined thresholds like time limits or nodes searched.
TimePoint Search::Worker::elapsed() const {
    return main_manager()->tm.elapsed([this]() { return threads.nodes_searched(); });
}


// Evaluate the current position of the game tree, from the point of view of
// the side to move.
Value Search::Worker::evaluate(const Position& pos) {
    Value v = Eval::evaluate(network[numaAccessToken], pos, accumulatorStack, refreshTable);
    if (!evalShaping) [[likely]]
        return v;
    if (Attack::bare_king(attackMode))
        return attack_shape_eval(v, pos);
    return avoidExchange ? avoid_exchange_eval(v, pos) : v;
}

int Search::Worker::major_piece_weight(const Position& pos, Color c) {
    return int(Attack::AvoidExchangeRook) * pos.count<ROOK>(c)
         + int(Attack::AvoidExchangeMinor) * (pos.count<KNIGHT>(c) + pos.count<CANNON>(c));
}

// Bitboard of ~c's major pieces (rook, knight, cannon) currently attacked by
// any non-king piece belonging to c.
Bitboard Search::Worker::major_attacked_bb(const Position& pos, Color c) {
    Bitboard       majors   = pos.pieces(~c, ROOK, KNIGHT, CANNON);
    const Bitboard ourAtt   = pos.pieces(c) ^ pos.pieces(c, KING);
    Bitboard       attacked = 0;
    while (majors)
    {
        const Square s = pop_lsb(majors);
        if (pos.attackers_to(s) & ourAtt)
            attacked |= s;
    }
    return attacked;
}

// Avoid_Exchange: penalizes lines where both sides trade major pieces (rooks,
// knights, cannons) relative to the root position. Free captures (ourLost == 0)
// and forced recaptures of a piece already lost before the root (ourLost == 0)
// incur zero penalty; forced exchanges during search remain preferred over
// losing a full piece because the penalty is capped below minor-piece value.
Value Search::Worker::avoid_exchange_eval(Value v, const Position& pos) const {
    const int ourLost = std::max(0, rootMajorOur - major_piece_weight(pos, rootColor));
    const int oppLost = std::max(0, rootMajorOpp - major_piece_weight(pos, ~rootColor));
    const int traded  = std::min(ourLost, oppLost);
    if (traded == 0)
        return v;

    const int   penalty = std::min(traded, int(Attack::AvoidExchangeMaxPenalty));
    const Color stm     = pos.side_to_move();
    Value       e       = stm == rootColor ? v : -v;  // root side's point of view
    e                   = std::max(e - penalty, -VALUE_MATE_IN_MAX_PLY + 1);
    return stm == rootColor ? e : -e;
}


AttackMode Search::Attack::parse(const OptionsMap& options) {
    const Option& o = options["Attack Mode"];
    return o == "BareKing"          ? AttackMode::BARE_KING
         : o == "HumanLike"         ? AttackMode::HUMAN_LIKE
         : o == "HumanLikeBareKing" ? AttackMode::HUMAN_LIKE_BARE_KING
         : o == "HumanKiller"       ? (killerFull ? AttackMode::BEST_MOVE
                                                  : AttackMode::HUMAN_LIKE)
         : o == "HumanSweeper"      ? (killerFull ? AttackMode::BARE_KING
                                                  : AttackMode::HUMAN_LIKE)
         : o == "ForcedDraw"        ? AttackMode::FORCED_DRAW
         : o == "IronPawn"          ? AttackMode::IRON_PAWN
                                    : AttackMode::BEST_MOVE;
}


// Bare King: reshape a static evaluation (side-to-move units). Once the root
// side is clearly winning, every opponent piece already captured adds a fixed
// bonus, while the NNUE evaluation keeps half of its slope so that the engine
// still values its own material and keeps making progress between captures.
Value Search::Worker::attack_shape_eval(Value v, const Position& pos) const {
    const Color stm = pos.side_to_move();
    Value       e   = stm == rootColor ? v : -v;  // root side's point of view

    if (e >= Attack::Threshold)
    {
        const int captured = 16 - pos.count<ALL_PIECES>(~rootColor);  // 15 non-king pieces at most
        e = Attack::Threshold + (e - Attack::Threshold) / 2 + Attack::PieceBonus * captured;
        e = std::min(e, VALUE_MATE_IN_MAX_PLY - 1);
    }
    return stm == rootColor ? e : -e;
}


// Bare King: a win (board mate, no legal moves or rule verdict) for the root
// side against a king that still has defenders is converted into a plateau
// value just above the shaped evaluation, so that capturing one more piece is
// always preferred, while the mate is still preferred over shuffling. Wins for
// the opponent and wins against a bare king keep their real mate score.
Value Search::Worker::attack_shape_win(Value v, const Position& pos, int ply) const {
    if (!Attack::bare_king(attackMode))
        return v;

    const Color stm     = pos.side_to_move();
    const bool  rootWin = stm == rootColor ? is_win(v) : is_loss(v);
    if (!rootWin || pos.count<ALL_PIECES>(~rootColor) <= 1)
        return v;

    const int   captured = 16 - pos.count<ALL_PIECES>(~rootColor);
    const Value e        = Attack::Threshold + Attack::PieceBonus * captured
                  + Attack::EarlyMateBonus - std::min(ply, 96) / 4;
    return stm == rootColor ? e : -e;
}

namespace {

// Adjusts a mate score from "plies to mate from the root" to
// "plies to mate from the current position". Standard scores are unchanged.
// The function is called before storing a value in the transposition table.
Value value_to_tt(Value v, int ply) { return is_win(v) ? v + ply : is_loss(v) ? v - ply : v; }

// Returns true when a decisive score under DrawAsBlackWin/DrawAsRedWin could only
// have been reached at or past the 60-move natural limit. Such scores depend on
// rule60_count() (not part of the TT key) and must not be stored in TT to prevent
// false mate cutoffs on lower-rule60 paths.
bool is_r60_draw_rule_mate(Value v, int ply, int r60c) {
    if ((RuleConfig::drawRule != RuleConfig::DrawRule::BLACK_WIN
         && RuleConfig::drawRule != RuleConfig::DrawRule::RED_WIN)
        || !is_decisive(v) || RuleConfig::rule60Limit >= RuleConfig::RULE60_UNLIMITED)
        return false;
    return r60c + (VALUE_MATE - std::abs(v) - ply) >= RuleConfig::rule60Limit;
}


// Inverse of value_to_tt(): it adjusts a mate score from the transposition
// table (which refers to the plies to mate/be mated from current position) to
// "plies to mate/be mated from the root". However, to avoid potentially false
// mate scores related to the 60 moves rule and the graph history interaction,
// we return the highest non-mate score instead.
Value value_from_tt(Value v, int ply, int r60c) {

    if (!is_valid(v))
        return VALUE_NONE;

    // Handle win
    if (is_win(v))
        // Downgrade a potentially false mate score. With the Sixty Move Rule
        // off rule60Limit is unlimited, so no mate can be false and nothing
        // is downgraded.
        return VALUE_MATE - v > RuleConfig::rule60Limit - r60c ? VALUE_MATE_IN_MAX_PLY - 1
                                                               : v - ply;

    // Handle loss
    if (is_loss(v))
        // Downgrade a potentially false mate score.
        return VALUE_MATE + v > RuleConfig::rule60Limit - r60c ? VALUE_MATED_IN_MAX_PLY + 1
                                                               : v + ply;

    return v;
}


// Updates stats at the end of search() when a bestMove is found
void update_all_stats(const Position& pos,
                      Stack*          ss,
                      Search::Worker& workerThread,
                      Move            bestMove,
                      Square          prevSq,
                      SearchedList&   quietsSearched,
                      SearchedList&   capturesSearched,
                      Depth           depth,
                      Move            ttMove) {

    CapturePieceToHistory& captureHistory = workerThread.captureHistory;
    const Bitboard         threats        = pos.threats_by(ALL_PIECES);

    int bonus =
      std::min(161 * depth - 87, 1608) + 331 * (bestMove == ttMove) + (ss - 1)->statScore / 32;
    int malus = std::min(859 * depth - 149, 2041);

    // Important: don't remove the cast to a 64-bit number else the multiplication
    // can overflow on 32-bit platforms which would change the bench signature
    bonus += int(bonus * u64(quietsSearched.size() + capturesSearched.size()) / 256);

    if (!pos.capture(bestMove))
    {
        update_quiet_histories(pos, ss, workerThread, bestMove, bonus * 893 / 1024);

        // Decrease stats for all non-best quiet moves
        int actualMalus = malus * 1108 / 1024;
        for (Move move : quietsSearched)
        {
            actualMalus = actualMalus * 955 / 1024;
            update_quiet_histories(pos, ss, workerThread, move, -actualMalus);
        }
    }
    else
    {
        // Increase stats for the best move in case it was a capture move
        capture_entry(captureHistory, pos, bestMove, threats) << bonus * 1469 / 1024;
    }

    // Extra penalty for a quiet early move that was not a TT move in
    // previous ply when it gets refuted.
    if ((ss - 1)->moveCount == 1 + (ss - 1)->ttHit && !pos.captured_piece())
        update_continuation_histories(ss - 1, pos.piece_on(prevSq), prevSq, -malus * 620 / 1024);

    // Decrease stats for all non-best capture moves
    for (const Move move : capturesSearched)
        capture_entry(captureHistory, pos, move, threats) << -malus * 1467 / 1024;
}


// Updates the continuation histories for the move pairs formed by
// the current move and the moves played in previous plies.
void update_continuation_histories(Stack* ss, Piece pc, Square to, int bonus) {
    static constexpr std::array<ConthistBonus, 6> conthist_bonuses = {
      {{1, 538}, {2, 319}, {3, 146}, {4, 260}, {5, 64}, {6, 221}}};

    int positiveCount = 0;

    for (const auto [i, weight] : conthist_bonuses)
    {
        // Only update the first 2 continuation histories if we are in check
        if (ss->inCheck && i > 2)
            break;

        if (((ss - i)->currentMove).is_ok())
        {
            auto& historyEntry = (*(ss - i)->continuationHistory)[pc][to];
            if (historyEntry > 0)
                positiveCount++;

            // Scale up the update for consistently positive history
            const int multiplier = 98 + 4 * positiveCount;
            historyEntry << bonus * weight * multiplier / 65536 + 83 * (i < 2);
        }
    }
}

// Updates move sorting heuristics

void update_quiet_histories(
  const Position& pos, Stack* ss, Search::Worker& workerThread, Move move, int bonus) {

    Color us = pos.side_to_move();
    workerThread.mainHistory[us][move.raw()] << bonus;  // Untuned to prevent duplicate effort

    if (ss->ply < LOW_PLY_HISTORY_SIZE)
        workerThread.lowPlyHistory[ss->ply][move.raw()] << bonus * 700 / 1024;

    update_continuation_histories(ss, pos.moved_piece(move), move.to_sq(), bonus * 964 / 1024);

    workerThread.sharedHistory.pawn_entry(pos)[pos.moved_piece(move)][move.to_sq()]
      << bonus * (bonus > -7 ? 913 : 561) / 1024;
}
}

// Function to detect when we are out of available time and stop the search,
// and to print debug info.
void SearchManager::poll_cloud_egtb(Search::Worker& worker) {
    if (!worker.limits.egtbGen || egtbLogged)
        return;

    std::string moveStr;
    bool        fromCache = false;
    if (!CloudEGTB::poll_result(worker.limits.egtbGen, moveStr, fromCache))
        return;

    egtbLogged = true;
    if (moveStr.empty())
        return;

    // Reject if the move is locally banned by repetition/perpetual rules.
    const auto& bans = worker.limits.egtbRuleBans;
    if (std::find(bans.begin(), bans.end(), moveStr) != bans.end())
        return;

    // Match against worker.rootMoves (already legal and filtered by searchmoves/banmoves),
    // avoiding any mutation or read of worker.rootPos while mid-search.
    Move found = Move::none();
    for (const auto& rm : worker.rootMoves)
        if (!rm.pv.empty() && UCIEngine::move(rm.pv[0]) == moveStr)
        {
            found = rm.pv[0];
            break;
        }
    if (found == Move::none())
        return;

    sync_cout << "info string CloudEGTB (" << (worker.limits.egtbUseDTC ? "DTC" : "DTM")
              << (fromCache ? ", cache" : "") << "): " << moveStr << sync_endl;

    // In go infinite or MultiPV > 1: log the hint only, do not interrupt analysis.
    if (worker.limits.infinite || usize(worker.options["MultiPV"]) > 1)
        return;

    egtbMove = found;
    if (!ponder)
        worker.threads.stop = true;
}

void SearchManager::maybe_start_check_mate_solver(Search::Worker& worker, Depth depth) {
    if (depth < 12 || worker.rootMoves.empty())
        return;

    // Phase 1: Root consecutive-check mate solver
    if (!checkMateEvaluated)
    {
        checkMateEvaluated = true;

        const Value bestS = worker.rootMoves[0].score;
        if (is_win(bestS) || bestS > 150)
            return;

        const Value staticEval = worker.evaluate(worker.rootPos);
        if (std::min(staticEval, bestS) > -250)
            return;

        std::vector<Move> allowed;
        allowed.reserve(worker.rootMoves.size());
        for (const auto& rm : worker.rootMoves)
            if (!rm.pv.empty())
                allowed.push_back(rm.pv[0]);

        if (!CheckMateSolver::matches_position(worker.rootPos, allowed))
            return;

        checkMateSolver.start(worker.rootPos.fen(), allowed, worker.threads.stop, false);
        return;
    }

    // Reap a completed background solver thread that found no mate
    if (checkMateSolver.started())
    {
        if (!checkMateSolver.is_finished() || checkMateSolver.has_result())
            return;
        checkMateSolver.stop_and_join();
        checkMateRootDone = true;
    }

    // Phase 2: PV Relay — launch compact solver shots on attacker-to-move
    // sub-positions along the main search PV, writing verified mates to Hash.
    if (!checkMateRootDone || checkMateRelayCount >= 8 || is_win(worker.rootMoves[0].score))
        return;

    const auto& pv =
      worker.rootMoves[0].pv.size() >= 4 ? worker.rootMoves[0].pv : worker.rootMoves[0].previousPV;
    if (pv.size() < 4)
        return;

    const size_t           maxPly = std::min<size_t>(pv.size(), 18);
    Position               tp;
    std::vector<StateInfo> tsts(maxPly + 2);
    tp.set(worker.rootPos.fen(), &tsts[0]);

    struct RelayCand {
        Key               key;
        std::string       fen;
        std::vector<Move> allowed;
        bool              afterCapture;
    };
    std::vector<RelayCand> cands;

    for (size_t i = 0; i < maxPly; ++i)
    {
        const Move m = pv[i];
        if (!m.is_ok() || !MoveList<ALL>(tp).contains(m))
            break;
        const bool wasCapture = tp.capture(m);
        tp.do_move(m, tsts[i + 1]);

        const size_t ply = i + 1;
        if (ply >= 4 && (ply & 1U) == 0 && tp.rule60_count() < 120)
        {
            const Key k = tp.key();
            if (std::find(checkMateRelayTriedKeys.begin(), checkMateRelayTriedKeys.end(), k)
                != checkMateRelayTriedKeys.end())
                continue;

            std::vector<Move> subAllowed;
            for (const auto& lm : MoveList<ALL>(tp))
                subAllowed.push_back(lm);

            if (CheckMateSolver::matches_position(tp, subAllowed))
                cands.push_back({k, tp.fen(), std::move(subAllowed), wasCapture});
        }
    }

    if (cands.empty())
        return;

    // Prefer the earliest post-capture attacker-to-move PV node (where an
    // irreversible capture simplified the tree while staying on the forced line).
    size_t pick = 0;
    for (size_t idx = 0; idx < cands.size(); ++idx)
    {
        if (cands[idx].afterCapture)
        {
            pick = idx;
            break;
        }
    }
    auto& chosen = cands[pick];
    checkMateRelayTriedKeys.push_back(chosen.key);
    ++checkMateRelayCount;
    checkMateSolver.start(chosen.fen, chosen.allowed, worker.threads.stop, true);
}

void SearchManager::store_check_mate_pv_to_tt(Search::Worker&          worker,
                                              const std::string&       fen,
                                              const std::vector<Move>& pv,
                                              bool                     isAttacker) {
    if (pv.empty())
        return;

    Position               tp;
    std::vector<StateInfo> tsts(pv.size() + 2);
    tp.set(fen, &tsts[0]);
    for (size_t i = 0; i < pv.size(); ++i)
    {
        const int   remPlies     = int(pv.size() - i);
        const bool  attackerTurn = isAttacker ? (i % 2 == 0) : (i % 2 == 1);
        const Value val          = attackerTurn ? mate_in(remPlies) : mated_in(remPlies);
        auto [ttHit, ttData, ttWriter] = worker.tt.probe(tp.key());
        (void) ttHit;
        (void) ttData;
        ttWriter.write(tp.key(), val, true, BOUND_EXACT, Depth(MAX_PLY - 1), pv[i], VALUE_NONE,
                       worker.tt.generation());
        tp.do_move(pv[i], tsts[i + 1]);
    }
}

bool SearchManager::apply_check_mate_pv(Search::Worker&          worker,
                                        const std::vector<Move>& pv,
                                        bool                     isAttacker) {
    if (pv.empty())
        return false;

    auto it = std::find(worker.rootMoves.begin(), worker.rootMoves.end(), pv[0]);
    if (it == worker.rootMoves.end())
        return false;

    // Store the entire verified PV into the main TranspositionTable (Hash) so
    // subsequent positions along the line immediately hit exact mate entries.
    store_check_mate_pv_to_tt(worker, worker.rootPos.fen(), pv, isAttacker);

    const int   matePlies = int(pv.size());
    const Value mateVal   = isAttacker ? mate_in(matePlies) : mated_in(matePlies);

    it->score = it->uciScore = it->previousScore = mateVal;
    it->selDepth                                 = std::max(it->selDepth, matePlies);
    it->unset_inexact();
    it->pv.clear();
    for (Move m : pv)
        if (int(it->pv.size()) < MAX_PLY)
            it->pv.push_back(m);
    it->previousPV = it->pv;

    if (it != worker.rootMoves.begin())
        std::rotate(worker.rootMoves.begin(), it, it + 1);

    worker.rootDepth = std::max(worker.rootDepth, Depth(matePlies));
    checkMateFound   = true;

    sync_cout << "info string CheckMateSolver: verified "
              << (isAttacker ? "mate in " : "mated in ") << ((matePlies + 1) / 2) << " ("
              << matePlies << " plies)" << sync_endl;
    output_pv(worker, worker.threads, worker.tt, worker.rootDepth);
    return true;
}

bool SearchManager::try_cached_check_mate(Search::Worker& worker) {
    if (worker.rootMoves.empty())
        return false;

    std::vector<Move> allowed;
    allowed.reserve(worker.rootMoves.size());
    for (const auto& rm : worker.rootMoves)
        if (!rm.pv.empty())
            allowed.push_back(rm.pv[0]);

    std::vector<Move> pv;
    bool              isAttacker = true;
    if (!checkMateSolver.try_cached_proof(worker.rootPos, allowed, pv, isAttacker))
        return false;

    return apply_check_mate_pv(worker, pv, isAttacker);
}

bool SearchManager::poll_check_mate_solver(Search::Worker& worker) {
    std::vector<Move> pv;
    std::string       fen;
    bool              isRelay = false;
    if (!checkMateSolver.poll_result(pv, fen, isRelay) || pv.empty())
        return false;

    checkMateReady.store(false, std::memory_order_release);

    if (isRelay)
    {
        store_check_mate_pv_to_tt(worker, fen, pv, true);
        checkMateSolver.stop_and_join();
        checkMateRootDone = true;
        const int matePlies = int(pv.size());
        sync_cout << "info string CheckMateSolver: relay proved mate in " << ((matePlies + 1) / 2)
                  << " (" << matePlies << " plies) from PV" << sync_endl;
        return false;
    }

    return apply_check_mate_pv(worker, pv);
}

void SearchManager::check_time(Search::Worker& worker) {

    if (--callsCnt > 0)
        return;

    // When using nodes, ensure checking rate is not lower than 0.1% of nodes
    callsCnt = worker.limits.nodes ? int(std::min(worker.limits.nodes / 1024, u64(512))) : 512;

    if (worker.limits.egtbGen)
        poll_cloud_egtb(worker);

    if (worker.limits.infinite && !ponder && !checkMateFound)
    {
        if (checkMateSolver.has_result())
            checkMateReady.store(true, std::memory_order_release);
        else if (checkMateSolver.started() && checkMateSolver.is_finished())
            maybe_start_check_mate_solver(worker, worker.rootDepth);
    }

    static TimePoint lastInfoTime = now();

    TimePoint elapsed = tm.elapsed([&worker]() { return worker.threads.nodes_searched(); });
    TimePoint tick    = worker.limits.startTime + elapsed;

    if (tick - lastInfoTime >= 1000)
    {
        lastInfoTime = tick;
        dbg_print();
    }

    // We should not stop pondering until told so by the GUI
    if (ponder)
        return;

    if (egtbMove != Move::none()
        || (worker.limits.use_time_management() && (elapsed > tm.maximum() || stopOnPonderhit))
        || (worker.limits.movetime && elapsed >= worker.limits.movetime)
        || (worker.limits.nodes && worker.threads.nodes_searched() >= worker.limits.nodes))
        worker.threads.stop = true;
}

namespace {

// Returns the Rook+bottom-pawn side if `pos` is the exact "車底卒 vs 馬炮單仕"
// endgame (1 Rook + 1 bottom-rank Pawn with no other pieces vs 1 Knight + 1 Cannon
// + 1 Advisor with no other pieces), or COLOR_NB otherwise.
Color rook_bottom_pawn_vs_nca_side(const Position& pos) {
    for (Color rp : {WHITE, BLACK})
    {
        const Color def = ~rp;
        if (pos.count<ROOK>(rp) == 1 && pos.count<PAWN>(rp) == 1 && pos.count<KNIGHT>(rp) == 0
            && pos.count<CANNON>(rp) == 0 && pos.count<ADVISOR>(rp) == 0
            && pos.count<BISHOP>(rp) == 0 && pos.count<ROOK>(def) == 0
            && pos.count<KNIGHT>(def) == 1 && pos.count<CANNON>(def) == 1
            && pos.count<ADVISOR>(def) == 1 && pos.count<BISHOP>(def) == 0
            && pos.count<PAWN>(def) == 0)
        {
            const Rank bottomRank = (rp == WHITE ? RANK_9 : RANK_0);
            if (rank_of(lsb(pos.pieces(rp, PAWN))) == bottomRank)
                return rp;
        }
    }
    return COLOR_NB;
}

// Analysis-only display correction: when a deep exact PV enters the exact
// "車底卒 vs 馬炮單仕" endgame and holds that material with zero captures all the
// way to the end of the PV for at least 16 consecutive plies, damp the overvalued
// Rook+bottom-pawn score to VALUE_DRAW (0 cp) for display only without altering
// the search tree or affecting normal gameplay.
bool is_rp_vs_nca_fortress_pv(Position&                pos,
                              const std::vector<Move>& pvMoves,
                              Value                    v) {
    if (pvMoves.size() < 16 || is_decisive(v) || v == VALUE_ZERO)
        return false;

    const Color rootStm = pos.side_to_move();
    Color       rpSide  = rook_bottom_pawn_vs_nca_side(pos);
    int         hold    = 0;

    std::vector<StateInfo> states(pvMoves.size());
    std::vector<Move>      played;
    played.reserve(pvMoves.size());

    for (usize k = 0; k < pvMoves.size(); ++k)
    {
        const Move m = pvMoves[k];
        if (!m.is_ok() || !MoveList<ALL>(pos).contains(m))
            break;

        pos.do_move(m, states[k]);
        played.push_back(m);

        const Color cur = rook_bottom_pawn_vs_nca_side(pos);
        if (cur != COLOR_NB)
        {
            if (rpSide == COLOR_NB)
            {
                rpSide = cur;
                hold   = 0;
            }
            else if (cur == rpSide)
                ++hold;
            else
            {
                rpSide = COLOR_NB;
                hold   = 0;
            }
        }
        else if (rpSide != COLOR_NB)
        {
            // Material changed (e.g. a piece was captured): not a static fortress.
            rpSide = COLOR_NB;
            hold   = 0;
        }
    }

    for (usize k = played.size(); k > 0; --k)
        pos.undo_move(played[k - 1]);

    if (rpSide == COLOR_NB || hold < 16)
        return false;

    // Only damp when the score favors the Rook + bottom-pawn side.
    return (rpSide == rootStm) ? (v > VALUE_ZERO) : (v < VALUE_ZERO);
}

// Analysis-only display correction for trapped-cage fortresses: if the PV ends
// with >= 16 consecutive idle plies (no captures, no pawn moves, cage intact),
// re-evaluate the PV endpoint with BOTH trapped pieces and essential pinned
// guardian pieces stripped. When the truly free pieces outside the cage cannot
// force a win, damp the inflated score instead of reporting a false 100% win.
Value adjust_trapped_fortress_pv(Position&                    pos,
                                 const Eval::NNUE::Network&   network,
                                 const std::vector<Move>&     pvMoves,
                                 Value                        v) {
    if (!FortressConfig::active || pvMoves.size() < 16 || is_decisive(v) || v == VALUE_ZERO)
        return v;

    const Color rootStm  = pos.side_to_move();
    const Color trappedC = FortressConfig::trappedColor;
    const Color attacker = ~trappedC;
    const bool  favorsAttacker = (attacker == rootStm) ? (v > VALUE_ZERO) : (v < VALUE_ZERO);
    if (!favorsAttacker)
        return v;

    std::vector<StateInfo> states(pvMoves.size());
    std::vector<Move>      played;
    played.reserve(pvMoves.size());

    int      prevPieces   = pos.count<ALL_PIECES>();
    Bitboard prevPawns    = pos.pieces(PAWN);
    int      idlePlies    = 0;
    Value    result       = v;
    bool     hasIdleCheck = false;

    for (usize k = 0; k < pvMoves.size(); ++k)
    {
        const Move m = pvMoves[k];
        if (!m.is_ok() || !MoveList<ALL>(pos).contains(m))
            break;

        pos.do_move(m, states[k]);
        played.push_back(m);

        const int      curPieces = pos.count<ALL_PIECES>();
        const Bitboard curPawns  = pos.pieces(PAWN);
        const Bitboard cage      = FortressConfig::cageBB;
        const bool     cageIntact =
          (pos.pieces(attacker, PAWN) & FortressConfig::barrierPawns)
            == FortressConfig::barrierPawns
          && popcount(pos.pieces(trappedC, ROOK) & cage) == FortressConfig::trappedR
          && popcount(pos.pieces(trappedC, KNIGHT) & cage) == FortressConfig::trappedN
          && popcount(pos.pieces(trappedC, CANNON) & cage) == FortressConfig::trappedC;

        if (curPieces == prevPieces && curPawns == prevPawns && cageIntact)
            ++idlePlies;
        else
            idlePlies = 0;

        prevPieces = curPieces;
        prevPawns  = curPawns;

        // Evaluate once the PV hits 16 consecutive idle plies (and refresh at the
        // last quiet idle ply) so a horizon capture on the very last PV ply does
        // not mask a 20+ ply idle shuffling sequence.
        if (idlePlies >= 16 && !pos.checkers()
            && (!hasIdleCheck || k + 1 == pvMoves.size() || idlePlies == 16))
        {
            if (Bitboard stripMask = FortressConfig::active_strip_mask(pos, trappedC))
            {
                Value endV = Eval::evaluate_stripped(network, pos, stripMask);
                if (endV != VALUE_NONE)
                {
                    Value rootEndV = (pos.side_to_move() == rootStm) ? endV : -endV;
                    Value attEndV  = (attacker == rootStm) ? rootEndV : -rootEndV;
                    Value attCurV  = (attacker == rootStm) ? v : -v;
                    int   attEndCp = UCIEngine::to_cp_normalized(attEndV, pos);

                    if (attEndCp <= 100)
                        result = VALUE_DRAW;
                    else if (attEndV < attCurV)
                        result = rootEndV;
                    else
                        result = v;
                    hasIdleCheck = true;
                }
            }
        }
    }

    for (usize k = played.size(); k > 0; --k)
        pos.undo_move(played[k - 1]);

    return result;
}

}  // namespace

void SearchManager::clear() {
    // These two affect the time taken on the first move of a game:
    bestPreviousAverageScore = VALUE_INFINITE;
    previousTimeReduction    = 0.85;

    bestPreviousScore  = VALUE_INFINITE;
    originalTimeAdjust = -1;
    tm.clear();
}

void SearchManager::output_pv(Search::Worker&           worker,
                              const ThreadPool&         threads,
                              const TranspositionTable& tt,
                              Depth                     depth) {

    const auto nodes     = threads.nodes_searched();
    auto&      rootMoves = worker.rootMoves;
    auto&      pos       = worker.rootPos;
    usize      multiPV   = std::min(usize(worker.options["MultiPV"]), rootMoves.size());
    const bool isAnalysis =
      worker.limits.infinite
      || (!worker.limits.use_time_management() && !worker.limits.movetime && !worker.limits.depth
          && !worker.limits.nodes && !worker.limits.mate);

    for (usize i = 0; i < multiPV; ++i)
    {
        bool usePreviousScore = rootMoves[i].score == -VALUE_INFINITE;

        if (depth == 1 && usePreviousScore && i > 0)
            continue;

        Depth d = usePreviousScore ? std::max(1, depth - 1) : depth;
        Value v = usePreviousScore ? rootMoves[i].previousScore : rootMoves[i].uciScore;

        if (v == -VALUE_INFINITE)
            v = VALUE_ZERO;

        const auto& pvMoves = usePreviousScore ? rootMoves[i].previousPV : rootMoves[i].pv;

        if (isAnalysis && d >= 20 && RuleConfig::drawRule == RuleConfig::DrawRule::NONE
            && !rootMoves[i].inexactLower && !rootMoves[i].inexactUpper)
        {
            if (is_rp_vs_nca_fortress_pv(pos, pvMoves, v))
                v = VALUE_DRAW;
            else if (FortressConfig::active)
                v = adjust_trapped_fortress_pv(pos, worker.network[worker.numaAccessToken], pvMoves,
                                               v);
        }

        std::string pv;
        if (i == 0 && analysisPvGuard > 0 && isAnalysis && d >= 6 && rootMoves.size() > 1)
        {
            std::size_t worstIdx   = rootMoves.size() - 1;
            int         worstTier  = -1;
            Value       worstScore = VALUE_INFINITE;
            for (std::size_t k = 1; k < rootMoves.size(); ++k)
            {
                const Move m    = rootMoves[k].pv[0];
                int        tier = 0;
                if (!pos.see_ge(m, -800))
                    tier = 4;
                else if (!pos.see_ge(m, -350))
                    tier = 3;
                else if (!pos.see_ge(m, -100))
                    tier = 2;
                else if (!pos.see_ge(m, 0))
                    tier = 1;

                const Value sc = rootMoves[k].averageScore != -VALUE_INFINITE
                                 ? rootMoves[k].averageScore
                                 : rootMoves[k].previousScore;
                if (tier > worstTier || (tier == worstTier && sc <= worstScore))
                {
                    worstTier  = tier;
                    worstScore = sc;
                    worstIdx   = k;
                }
            }
            pv = UCIEngine::move(rootMoves[worstIdx].pv[0]);
        }
        else
        {
            for (Move m : pvMoves)
                pv += UCIEngine::move(m) + " ";

            // Remove last whitespace
            if (!pv.empty())
                pv.pop_back();
        }

        auto wdl = worker.options["UCI_ShowWDL"] ? UCIEngine::wdl(v, pos) : "";

        // Scores cannot be both exact and inexact
        assert(!(rootMoves[i].inexactLower && rootMoves[i].inexactUpper));
        auto bound = rootMoves[i].inexactLower ? "lowerbound"
                   : rootMoves[i].inexactUpper ? "upperbound"
                                               : "";

        InfoFull info;

        info.depth    = d;
        info.selDepth = rootMoves[i].selDepth;
        info.multiPV  = i + 1;
        info.score    = {v, pos};
        info.value    = v;
        info.wdl      = wdl;

        // Previous scores are exact, even though their flags may say otherwise
        if (!usePreviousScore)
            info.bound = bound;

        TimePoint time = std::max(TimePoint(1), tm.elapsed_time());
        info.timeMs    = time;
        info.nodes     = nodes;
        info.nps       = nodes * 1000 / time;
        info.tbHits    = 0;
        info.pv        = pv;
        info.hashfull  = tt.hashfull();

        updates.onUpdateFull(info);
    }
}

// Called in case we have no ponder move before exiting the search,
// for instance, in case we stop the search during a fail high at root.
// We try hard to have a ponder move to return to the GUI, otherwise
// in case of 'ponder on' we have nothing to think about.
bool RootMove::extract_ponder_from_tt(const TranspositionTable& tt, Position& pos) {

    assert(pv.size() == 1 && pv[0] != Move::none());

    StateInfo st;
    pos.do_move(pv[0], st, &tt);

    Value _;
    if (!pos.rule_judge(_, 1, &tt))
    {
        auto [ttHit, ttData, ttWriter] = tt.probe(pos.key());
        if (ttData.move && pos.legal(ttData.move))
            pv.push_back(ttData.move);
    }

    pos.undo_move(pv[0]);
    return pv.size() > 1;
}


}  // namespace Stockfish
