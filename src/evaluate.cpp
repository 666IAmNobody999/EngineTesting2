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

#include "evaluate.h"

#include <algorithm>
#include <cassert>
#include <iomanip>
#include <iostream>
#include <memory>
#include <sstream>

#include "misc.h"
#include "nnue/network.h"
#include "nnue/nnue_misc.h"
#include "position.h"
#include "types.h"
#include "uci.h"
#include "nnue/nnue_accumulator.h"

namespace Stockfish {

Value scale_evaluation(Value nnue, const Position& pos);

Value Eval::evaluate(const Eval::NNUE::Network&     network,
                     const Position&                pos,
                     Eval::NNUE::AccumulatorStack&  accumulators,
                     Eval::NNUE::AccumulatorCaches& caches) {

    assert(!pos.checkers());
    if (FortressConfig::active) [[unlikely]]
    {
        const Color    c    = FortressConfig::trappedColor;
        const Bitboard cage = FortressConfig::cageBB;
        if ((pos.pieces(~c, PAWN) & FortressConfig::barrierPawns) == FortressConfig::barrierPawns
            && (pos.side_to_move() != c
                || (pos.pieces(~c) & FortressConfig::barrierOpp) == FortressConfig::barrierOpp)
            && popcount(pos.pieces(c, ROOK) & cage) == FortressConfig::trappedR
            && popcount(pos.pieces(c, KNIGHT) & cage) == FortressConfig::trappedN
            && popcount(pos.pieces(c, CANNON) & cage) == FortressConfig::trappedC
            && popcount(pos.pieces(c, BISHOP) & cage) == FortressConfig::trappedB
            && popcount(pos.pieces(c, PAWN) & cage) == FortressConfig::trappedP)
        {
            thread_local std::unique_ptr<Position> cleanPosPtr;
            if (!cleanPosPtr)
                cleanPosPtr = std::make_unique<Position>();
            Position& cleanPos = *cleanPosPtr;
            pos.make_stripped_copy(pos.pieces(c) & cage, cleanPos);
            thread_local Eval::NNUE::AccumulatorStack  tmpAcc;
            thread_local Eval::NNUE::AccumulatorCaches cleanCaches(network);
            thread_local const Eval::NNUE::Network*    cachedNet = &network;
            if (cachedNet != &network) [[unlikely]]
            {
                cleanCaches.clear(network);
                cachedNet = &network;
            }
            tmpAcc.reset();
            Value nnue = network.evaluate(cleanPos, tmpAcc, cleanCaches);
            return scale_evaluation(nnue, cleanPos);
        }
    }
    Value nnue = network.evaluate(pos, accumulators, caches);
    return scale_evaluation(nnue, pos);
}

Value Eval::evaluate_pure(const Eval::NNUE::Network&     network,
                          const Position&                pos,
                          Eval::NNUE::AccumulatorStack&  accumulators,
                          Eval::NNUE::AccumulatorCaches& caches) {

    assert(!pos.checkers());
    int v = network.evaluate(pos, accumulators, caches);

    // Scale the evaluation by total material
    int material = PawnValue * pos.count<PAWN>() + AdvisorValue * pos.count<ADVISOR>()
                 + BishopValue * pos.count<BISHOP>() + pos.major_material();
    v += i64(material) * v / 80030;

    if (RuleConfig::rule60EvalDiv == 244 && RuleConfig::rule60KeyCap >= 120) [[likely]]
        v -= v * pos.rule60_count() / 244;
    else if (const int r60 = std::min(pos.rule60_count(), RuleConfig::rule60KeyCap))
        v -= v * r60 / RuleConfig::rule60EvalDiv;

    return std::clamp(v, VALUE_MATED_IN_MAX_PLY + 1, VALUE_MATE_IN_MAX_PLY - 1);
}

Value Eval::evaluate_stripped(const Eval::NNUE::Network& network,
                              const Position&            pos,
                              Bitboard                   stripMask) {
    thread_local std::unique_ptr<Position> cleanPosPtr;
    if (!cleanPosPtr)
        cleanPosPtr = std::make_unique<Position>();
    Position& cleanPos = *cleanPosPtr;
    pos.make_stripped_copy(stripMask, cleanPos);
    if (cleanPos.checkers())
        return VALUE_NONE;

    thread_local Eval::NNUE::AccumulatorStack  tmpAcc;
    thread_local Eval::NNUE::AccumulatorCaches cleanCaches(network);
    thread_local const Eval::NNUE::Network*    cachedNet = &network;
    if (cachedNet != &network) [[unlikely]]
    {
        cleanCaches.clear(network);
        cachedNet = &network;
    }
    tmpAcc.reset();
    Value nnue = network.evaluate(cleanPos, tmpAcc, cleanCaches);
    return scale_evaluation(nnue, cleanPos);
}

// Applies material and rule60 scaling to the raw NNUE eval
Value scale_evaluation(Value nnue, const Position& pos) {
    int v = nnue;

    // Scale the evaluation by total material
    int material = PawnValue * pos.count<PAWN>() + AdvisorValue * pos.count<ADVISOR>()
                 + BishopValue * pos.count<BISHOP>() + pos.major_material();
    v += i64(material) * v / 80030;

    // Damp down the evaluation linearly when shuffling. The divisor follows the
    // configured limit (2 * limit + 4, i.e. the upstream 244 for rule 120) and the
    // counter is clamped so that a disabled Sixty Move Rule saturates at ~50%
    // instead of running past 100% and flipping the sign.
    // Under DrawAsBlackWin/DrawAsRedWin a high rule60 count favours the draw-winner
    // instead of pulling both sides toward 0.
    if (const int r60 = std::min(pos.rule60_count(), RuleConfig::rule60KeyCap))
    {
        if (RuleConfig::drawRule == RuleConfig::DrawRule::BLACK_WIN
            || RuleConfig::drawRule == RuleConfig::DrawRule::RED_WIN) [[unlikely]]
        {
            if (RuleConfig::rule60Limit < RuleConfig::RULE60_UNLIMITED)
            {
                const Color drawWinner =
                  RuleConfig::drawRule == RuleConfig::DrawRule::BLACK_WIN ? BLACK : WHITE;
                const bool usWinsDraw = pos.side_to_move() == drawWinner;
                if ((usWinsDraw && v < 0) || (!usWinsDraw && v > 0))
                    v -= RuleConfig::rule60EvalDiv == 244 ? v * r60 / 244
                                                          : v * r60 / RuleConfig::rule60EvalDiv;
                const int half = RuleConfig::rule60Limit / 2;
                if (r60 > half)
                {
                    const int bias = (r60 - half) * 3;
                    v += usWinsDraw ? bias : -bias;
                }
            }
        }
        else if (RuleConfig::rule60EvalDiv == 244) [[likely]]
            v -= v * r60 / 244;
        else
            v -= v * r60 / RuleConfig::rule60EvalDiv;
    }

    // Guarantee that the evaluation does not hit the mate range
    v = std::clamp(v, VALUE_MATED_IN_MAX_PLY + 1, VALUE_MATE_IN_MAX_PLY - 1);

    return v;
}

// Like evaluate(), but instead of returning a value, it returns
// a string (suitable for outputting to stdout) that contains the detailed
// descriptions and values of each evaluation term. Useful for debugging.
// Trace scores are from white's point of view
std::string Eval::trace(Position& pos, const Eval::NNUE::Network& network) {

    if (pos.checkers())
        return "Final evaluation: none (in check)";

    auto accumulators = std::make_unique<Eval::NNUE::AccumulatorStack>();
    auto caches       = std::make_unique<Eval::NNUE::AccumulatorCaches>(network);

    std::stringstream ss;
    ss << std::showpoint << std::noshowpos << std::fixed << std::setprecision(2);
    ss << '\n' << NNUE::trace(pos, network, *caches) << '\n';

    ss << std::showpoint << std::showpos << std::fixed << std::setprecision(2) << std::setw(15);

    Value nnue = network.evaluate(pos, *accumulators, *caches);
    Value s_v  = scale_evaluation(nnue, pos);  // requires stm perspective

    ss << "NNUE evaluation          " << nnue << " (side to move, internal units)\n";

    nnue = pos.side_to_move() == WHITE ? nnue : -nnue;
    s_v  = pos.side_to_move() == WHITE ? s_v : -s_v;

    ss << "NNUE evaluation        " << 0.01 * UCIEngine::to_cp(nnue, pos) << " (white side)\n";
    ss << "Final evaluation      ";
    ss << 0.01 * UCIEngine::to_cp(s_v, pos) << " (white side)";
    ss << " [with scaled NNUE, ...]\n";

    return ss.str();
}

}  // namespace Stockfish
