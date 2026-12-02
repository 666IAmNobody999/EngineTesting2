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

#ifndef UCI_H_INCLUDED
#define UCI_H_INCLUDED

#include <iostream>
#include <string>
#include <string_view>

#include "engine.h"
#include "misc.h"
#include "search.h"

namespace Stockfish {

class Position;
class Move;
class Score;
enum Square : u8;
using Value = int;

constexpr auto StartFEN = "rnbakabnr/9/1c5c1/p1p1p1p1p/9/9/P1P1P1P1P/1C5C1/9/RNBAKABNR w - - 0 1";

class UCIEngine {
   public:
    // Display normalization mode for cp scores, selected by the "ScoreType" UCI option.
    enum class ScoreTypeMode { Elo, WinRate };

    UCIEngine(CommandLine cli);

    void loop();

    static int         to_cp(Value v, const Position& pos);
    // Normalised centipawns (100 * v / a), independent of the ScoreType display
    // mode. Used by the Human-like Attack Mode so that its thresholds are in the
    // same units as the Elo score type.
    static int         to_cp_normalized(Value v, const Position& pos);
    static std::string format_score(const Score& s);
    static std::string square(Square s);
    static std::string move(Move m);
    static std::string wdl(Value v, const Position& pos);
    static std::string to_lower(std::string str);
    static Move        to_move(const Position& pos, std::string str);

#ifdef HS_YITIAN_EDITION
    static inline ScoreTypeMode scoreTypeMode = ScoreTypeMode::Elo;
#else
    static inline ScoreTypeMode scoreTypeMode = ScoreTypeMode::WinRate;
#endif

    // UCCI 兼容: GUI 发 "ucci" 握手后进入 UCCI 模式。
    // UCCI 的 go 时间默认以「秒」为单位, GUI 发 "setoption usemillisec true" 后改为毫秒。
    static inline bool ucciMode    = false;
    static inline bool useMillisec = false;

    Search::LimitsType parse_limits(std::istream& is);

    auto& engine_options() { return engine.get_options(); }

   private:
    Engine                   engine;
    CommandLine              cli;
    std::string              currentCmd;
    std::vector<std::string> bannedMoves;  // UCCI/UCI "banmoves" for the current position

    static void print_info_string(std::string_view str);

    void go(std::istringstream& is);
    void bench(std::istream& args);
    void benchmark(std::istream& args);
    void position(std::istringstream& is);
    void setoption(std::istringstream& is);
    void setoption_ucci(const std::string& name, const std::string& value);
    u64  perft(const Search::LimitsType&);

    static void on_update_no_moves(const Engine::InfoShort& info);
    static void on_update_full(const Engine::InfoFull& info, bool showWDL);
    static void on_iter(const Engine::InfoIter& info);
    static void on_bestmove(std::string_view bestmove, std::string_view ponder);

    void init_search_update_listeners();

    [[noreturn]] void terminate_on_critical_error(const std::string& message);
};

}  // namespace Stockfish

#endif  // #ifndef UCI_H_INCLUDED
