/*
  Pikafish, a UCI chess playing engine derived from Stockfish
  Copyright (C) 2004-2026 The Stockfish developers (see AUTHORS file)

  Pikafish is free software: you can redistribute it and/or modify
  it under the terms of the GNU General Public License as published by
  the Free Software Foundation, either version 3 of the License, or
  (at your option) any later version.

  Pikafish is distributed in the hope that it will be useful,
  but WITHOUT ANY WARRANTY; without even the implied warranty of
  MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
  GNU General Public License for more details.

  You should have received a copy of the GNU General Public License
  along with this program.  If not, see <http://www.gnu.org/licenses/>.
*/

#ifndef CLOUDEGTB_H_INCLUDED
#define CLOUDEGTB_H_INCLUDED

#include <cstdint>
#include <string>
#include <vector>

namespace Stockfish {

class Position;

// Non-blocking cloud endgame tablebase client (ChessDB querybest&endgame=1&learn=0).
// Runs queries asynchronously on a single persistent background thread with HTTP
// Keep-Alive connection reuse, an in-memory cache, and an offline circuit breaker.
namespace CloudEGTB {

// Exact material pre-filter derived from ChessDB DTM / DTC tablebase coverage
// (8,705 tables): filters out all opening and middlegame positions in O(1).
bool eligible_material(const Position& pos);

// Collects UCI move strings that are explicitly banned or would immediately lose
// by repetition/perpetual foul under the active Repetition Rule.
std::vector<std::string> collect_rule_bans(Position&                       pos,
                                           const std::vector<std::string>& explicitBans);

// Starts an asynchronous EGTB query for `pos` (or resolves immediately from the
// in-memory cache). Returns a non-zero generation token on launch, or 0 if the
// position is ineligible or the offline circuit breaker is cooling down.
std::uint64_t start_query(const Position&                 pos,
                          bool                            useDTC,
                          const std::vector<std::string>& banMoves);

// Lock-free fast-path poll: returns true once the query for `gen` has finished.
// `moveStr` holds the UCI move on an `egtb:` hit, or empty on miss/failure.
bool poll_result(std::uint64_t gen, std::string& moveStr, bool& fromCache);

// Invalidates an in-flight query generation so late replies are ignored.
void cancel(std::uint64_t gen);

}  // namespace CloudEGTB
}  // namespace Stockfish

#endif  // #ifndef CLOUDEGTB_H_INCLUDED
