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

#ifndef NETFETCH_H_INCLUDED
#define NETFETCH_H_INCLUDED

#include <cstdint>
#include <string>

// Minimal HTTP(S) byte-range reader, used by the remote EngineKnowledge book.
// Windows uses WinHTTP (winhttp.dll, loaded at run time); other systems use
// libcurl loaded at run time with dlopen(). Nothing is linked at build time,
// so the engine still starts when neither is available: is_supported() then
// returns false and every request fails with an explanatory message.
namespace Stockfish::NetFetch {

bool is_url(const std::string& s);

// Reads bytes [offset, offset + length) of url into out (out may be shorter
// at the end of the file). total receives the full file size when the server
// reports it (0 otherwise). The whole request, including connecting and
// redirects, is limited to timeoutMs. Returns false and sets err on failure,
// including when the server ignores the Range header for offset > 0.
bool read_range(const std::string& url,
                std::uint64_t      offset,
                std::uint64_t      length,
                std::string&       out,
                std::uint64_t&     total,
                int                timeoutMs,
                std::string&       err);

// Simple HTTP(S) GET with Keep-Alive connection reuse (no Range header).
// Reads up to maxBytes of an HTTP 200 response within timeoutMs.
// Thread-safe with respect to concurrent calls.
bool http_get(const std::string& url,
              std::string&       out,
              int                timeoutMs,
              std::size_t        maxBytes,
              std::string&       err);

}  // namespace Stockfish::NetFetch

#endif  // #ifndef NETFETCH_H_INCLUDED
