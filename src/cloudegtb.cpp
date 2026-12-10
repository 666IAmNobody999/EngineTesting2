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

#include "cloudegtb.h"

#include <algorithm>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <deque>
#include <mutex>
#include <thread>
#include <unordered_map>

#include "bitboard.h"
#include "movegen.h"
#include "netfetch.h"
#include "position.h"
#include "uci.h"

namespace Stockfish::CloudEGTB {

namespace {

using Clock = std::chrono::steady_clock;

constexpr int         TimeoutMs              = 800;
constexpr std::size_t MaxResponseBytes       = 4096;
constexpr std::size_t MaxCacheEntries        = 4096;
constexpr int         MaxConsecutiveFailures = 3;
constexpr int         CooldownSeconds        = 60;

// Extract "<pieces> <w|b> - - 0 1" from Position::fen() for canonical EGTB lookup.
std::string canonical_fen(const Position& pos) {
    const std::string full = pos.fen();
    const auto        sp1  = full.find(' ');
    if (sp1 == std::string::npos)
        return full;
    const auto sp2 = full.find(' ', sp1 + 1);
    const std::string base = (sp2 == std::string::npos) ? full : full.substr(0, sp2);
    return base + " - - 0 1";
}

std::string url_encode_fen(const std::string& fen) {
    std::string out;
    out.reserve(fen.size() + 16);
    for (char c : fen)
    {
        if (c == ' ')
            out += "%20";
        else
            out += c;
    }
    return out;
}

std::string parse_egtb_move(const std::string& raw) {
    std::size_t end = raw.size();
    while (end > 0
           && (raw[end - 1] == '\0' || raw[end - 1] == '\r' || raw[end - 1] == '\n'
               || raw[end - 1] == ' ' || raw[end - 1] == '\t'))
        --end;
    const std::string s = raw.substr(0, end);
    if (s.rfind("egtb:", 0) != 0)
        return {};
    std::size_t stop = s.find_first_of("| \t\r\n", 5);
    std::string mv   = (stop == std::string::npos) ? s.substr(5) : s.substr(5, stop - 5);
    if (mv.size() != 4)
        return {};
    return mv;
}

class Client {
   public:
    Client() = default;

    ~Client() {
        {
            std::lock_guard<std::mutex> lk(mtx);
            shutdown = true;
            hasJob   = false;
        }
        cv.notify_all();
        if (worker.joinable())
            worker.join();
    }

    std::uint64_t start(const std::string& fen,
                        bool               useDTC,
                        const std::vector<std::string>& banMoves) {
        std::vector<std::string> sortedBans = banMoves;
        std::sort(sortedBans.begin(), sortedBans.end());
        sortedBans.erase(std::unique(sortedBans.begin(), sortedBans.end()), sortedBans.end());

        std::string banParam;
        std::string banKey;
        for (std::size_t i = 0; i < sortedBans.size(); ++i)
        {
            if (i > 0)
            {
                banParam += "%7C";
                banKey += '|';
            }
            banParam += "move:" + sortedBans[i];
            banKey += sortedBans[i];
        }

        const std::string key =
          (useDTC ? "C|" : "M|") + fen + (banKey.empty() ? "" : ("|" + banKey));

        std::lock_guard<std::mutex> lk(mtx);

        // Instant in-memory cache check (no network, no thread wake).
        if (auto it = cache.find(key); it != cache.end())
        {
            const std::uint64_t gen = ++nextGen;
            activeGen.store(gen, std::memory_order_release);
            readyMove      = it->second;
            readyFromCache = true;
            readyGen.store(gen, std::memory_order_release);
            return gen;
        }

        // Offline / unreachable circuit breaker.
        const auto now = Clock::now();
        if (consecutiveFailures >= MaxConsecutiveFailures && now < cooldownUntil)
            return 0;

        const std::uint64_t gen = ++nextGen;
        activeGen.store(gen, std::memory_order_release);
        readyGen.store(0, std::memory_order_release);

        std::string url =
          "http://www.chessdb.cn/chessdb.php?action=querybest&board=" + url_encode_fen(fen)
          + "&endgame=1&egtbmetric=" + (useDTC ? "dtc" : "dtm") + "&learn=0";
        if (!banParam.empty())
            url += "&ban=" + banParam;

        pendingGen = gen;
        pendingUrl = std::move(url);
        pendingKey = key;
        hasJob     = true;

        if (!worker.joinable())
            worker = std::thread(&Client::worker_loop, this);

        cv.notify_one();
        return gen;
    }

    bool poll(std::uint64_t gen, std::string& moveStr, bool& fromCache) {
        if (gen == 0 || readyGen.load(std::memory_order_acquire) != gen)
            return false;
        std::lock_guard<std::mutex> lk(mtx);
        if (readyGen.load(std::memory_order_relaxed) != gen)
            return false;
        moveStr   = readyMove;
        fromCache = readyFromCache;
        return true;
    }

    void cancel(std::uint64_t gen) {
        if (gen == 0)
            return;
        std::uint64_t expected = gen;
        activeGen.compare_exchange_strong(expected, 0, std::memory_order_acq_rel);
    }

   private:
    void put_cache_locked(const std::string& key, const std::string& val) {
        if (cache.find(key) != cache.end())
        {
            cache[key] = val;
            return;
        }
        if (cacheOrder.size() >= MaxCacheEntries)
        {
            cache.erase(cacheOrder.front());
            cacheOrder.pop_front();
        }
        cacheOrder.push_back(key);
        cache.emplace(key, val);
    }

    void worker_loop() {
        for (;;)
        {
            std::uint64_t gen = 0;
            std::string   url;
            std::string   key;

            {
                std::unique_lock<std::mutex> lk(mtx);
                cv.wait(lk, [&] { return shutdown || hasJob; });
                if (shutdown)
                    return;
                gen    = pendingGen;
                url    = std::move(pendingUrl);
                key    = std::move(pendingKey);
                hasJob = false;
            }

            // Skip network call if already superseded or cancelled.
            if (activeGen.load(std::memory_order_acquire) != gen)
                continue;

            std::string body, err;
            const bool  ok = NetFetch::http_get(url, body, TimeoutMs, MaxResponseBytes, err);

            std::lock_guard<std::mutex> lk(mtx);
            if (ok)
            {
                consecutiveFailures = 0;
                const std::string mv = parse_egtb_move(body);
                put_cache_locked(key, mv);
                if (activeGen.load(std::memory_order_acquire) == gen)
                {
                    readyMove      = mv;
                    readyFromCache = false;
                    readyGen.store(gen, std::memory_order_release);
                }
            }
            else
            {
                if (++consecutiveFailures >= MaxConsecutiveFailures)
                    cooldownUntil = Clock::now() + std::chrono::seconds(CooldownSeconds);
                if (activeGen.load(std::memory_order_acquire) == gen)
                {
                    readyMove.clear();
                    readyFromCache = false;
                    readyGen.store(gen, std::memory_order_release);
                }
            }
        }
    }

    std::mutex              mtx;
    std::condition_variable cv;
    std::thread             worker;
    bool                    shutdown = false;
    bool                    hasJob   = false;

    std::uint64_t pendingGen = 0;
    std::string   pendingUrl;
    std::string   pendingKey;

    std::uint64_t              nextGen = 0;
    std::atomic<std::uint64_t> activeGen{0};
    std::atomic<std::uint64_t> readyGen{0};
    std::string                readyMove;
    bool                       readyFromCache = false;

    std::unordered_map<std::string, std::string> cache;
    std::deque<std::string>                      cacheOrder;

    int               consecutiveFailures = 0;
    Clock::time_point cooldownUntil{};
};

Client& client() {
    static Client c;
    return c;
}

}  // namespace

bool eligible_material(const Position& pos) {
    // Exact coverage bounds across all 8,705 ChessDB DTM / DTC tables
    // (https://www.chessdb.cn/egtb_info_dtm.html and egtb_info.html).
    const Bitboard atkBB = pos.pieces(ROOK, KNIGHT, CANNON, PAWN);
    const int      wAtk  = popcount(pos.pieces(WHITE) & atkBB);
    const int      bAtk  = popcount(pos.pieces(BLACK) & atkBB);
    const int      tAtk  = wAtk + bAtk;
    if (tAtk < 1 || tAtk > 6 || std::max(wAtk, bAtk) > 4)
        return false;

    const Bitboard majBB = pos.pieces(ROOK, KNIGHT, CANNON);
    const int      wMaj  = popcount(pos.pieces(WHITE) & majBB);
    const int      bMaj  = popcount(pos.pieces(BLACK) & majBB);
    if (wMaj + bMaj > 5 || std::max(wMaj, bMaj) > 3)
        return false;

    // Max total pieces on board (including both kings and defenders) per tAtk.
    static constexpr int MaxTotal[7] = {0, 11, 12, 13, 11, 9, 8};
    return pos.count<ALL_PIECES>() <= MaxTotal[tAtk];
}

std::vector<std::string> collect_rule_bans(Position&                       pos,
                                           const std::vector<std::string>& explicitBans) {
    std::vector<std::string> bans = explicitBans;

    // Only check local repetition/foul bans when there is prior move history.
    if (pos.state()->pliesFromNull >= 2 || pos.rule60_count() >= 2)
    {
        for (const auto& m : MoveList<ALL>(pos))
        {
            StateInfo st;
            pos.do_move(m, st);
            Value      rv   = VALUE_NONE;
            const bool foul = pos.rule_judge(rv, 1) && rv > VALUE_ZERO;
            pos.undo_move(m);
            if (foul)
                bans.push_back(UCIEngine::move(m));
        }
    }
    return bans;
}

std::uint64_t start_query(const Position&                 pos,
                          bool                            useDTC,
                          const std::vector<std::string>& banMoves) {
    if (!eligible_material(pos))
        return 0;
    return client().start(canonical_fen(pos), useDTC, banMoves);
}

bool poll_result(std::uint64_t gen, std::string& moveStr, bool& fromCache) {
    return client().poll(gen, moveStr, fromCache);
}

void cancel(std::uint64_t gen) { client().cancel(gen); }

}  // namespace Stockfish::CloudEGTB
