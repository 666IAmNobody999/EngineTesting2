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

#include "engine.h"

#include <algorithm>
#include <cassert>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <deque>
#include <initializer_list>
#include <iostream>
#include <chrono>
#include <memory>
#include <sstream>
#include <string_view>
#include <utility>
#include <vector>

#include "bitboard.h"
#include "cloudegtb.h"
#include "evaluate.h"
#include "movegen.h"
#include "misc.h"
#include "nnue/network.h"
#include "netfetch.h"
#include "nnue/nnue_common.h"
#include "numa.h"
#include "perft.h"
#include "position.h"
#include "search.h"
#include "shm.h"
#include "types.h"
#include "uci.h"
#include "ucioption.h"
#include "winperf.h"
#include "xqbook.h"
#include "hwid_lock.h"

namespace Stockfish {

namespace {

// NumaPolicy is a combo option; map its (case-insensitive) value to the exact
// lower-case name used by the NUMA code. Anything unexpected falls back to auto.
std::string numa_policy_name(const Option& o) {
    for (const char* name : {"auto", "system", "hardware", "none"})
        if (o == name)
            return name;
    return "auto";
}

// Opening book (XiangQi Wizard / ElephantEye, see xqbook.h), used only with a
// strength handicap so that the opening looks like a human game. The weaker the
// level, the earlier it leaves the book (book depth = fewest plies from the
// start position): Pro all, Ama 9..7 20 plies, Ama 6..5 12, Ama 4..1 6,
// Stu 3 (Skill Level 0..19 by its rating, see Skill::human_elo). 0: no book.
// The choice follows a fixed repertoire, see persona_seed.
int book_max_depth(const OptionsMap& options) {
    const int elo = Search::Skill::human_elo(options);
    return !elo ? 0 : elo >= 2280 ? 255 : elo >= 1800 ? 20 : elo >= 1450 ? 12 : elo >= 850 ? 6 : 3;
}

// FNV-1a over the 90 squares (FEN letters, 0 for empty) and the side to move,
// the same function the book was generated with.
u64 book_hash(const Position& pos) {
    constexpr char PieceChar[] = "?RACPNBK?racpnbk";
    u64            h           = 0xCBF29CE484222325ULL;
    for (Square s = SQ_A0; s <= SQ_I9; ++s)
    {
        const Piece pc = pos.piece_on(s);
        h              = (h ^ u64(pc == NO_PIECE ? 0 : PieceChar[pc])) * 0x100000001B3ULL;
    }
    return (h ^ u64(pos.side_to_move() == BLACK)) * 0x100000001B3ULL;
}

// A fixed opening repertoire, as a human player has: the "Opening Persona" option
// (0: a new random persona every time the engine starts) chooses for every book
// position one move, at random in proportion to the book weights but always the
// same for the same persona and position, so that the persona keeps its openings
// from game to game (e.g. always the central cannon as red and the screen horses
// against it). The persona's move is played 4 times in 5, otherwise any book
// move in proportion to its weight.
u64 persona_seed(const OptionsMap& options) {
    static const u64 randomSeed = u64(now()) * 0x9E3779B97F4A7C15ULL | 1;
    const int        persona    = int(options["Opening Persona"]);
    return persona ? u64(persona) * 0xD1B54A32D192ED03ULL : randomSeed;
}

u64 mix64(u64 x) {  // SplitMix64 finaliser
    x = (x ^ (x >> 30)) * 0xBF58476D1CE4E5B9ULL;
    x = (x ^ (x >> 27)) * 0x94D049BB133111EBULL;
    return x ^ (x >> 31);
}

// A legal book move of the position at most maxDepth - 1 plies from the start,
// the persona's move (see persona_seed) or, 1 time in 5, any book move chosen at
// random in proportion to its weight; Move::none() if not in the book.
Move book_move(const Position& pos, int maxDepth, u64 persona) {
    const u64   key = book_hash(pos);
    const auto* lo  = std::lower_bound(std::begin(Book::Entries), std::end(Book::Entries), key,
                                       [](const Book::Entry& e, u64 k) { return e.key < k; });
    if (lo == std::end(Book::Entries) || lo->key != key || lo->depth >= maxDepth)
        return Move::none();

    const MoveList<ALL> legal(pos);
    Move                moves[64];
    u32                 weights[64], total = 0;
    usize               n = 0;
    for (const auto* e = lo; e != std::end(Book::Entries) && e->key == key && n < 64; ++e)
        if (legal.contains(Move(e->move)))
        {
            moves[n]   = Move(e->move);
            weights[n] = e->weight;
            total += weights[n++];
        }
    if (!total)
        return Move::none();

    static PRNG rng(u64(now()) | 1);
    const u64   roll = rng.rand<u64>();
    u32         r    = u32((roll % 5 ? mix64(persona ^ key) : roll / 5) % total);
    for (usize i = 0; i < n; ++i)
        if (r < weights[i])
            return moves[i];
        else
            r -= weights[i];
    return moves[n - 1];
}

// DoubleIronSlider (双铁滑车模式): behaves identically to BestMove everywhere,
// except on the 3 exact Red opening positions of the Double Iron Slider gambit:
//   1. 車一進一 (i0i1)
//   1... 炮8進7 (h7h0) -> 2. 車九進一 (a0a1)
//   2... 炮2進7 (b7b0) -> 3. 炮八進二 (b2b4)
// If Black deviates at any step, or after ply 4, falls back to normal BestMove.
Move double_iron_slider_move(const Position& pos) {
    if (pos.side_to_move() != WHITE)
        return Move::none();

    const std::string      fen = pos.fen();
    const auto             sp  = fen.find(' ');
    const std::string_view board(fen.data(), sp == std::string::npos ? fen.size() : sp);

    Move m = Move::none();
    if (board == "rnbakabnr/9/1c5c1/p1p1p1p1p/9/9/P1P1P1P1P/1C5C1/9/RNBAKABNR")
        m = Move(SQ_I0, SQ_I1);  // 車一進一
    else if (board == "rnbakabnr/9/1c7/p1p1p1p1p/9/9/P1P1P1P1P/1C5C1/8R/RNBAKABc1")
        m = Move(SQ_A0, SQ_A1);  // 車九進一
    else if (board == "rnbakabnr/9/9/p1p1p1p1p/9/9/P1P1P1P1P/1C5C1/R7R/1cBAKABc1")
        m = Move(SQ_B2, SQ_B4);  // 炮八進二

    if (m && MoveList<ALL>(pos).contains(m))
        return m;
    return Move::none();
}

// EngineKnowledge.bin: an external opening book converted from an XQB book (see
// tools/xqb2knowledge), used at full strength. Little endian: a 16 byte header
// ("HSEK", u32 version 1, u64 count), then records of 24 bytes sorted by key and
// move (u64 key, u16 move, i16 score, u32 win, draw, lost). The key is the FNV-1a
// hash of the XQB key of the position: the side to move as red (black to move:
// colours swapped and the board turned), files mirrored so that the first
// different pair of mirror squares (rows from the top, files a..d) has the larger
// code on the left; 1 bit 0 per empty square, 1 bit 1 and 4 bits code (red
// RNBAKCP 1..7, black + 8) per piece. The move is (from row << 12 | from file << 8
// | to row << 4 | to file), rows from the top, in that board. The file is read
// with a binary search at each lookup, never loaded into memory; a URL reads it
// from a web server (see RemoteBook).
namespace Knowledge {

constexpr usize HeaderSize = 16, RecordSize = 24, MaxMoves = 64;

struct Entry {
    Move move;
    int  score;
    u64  games;
};

// The XQB key bytes of `pos` (see above) with the files mirrored when `mirror`;
// `canonical` is the mirror the XQB format itself uses.
u64 key_hash(const Position& pos, bool mirror) {
    constexpr int Code[] = {0, 1, 4, 6, 7, 2, 3, 5};  // by PieceType: R A C P N B K
    const Color   us     = pos.side_to_move();
    unsigned char bytes[64]{};
    int           bit = 0;
    auto          put = [&](int b) {
        if (b)
            bytes[bit >> 3] |= u8(0x80 >> (bit & 7));
        ++bit;
    };
    for (int row = 0; row < 10; ++row)
        for (int col = 0; col < 9; ++col)
        {
            const int   c  = mirror ? 8 - col : col;
            const Square s = us == WHITE ? make_square(File(c), Rank(9 - row))
                                         : make_square(File(8 - c), Rank(row));
            const Piece pc = pos.piece_on(s);
            if (pc == NO_PIECE)
            {
                put(0);
                continue;
            }
            const int v = Code[type_of(pc)] + (color_of(pc) == us ? 0 : 8);
            put(1);
            for (int k = 3; k >= 0; --k)
                put((v >> k) & 1);
        }
    u64 h = 0xCBF29CE484222325ULL;
    for (int i = 0; i < (bit + 7) / 8; ++i)
        h = (h ^ bytes[i]) * 0x100000001B3ULL;
    return h;
}

// The mirror of the XQB format: compare the mirror squares row by row (from the
// top, files a..d), the first different pair decides (empty -1).
bool canonical_mirror(const Position& pos) {
    constexpr int Code[] = {0, 1, 4, 6, 7, 2, 3, 5};
    const Color   us     = pos.side_to_move();
    auto          code   = [&](int row, int col) {
        const Square s  = us == WHITE ? make_square(File(col), Rank(9 - row))
                                      : make_square(File(8 - col), Rank(row));
        const Piece  pc = pos.piece_on(s);
        return pc == NO_PIECE ? -1 : Code[type_of(pc)] + (color_of(pc) == us ? 0 : 8);
    };
    for (int row = 0; row < 10; ++row)
        for (int col = 0; col < 4; ++col)
            if (code(row, col) != code(row, 8 - col))
                return code(row, 8 - col) > code(row, col);
    return false;
}

u64 le(const unsigned char* p, int n) {
    u64 v = 0;
    for (int i = n - 1; i >= 0; --i)
        v = v << 8 | p[i];
    return v;
}

// Fixed size records of the book, read by index: a local file (binary search,
// never loaded into memory) or a remote file over HTTP(S) Range requests.
struct Reader {
    virtual ~Reader() = default;
    // Record `i` into rec, false on a read error
    virtual bool get(u64 i, unsigned char* rec) = 0;
    // Narrows [lo, hi) around the records of `key` (keys are sorted)
    virtual bool narrow(u64, u64&, u64&) { return true; }
};

struct FileReader final: Reader {
    std::ifstream& f;
    explicit FileReader(std::ifstream& s) :
        f(s) {}
    bool get(u64 i, unsigned char* rec) override {
        f.seekg(std::streamoff(HeaderSize + i * RecordSize));
        return bool(f.read(reinterpret_cast<char*>(rec), RecordSize));
    }
};

// All the moves of the book for `key`, decoded for `pos` (`mirror` as used for
// the key), appended to `out`. False on a read error.
bool read_moves(Reader& r, u64 count, u64 key, const Position& pos, bool mirror,
                std::vector<Entry>& out) {
    unsigned char rec[RecordSize];
    u64           lo = 0, hi = count;  // first record with a key >= `key`
    if (!r.narrow(key, lo, hi))
        return false;
    while (lo < hi)
    {
        const u64 mid = lo + (hi - lo) / 2;
        if (!r.get(mid, rec))
            return false;
        if (le(rec, 8) < key)
            lo = mid + 1;
        else
            hi = mid;
    }
    const bool black = pos.side_to_move() == BLACK;
    for (u64 i = lo; i < count && out.size() < MaxMoves; ++i)
    {
        if (!r.get(i, rec))
            return false;
        if (le(rec, 8) != key)
            break;
        const int mv = int(le(rec + 8, 2));
        int fr = (mv >> 12) & 15, fc = (mv >> 8) & 15, tr = (mv >> 4) & 15, tc = mv & 15;
        if (fr > 9 || tr > 9 || fc > 8 || tc > 8)
            continue;
        if (mirror)
            fc = 8 - fc, tc = 8 - tc;
        if (black)
            fr = 9 - fr, tr = 9 - tr, fc = 8 - fc, tc = 8 - tc;
        const Move m(make_square(File(fc), Rank(9 - fr)), make_square(File(tc), Rank(9 - tr)));
        if (std::any_of(out.begin(), out.end(), [&](const Entry& e) { return e.move == m; }))
            continue;
        out.push_back({m, int(i16(le(rec + 10, 2))),
                       le(rec + 12, 4) + le(rec + 16, 4) + le(rec + 20, 4)});
    }
    return true;
}

// A book on a web server ("EngineKnowledge File" http://... or https://...).
// The keys are FNV-1a hashes, i.e. uniform, so the record of a key is close to
// count * key / 2^64: one Range request of Window records (about 96 KB) around
// that estimate normally contains it, and the whole file (131 MB) is never
// downloaded. Every lookup has a strict time budget; after a network error the
// remote book is skipped for RetryMs, and after OutOfBookStop positions in a
// row without a book move it is skipped until the next game (a lower game ply),
// so that a game out of the book does not pay for a request at every move.
struct RemoteBook {
    static constexpr u64       Window = 4096, MaxWindows = 16;
    static constexpr TimePoint RetryMs = 60000;
    static constexpr int       OutOfBookStop = 3;

    struct Block {
        u64         start = 0, n = 0;
        std::string data;
    };

    std::string        url;
    u64                count = 0;
    bool               valid = false;
    TimePoint          failedAt = 0;
    bool               failed = false;
    std::vector<Block> blocks;  // most recently used last
    int                misses = 0;
    int                lastPly = -1;

    void reset(const std::string& u) {
        url    = u;
        count  = 0;
        valid  = false;
        failed = false;
        blocks.clear();
        misses  = 0;
        lastPly = -1;
    }

    void fail(const std::string& why) {
        failed   = true;
        failedAt = now();
        blocks.clear();
        sync_cout << "info string EngineKnowledge: remote book unavailable (" << why
                  << "), retry in " << RetryMs / 1000 << " s" << sync_endl;
    }

    bool open(TimePoint deadline) {
        std::string data, err;
        u64         total = 0;
        if (!NetFetch::read_range(url, 0, HeaderSize, data, total,
                                  int(std::max<TimePoint>(deadline - now(), 1)), err))
        {
            fail(err);
            return false;
        }
        const auto* head = reinterpret_cast<const unsigned char*>(data.data());
        if (data.size() < HeaderSize || std::memcmp(head, "HSEK", 4) || le(head + 4, 4) != 1)
        {
            fail("not an EngineKnowledge file");
            return false;
        }
        count = le(head + 8, 8);
        if (total && count > (total - std::min<u64>(total, HeaderSize)) / RecordSize)
        {
            fail("file size does not match its header");
            return false;
        }
        valid  = true;
        failed = false;
        sync_cout << "info string EngineKnowledge: remote book " << url << " (" << count
                  << " moves)" << sync_endl;
        return true;
    }

    struct Lookup final: Reader {
        RemoteBook& b;
        TimePoint   deadline;
        Lookup(RemoteBook& book, TimePoint d) :
            b(book),
            deadline(d) {}

        // The block holding record i, fetched (centred on `centre`) if needed
        const Block* block(u64 i, u64 centre) {
            for (usize k = 0; k < b.blocks.size(); ++k)
                if (i >= b.blocks[k].start && i < b.blocks[k].start + b.blocks[k].n)
                {
                    std::rotate(b.blocks.begin() + k, b.blocks.begin() + k + 1, b.blocks.end());
                    return &b.blocks.back();
                }
            const int left = int(deadline - now());
            if (left <= 0)
            {
                b.fail("timeout");
                return nullptr;
            }
            Block blk;
            blk.start = std::min(centre > Window / 2 ? centre - Window / 2 : 0,
                                 b.count > Window ? b.count - Window : 0);
            blk.start = std::min(blk.start, i);
            blk.n     = std::min(Window, b.count - blk.start);
            u64         total = 0;
            std::string err;
            if (!NetFetch::read_range(b.url, HeaderSize + blk.start * RecordSize, blk.n * RecordSize,
                                      blk.data, total, left, err))
            {
                b.fail(err);
                return nullptr;
            }
            if (blk.data.size() != blk.n * RecordSize)
            {
                b.fail("short read");
                return nullptr;
            }
            if (b.blocks.size() >= MaxWindows)
                b.blocks.erase(b.blocks.begin());
            b.blocks.push_back(std::move(blk));
            return &b.blocks.back();
        }

        bool get(u64 i, unsigned char* rec) override {
            const Block* blk = block(i, i + Window / 2 - 1);  // runs go upwards
            if (!blk)
                return false;
            std::memcpy(rec, blk->data.data() + (i - blk->start) * RecordSize, RecordSize);
            return true;
        }

        bool narrow(u64 key, u64& lo, u64& hi) override {
            if (b.count == 0)
                return true;
            u64 est = std::min(u64(double(key) / 18446744073709551616.0 * double(b.count)), b.count - 1);
            for (int tries = 0; tries < 8; ++tries)
            {
                const Block* blk = block(est, est);
                if (!blk)
                    return false;
                const auto* d     = reinterpret_cast<const unsigned char*>(blk->data.data());
                const u64   first = le(d, 8), last = le(d + (blk->n - 1) * RecordSize, 8);
                const u64   start = blk->start, end = blk->start + blk->n;
                if (key <= first && start > 0)
                    est = start - 1 - std::min<u64>(start - 1, Window / 2 - 1);
                else if (key > last && end < b.count)
                    est = end + Window / 2;
                else
                {
                    lo = start, hi = end;
                    return true;
                }
                est = std::min(est, b.count - 1);
            }
            return true;  // keys not uniform: a plain binary search over the blocks
        }
    };
};

enum class Mode {
    BEST_MOVE,
    NORMAL,
    FULLY_RANDOM
};

// The move to play among `entries` for `pos`, Move::none() if none. Among the
// legal moves that do not repeat a position of the game: BEST_MOVE picks only
// the highest score (ties weighted by games, at least 1); NORMAL picks within
// ScoreMargin below the best score weighted by games; FULLY_RANDOM picks
// uniformly at random among all of them.
Move choose(std::vector<Entry>& entries,
            Position&           pos,
            Mode                mode,
            usize*              found,
            u64                 persona = 0) {
    constexpr int ScoreMargin = 20;

    const MoveList<ALL> legal(pos);
    std::vector<Entry>    ok;
    for (const Entry& e : entries)
    {
        if (!legal.contains(e.move))
            continue;
        StateInfo st;
        pos.do_move(e.move, st);
        bool             repeats = false;
        const StateInfo* p       = st.previous;
        for (int i = 1; p && i <= st.rule60 && !repeats; ++i, p = p->previous)
            repeats = !(i & 1) && p->key == st.key;
        pos.undo_move(e.move);
        if (!repeats)
            ok.push_back(e);
    }
    if (found)
        *found = ok.size();
    if (ok.empty())
        return Move::none();

    static PRNG rng(u64(now()) | 1);
    const u64   roll = rng.rand<u64>();
    const u64   pick = persona ? (roll % 5 ? mix64(persona ^ book_hash(pos)) : roll / 5) : roll;
    if (mode == Mode::FULLY_RANDOM)
        return ok[pick % ok.size()].move;

    int best = ok[0].score;
    for (const Entry& e : ok)
        best = std::max(best, e.score);
    const int margin = mode == Mode::NORMAL ? ScoreMargin : 0;
    u64       total  = 0;
    for (Entry& e : ok)
        total += e.games = e.score >= best - margin ? std::max<u64>(e.games, 1) : 0;

    u64 r = pick % total;
    for (const Entry& e : ok)
        if (r < e.games)
            return e.move;
        else
            r -= e.games;
    return ok[0].move;
}

// Both orientations of `pos` (canonical first; a book written without the
// mirror rule has the other one as well).
bool lookup(Reader& r, u64 count, const Position& pos, std::vector<Entry>& entries) {
    const bool canon  = canonical_mirror(pos);
    const u64  hCanon = key_hash(pos, canon);
    if (!read_moves(r, count, hCanon, pos, canon, entries))
        return false;
    if (const u64 other = key_hash(pos, !canon); other != hCanon)
        return read_moves(r, count, other, pos, !canon, entries);
    return true;
}

// The move of the remote book `url` for `pos` within budgetMs (see RemoteBook)
Move probe_remote(const std::string& url,
                  Position&          pos,
                  Mode               mode,
                  usize*             found,
                  int                budgetMs,
                  bool*              available = nullptr,
                  u64                persona   = 0) {
    if (available)
        *available = false;
    static RemoteBook book;
    if (book.url != url)
        book.reset(url);

    const int ply = pos.game_ply();
    if (ply < book.lastPly)  // a new game
        book.misses = 0;
    book.lastPly = ply;

    const TimePoint start = now();
    if (book.misses >= RemoteBook::OutOfBookStop)
    {
        if (available && book.valid)
            *available = true;
        return Move::none();
    }
    if (book.failed && start - book.failedAt < RemoteBook::RetryMs)
        return Move::none();
    const TimePoint deadline = start + budgetMs;
    if (!book.valid && !book.open(deadline))
        return Move::none();
    if (available)
        *available = true;

    std::vector<Entry>   entries;
    RemoteBook::Lookup   r(book, deadline);
    if (!lookup(r, book.count, pos, entries))
        return Move::none();
    const Move m = choose(entries, pos, mode, found, persona);
    book.misses  = m ? 0 : book.misses + 1;
    return m;
}

// The move of the local file for `pos`, Move::none() if none (no file, not a
// book position, no legal move left).
Move probe(const std::filesystem::path& file,
           Position&                    pos,
           Mode                         mode,
           usize*                       found,
           bool*                        available = nullptr,
           u64                          persona   = 0) {
    if (available)
        *available = false;
    struct FileCache {
        std::filesystem::path path;
        std::ifstream         stream;
        u64                   count   = 0;
        bool                  valid   = false;
        bool                  missing = false;
        TimePoint             checked = 0;
    };
    static FileCache cache;

    const TimePoint curTime = now();
    if (cache.path != file || (cache.missing && curTime - cache.checked >= 5000)
        || (!cache.valid && !cache.missing))
    {
        cache.path    = file;
        cache.valid   = false;
        cache.missing = false;
        cache.count   = 0;
        cache.checked = curTime;
        cache.stream.close();
        cache.stream.clear();
        cache.stream.open(file, std::ios::binary | std::ios::ate);

        if (!cache.stream)
        {
            cache.missing = true;
            return Move::none();
        }
        const std::streamoff fileSize = cache.stream.tellg();
        if (fileSize < std::streamoff(HeaderSize))
        {
            cache.stream.close();
            return Move::none();
        }
        cache.stream.seekg(0);
        unsigned char head[HeaderSize];
        if (!cache.stream.read(reinterpret_cast<char*>(head), HeaderSize)
            || std::memcmp(head, "HSEK", 4) || le(head + 4, 4) != 1)
        {
            cache.stream.close();
            return Move::none();
        }
        const u64 count    = le(head + 8, 8);
        const u64 maxCount = u64(fileSize - std::streamoff(HeaderSize)) / RecordSize;
        if (count > maxCount)
        {
            cache.stream.close();
            return Move::none();
        }
        cache.count = count;
        cache.valid = true;
    }

    if (!cache.valid)
        return Move::none();
    if (available)
        *available = true;

    cache.stream.clear();
    std::vector<Entry> entries;
    FileReader         r(cache.stream);
    lookup(r, cache.count, pos, entries);
    return choose(entries, pos, mode, found, persona);
}

}  // namespace Knowledge

}  // namespace

namespace NN = Eval::NNUE;

int MaxThreads = std::max(1024, 4 * int(get_hardware_concurrency()));

// The default configuration will attempt to group L3 domains up to 32 threads.
// This size was found to be a good balance between the Elo gain of increased
// history sharing and the speed loss from more cross-cache accesses (see
// PR#6526). The user can always explicitly override this behavior.
constexpr NumaAutoPolicy DefaultNumaPolicy = BundledL3Policy{32};

Engine::Engine(std::optional<std::filesystem::path> path) :
    binaryDirectory(path ? CommandLine::get_binary_directory(*path) : std::filesystem::path{}),
    numaContext(NumaConfig::from_system(DefaultNumaPolicy)),
    states(new std::deque<StateInfo>(1)),
    threads(),
    networkFile{std::nullopt, ""},
    network(numaContext, get_default_network()) {

    lastFen = StartFEN;
    pos.set(StartFEN, &states->back());

    options.add(  //
      "Threads", Option(1, 1, MaxThreads, [this](const Option& o) {
          if (dirty || threads.num_threads() != usize(o))
              resize_threads();
          return thread_allocation_information_as_string();
      }));

    options.add(  //
      "Hash", Option(1024, 1, MaxHashMB, [this](const Option& o) {
          if (dirty || tt.size() != usize(o))
              set_tt_size(o);
          return std::nullopt;
      }));

    options.add(  //
      "Clear Hash", Option([this](const Option&) {
          search_clear();
          return std::nullopt;
      }));

    options.add(  //
      "Ponder", Option(false));

    options.add(  //
      "MultiPV", Option(1, 1, MAX_MOVES));

    options.add(  //
      "ScoreType",
#ifdef HS_YITIAN_EDITION
      Option("Elo var Elo var WinRate", "Elo", [](const Option& o) {
#else
      Option("WinRate var Elo var WinRate", "WinRate", [](const Option& o) {
#endif
          UCIEngine::scoreTypeMode = o == "WinRate" ? UCIEngine::ScoreTypeMode::WinRate
                                                    : UCIEngine::ScoreTypeMode::Elo;
          return std::nullopt;
      }));

    options.add(  //
      "Repetition Rule",
#ifdef HS_YITIAN_EDITION
      Option("YiTianRule var AsianRule var SkyRule var QiZheRule var YiTianRule var ChineseRule var ComputerRule",
             "YiTianRule", [this](const Option& o) {
#elif defined(HS_DEFAULT_RULE_SKY)
      Option("SkyRule var AsianRule var SkyRule var QiZheRule var YiTianRule var ChineseRule var ComputerRule",
             "SkyRule", [this](const Option& o) {
#else
      Option("AsianRule var AsianRule var SkyRule var QiZheRule var YiTianRule var ChineseRule var ComputerRule",
             "AsianRule", [this](const Option& o) {
#endif
                 using RR = RuleConfig::RepetitionRule;

                 RuleConfig::repetitionRule =
                   o == "ChineseRule"  ? RR::CHINESE
                   : o == "SkyRule"    ? RR::SKY
                   : o == "ComputerRule" ? RR::COMPUTER
                   : o == "YiTianRule" ? RR::YITIAN
                   : o == "QiZheRule"  ? RR::QIZHE
                   : o == "AllowChase" ? RR::ALLOW_CHASE
                   : o == "NoJudgement" ? RR::NO_JUDGEMENT
                                        : RR::ASIAN;

                 // QiZheRule：自然著限判断中双方将军最多只计算 20 回合。
                 RuleConfig::checkCap = RuleConfig::repetitionRule == RR::QIZHE ? 20 : 10;

                 // Couplings for AsianRule, SkyRule, ChineseRule, QiZheRule and YiTianRule:
                 // AsianRule/SkyRule/ChineseRule use rule120, QiZheRule uses rule80, and
                 // all four switch Sixty Move Rule on. YiTianRule completely disables
                 // Sixty Move Rule (弈天需手动提和，超过 120 步继续走时若开启会令所有
                 // 非吃子着法被判和而送子；400 步总步数上限仍保留)。
                 inRuleCoupling = true;
                 if (RuleConfig::repetitionRule == RR::ASIAN
                     || RuleConfig::repetitionRule == RR::SKY
                     || RuleConfig::repetitionRule == RR::CHINESE
                     || RuleConfig::repetitionRule == RR::QIZHE
                     || RuleConfig::repetitionRule == RR::YITIAN)
                 {
                     // QiZheRule（棋者象棋）：自然著限 40 回合，即 80 步；其余默认 120 步。
                     const char* rule60Ply =
                       RuleConfig::repetitionRule == RR::QIZHE ? "80" : "120";

                     if (!rule60MaxPlyExplicit)
                         if (auto it = options.options_map.find("Rule60MaxPly");
                             it != options.options_map.end())
                             it->second = std::string(rule60Ply);

                     if (!sixtyMoveRuleExplicit)
                         if (auto it = options.options_map.find("Sixty Move Rule");
                             it != options.options_map.end())
                             it->second = std::string("true");
                 }
                 inRuleCoupling = false;

                 RuleConfig::refresh_rule60(pos.state() ? pos.rule60_count() : 0);
                 search_clear();

                 return std::nullopt;
             }));

    // Search Algorithm: no UCI option, chosen for every go by
    // Engine::choose_search_algorithm().

    // Attack Mode: Best Move (normal) / Bare King / Forced Draw / DoubleIronSlider. The shaped values
    // of Bare King live in the transposition table, so switching modes clears it.
    options.add(  //
      "Attack Mode",
#ifdef HS_DEFAULT_ATTACK_HUMANKILLER
      Option("HumanKiller var BestMove var BareKing var HumanLike var HumanKiller var HumanSweeper var HumanLikeBareKing var ForcedDraw var IronPawn var DoubleIronSlider",
             "HumanKiller",
#elif defined(HS_DEFAULT_ATTACK_HUMANSWEEPER)
      Option("HumanSweeper var BestMove var BareKing var HumanLike var HumanKiller var HumanSweeper var HumanLikeBareKing var ForcedDraw var IronPawn var DoubleIronSlider",
             "HumanSweeper",
#elif defined(HS_DEFAULT_ATTACK_FORCEDDRAW)
      Option("ForcedDraw var BestMove var BareKing var HumanLike var HumanKiller var HumanSweeper var HumanLikeBareKing var ForcedDraw var IronPawn var DoubleIronSlider",
             "ForcedDraw",
#else
      Option("BestMove var BestMove var BareKing var HumanLike var HumanKiller var HumanSweeper var HumanLikeBareKing var ForcedDraw var IronPawn var DoubleIronSlider",
             "BestMove",
#endif
             [this](const Option& o) {
                 Search::Attack::killerFull = false;
                 lastBareKing               = false;
                 lastBareKingSide           = -1;
                 advantageDrawActive        = false;
                 advantageDrawColor         = COLOR_NB;
                 sync_draw_rule(false);
                 const bool newIron = (o == "IronPawn");
                 if (newIron != RuleConfig::ironPawnMode)
                 {
                     RuleConfig::ironPawnMode = newIron;
                     if (!lastFen.empty())
                     {
                         auto fenCopy   = lastFen;
                         auto movesCopy = lastMoves;
                         set_position(fenCopy, movesCopy);
                     }
                 }
                 search_clear();
                 return std::nullopt;
             }));

    options.add(  //
      "Draw Rule",
      Option(
        "None var None var DrawAsOpponentWin var DrawRepAsOpponentWin var DrawAsBlackWin var DrawAsRedWin var DrawRepAsBlackWin var DrawRepAsRedWin",
        "None", [this](const Option& o) {
            drawRuleOption =
              o == "DrawAsOpponentWin"      ? DrawRuleOption::OPPONENT_WIN
              : o == "DrawRepAsOpponentWin" ? DrawRuleOption::REP_OPPONENT_WIN
              : o == "DrawAsBlackWin"       ? DrawRuleOption::BLACK_WIN
              : o == "DrawAsRedWin"         ? DrawRuleOption::RED_WIN
              : o == "DrawRepAsBlackWin"    ? DrawRuleOption::REP_BLACK_WIN
              : o == "DrawRepAsRedWin"      ? DrawRuleOption::REP_RED_WIN
                                            : DrawRuleOption::NONE;
            sync_draw_rule();
            return std::nullopt;
        }));

    // Avoid_AdvDraw: when enabled (default false, and forced off in engine matches)
    // and Draw Rule is None, automatically switches to DrawAsOpponentWin once the
    // engine is >= +100 cp ahead (hysteresis: stays active until score drops <= 0 cp),
    // with a safety fallback back to DrawRule::NONE if the search drops below -100 cp
    // or is mated (never sacrificing material to avoid a forced draw). Permanently
    // disabled in ForcedDraw mode and in engine matches.
    options.add(  //
      "Avoid_AdvDraw", Option(false, [this](const Option&) {
          advantageDrawActive = false;
          sync_draw_rule();
          return std::nullopt;
      }));

    // Avoid_Repetition: when enabled (default false), in normal play a root move that
    // repeats a position with no check / evasion in the cycle (idle repetition)
    // is avoided while clearly better unless every other move is mated.
    // Forced off whenever an engine match / league / Elo test is detected
    // (WinPerf::is_engine_match()), and always disabled in Forced Draw.
    // Forbidden perpetual checks or chases of the opponent are judged by the
    // rules first and unaffected.
    options.add(  //
      "Avoid_Repetition", Option(false));

    // Avoid_Exchange: when enabled and at least +100 cp ahead, penalizes lines
    // where both sides trade major pieces (rooks, knights, cannons), steering
    // away from voluntary exchanges while still allowing free captures, forced
    // recaptures, and forced checkmates. Automatically disabled in BareKing,
    // HumanLikeBareKing, ForcedDraw, IronPawn, and DoubleIronSlider, and in
    // BestMove when an engine match / league / Elo test is detected
    // (WinPerf::is_engine_match()).
    options.add(  //
      "Avoid_Exchange", Option(false, [this](const Option&) {
          lastAvoidExchangeSig = -1;
          search_clear();
          return std::nullopt;
      }));

    // Avoid_Chasing: when enabled and at least +100 cp ahead, prefers avoiding
    // voluntary non-capture moves and lines that newly attack opponent major
    // pieces (rooks, knights, cannons), making play more conservative while
    // leaving captures unrestricted. Automatically disabled in BareKing,
    // HumanLikeBareKing, ForcedDraw, IronPawn, and DoubleIronSlider, and in
    // BestMove when an engine match / league / Elo test is detected
    // (WinPerf::is_engine_match()).
    options.add(  //
      "Avoid_Chasing", Option(false, [this](const Option&) {
          lastAvoidChasingSide = -1;
          search_clear();
          return std::nullopt;
      }));

    // Avoid_Sixty_Move_Draw: when materially ahead and the natural-move limit is
    // a few plies away, only captures (or moves that offer the opponent a capture)
    // are searched, skipping those that lose by force or by more than 200 cp.
    //  * HumanLike / HumanKiller / HumanLikeBareKing: always (any time control,
    //    pondering or not),
    //    whatever the option;
    //  * BestMove / BareKing: only when true, and only at 0-1 s per move, a 1 minute
    //    game without increment, or in analysis;
    //  * Forced Draw: never.
    options.add(  //
      "Avoid_Sixty_Move_Draw", Option(true));

    options.add(  //
      "Mate Threat Depth", Option(4, 0, 10, [](const Option& o) {
          RuleConfig::mateThreatDepth = int(o);
          return std::nullopt;
      }));

    options.add(  //
      "Sixty Move Rule", Option(true, [this](const Option& o) {
          // The natural-move draw defaults on for non-YiTian rules and can be
          // freely toggled by the GUI; YiTianRule always forces it off in
          // RuleConfig::refresh_rule60() even if a GUI re-sends true.
          if (!inRuleCoupling)
              sixtyMoveRuleExplicit = true;
          RuleConfig::sixtyMoveRule = int(o) != 0;
          RuleConfig::refresh_rule60(pos.state() ? pos.rule60_count() : 0);
          return std::nullopt;
      }));

    options.add(  //
      "Rule60MaxPly", Option(120, 80, 150, [this](const Option& o) {
          // Defaults to rule120 for every rule (80 for QiZheRule); freely
          // adjustable between 80 and 150 plies.
          if (!inRuleCoupling)
              rule60MaxPlyExplicit = true;
          RuleConfig::rule60MaxPly = int(o);
          RuleConfig::refresh_rule60(pos.state() ? pos.rule60_count() : 0);
          return std::nullopt;
      }));

    options.add("Skill Level", Option(20, 0, 20));

    options.add("UCI_LimitStrength", Option(false));

    options.add("UCI_Elo",
                Option(Search::Skill::LowestElo, Search::Skill::LowestElo, Search::Skill::HighestElo));

    // TianTian Xiangqi rank to imitate (human rating scale, see Search::Skill);
    // overrides UCI_LimitStrength / UCI_Elo and Skill Level. None: off.
    options.add("TianTian Skill Level",
                Option(Search::TianTian::combo().c_str(), "None"));

    // Opening repertoire of the strength handicap's book moves: 1..9999 a fixed
    // persona, 0 a new random one every time the engine starts (see book_move).
    options.add("Opening Persona", Option(0, 0, 9999));

    // EngineKnowledge: the external book EngineKnowledge.bin (see Knowledge::probe),
    // at full strength in every Attack Mode but Forced Draw; nothing happens when
    // the file does not exist. A relative "EngineKnowledge File" is looked for next
    // to the engine, then in the working directory. An http:// or https:// URL
    // reads the book from a web server with HTTP Range requests (about 96 KB per
    // move, the file is never downloaded; see Knowledge::probe_remote).
    options.add("EngineKnowledge", Option(true));
    options.add("EngineKnowledge File", Option("EngineKnowledge.bin"));
    options.add("Knowledge Mode",
                Option("BestMove var BestMove var Normal var FullyRandom", "BestMove"));

    // Non-blocking cloud endgame tablebase (ChessDB querybest&endgame=1&learn=0).
    // Automatically filtered by endgame material, time control, Attack Mode, and
    // strength-handicap options.
    options.add("EGTB Support", Option(true));
    options.add("EGTB Metric", Option("DTM var DTM var DTC", "DTM"));

    options.add("UCI_ShowWDL", Option(true));

    options.add(  //
      "EvalFile", Option(EvalFileDefaultName " var " EvalFileDefaultName, EvalFileDefaultName,
                         [this](const Option&) {
                             load_network(path_from_utf8(EvalFileDefaultName));
                             return std::nullopt;
                         }));
	  
    options.add(  //
      "NumaPolicy", Option("auto var auto var system var hardware var none", "auto",
                           [this](const Option& o) {
          if (!set_numa_config_from_option(numa_policy_name(o)))
              return std::string("NumaPolicy: invalid value, keeping previous config.");
          return numa_config_information_as_string() + "\n"
               + thread_allocation_information_as_string();
      }));
	  
    options.add("Move Overhead", Option(10, 0, 5000));

    options.add("nodestime", Option(0, 0, 10000));
	
    options.add(  //
      "Debug Log File", Option("", [](const Option& o) {
          start_logger(path_from_utf8(std::string(o)));
          return std::nullopt;
      }));

    options.add(  //
      "Machine Code", Option(HWIDLock::get_machine_code_str().c_str()));

    options.add(  //
      "License Key", Option(HWIDLock::load_saved_license().c_str(), [this](const Option& o) {
          std::string msg;
          if (HWIDLock::is_authorized(std::string(o), &msg) && !networkFile.current.has_value())
              load_network(path_from_utf8(EvalFileDefaultName));
          return msg;
      }));

    // Option callbacks only run on setoption. Pull the numeric rule defaults declared
    // above into RuleConfig now, so the engine behaves exactly as the GUI displays even
    // before any setoption arrives (bench included). Combo defaults ("Repetition Rule",
    // "Draw Rule") must still match the initialisers in position.cpp by hand.
    RuleConfig::mateThreatDepth    = int(options["Mate Threat Depth"]);
    RuleConfig::sixtyMoveRule      = int(options["Sixty Move Rule"]) != 0;
    RuleConfig::rule60MaxPly       = int(options["Rule60MaxPly"]);
    RuleConfig::refresh_rule60();

    resize_threads();
    dirty = false;
}

std::variant<u64, PositionSetError> Engine::perft(const std::string& fen, Depth depth) {
    verify_network();

    return Benchmark::perft(fen, depth);
}

void Engine::go(Search::LimitsType& limits) {
    dirty = true;
    assert(limits.perft == 0);

    // Stop any in-flight search (e.g. ponder/infinite when a GUI sends `go`
    // before `stop` finishes) and wait until all search threads are idle before
    // mutating global rule/fortress state, clearing TT, or pinning cores.
    threads.stop = true;
    wait_for_search_finished();
    sync_draw_rule(false);

    if (RuleConfig::sixtyMoveRule && !limits.forceImproved)
    {
        constexpr int SixtyAdvantageCp = 150;
        constexpr int SixtyHysteresis  = 30;
        const int     prevLimit        = RuleConfig::rule60Limit;
        const bool    wasSuppressed    = prevLimit >= RuleConfig::RULE60_UNLIMITED;
        const int     r60              = pos.rule60_count();
        const int     maxPly           = std::max(1, RuleConfig::rule60MaxPly);
        const Value   prev             = threads.main_manager()->bestPreviousScore;

        // Near the natural-move limit (last 40 plies), suppress the natural-move
        // draw only in equal/slight-edge endgames (0 <= score < 150 cp): winning
        // side (>= 150 cp) pushes before the limit, and any side below 0 cp keeps
        // the 120-ply draw active so it can fight to hold a draw. Apply a small
        // hysteresis band while already suppressed so boundary score noise does
        // not repeatedly clear a large Hash table on consecutive moves.
        const int  prevCp   = prev != VALUE_INFINITE && !is_decisive(prev)
                                ? UCIEngine::to_cp_normalized(prev, pos)
                                : SixtyAdvantageCp;
        const int  loCp     = wasSuppressed ? -SixtyHysteresis : 0;
        const int  hiCp     = wasSuppressed ? (SixtyAdvantageCp + SixtyHysteresis) : SixtyAdvantageCp;
        // Never suppress the natural-move limit when DrawAsBlackWin/DrawAsRedWin
        // turns the 60-move draw into a decisive win/loss.
        const bool drawRuleWins60 = RuleConfig::drawRule == RuleConfig::DrawRule::BLACK_WIN
                                 || RuleConfig::drawRule == RuleConfig::DrawRule::RED_WIN;
        const bool suppress =
          !drawRuleWins60 && r60 >= maxPly - 40 && prevCp >= loCp && prevCp < hiCp;

        RuleConfig::refresh_rule60(r60);
        if (suppress)
            RuleConfig::rule60Limit = RuleConfig::RULE60_UNLIMITED;

        if (RuleConfig::rule60Limit != prevLimit)
            tt.clear(threads);
    }

    std::string auth_msg;
    const std::uint64_t go_nonce = HuanShen::LicenseGuard::vm_runtime_nonce(
      0xC419'8F3A'62D7'5B0EULL, std::uint64_t(pos.key()),
      reinterpret_cast<std::uintptr_t>(&auth_msg));
    const bool          go_auth = HWIDLock::is_authorized(std::string(options["License Key"]), &auth_msg);
    const std::uint64_t go_tk   = HWIDLock::session_ticket();
    if (!go_auth || go_tk == 0
        || HuanShen::LicenseGuard::vm_challenge(go_nonce, 2)
             != HuanShen::LicenseGuard::vm_bind_expected(go_tk, go_nonce, 2))
    {
        sync_cout << to_output_codepage(HS_STR("info string [授权失败] ") + auth_msg) << sync_endl;
        sync_cout << HS_STR("bestmove (none)") << sync_endl;
        return;
    }

    if (!networkFile.current.has_value())
        load_network(path_from_utf8(EvalFileDefaultName));
    verify_network();
    if (!network->is_initialized())
    {
        sync_cout << HS_STR("bestmove (none)") << sync_endl;
        return;
    }

    if (!limits.forceImproved)
        WinPerf::prepare_for_search();
    bool recreateThreads = threads.sync_core_pins();
    if (WinPerf::is_engine_match() && !engineMatchNumaApplied)
    {
        engineMatchNumaApplied = true;
        if (std::string(options["NumaPolicy"]) == "auto" && WinPerf::is_homogeneous_cpu())
        {
            NumaConfig cfg = NumaConfig::from_system(DefaultNumaPolicy);
            if (cfg.num_numa_nodes() > 1)
            {
                const bool      preferTail = WinPerf::engine_match_prefer_tail_numa();
                const usize     numThreads = usize(options["Threads"]);
                const NumaIndex target =
                  preferTail ? NumaIndex(cfg.num_numa_nodes() - 1) : NumaIndex(0);
                if (numThreads > 1 && numThreads <= cfg.node_size(target) / 2)
                    cfg.restrict_to_node(target);
                else if (preferTail)
                    cfg.reverse_nodes();
                numaContext.set_numa_config(std::move(cfg));
                recreateThreads = true;
            }
        }
    }
    if (recreateThreads)
    {
        // Recreate worker threads for engine-match scheduling / NUMA node avoidance
        // while keeping TT intact.
        threads.set(numaContext.get_numa_config(), {options, threads, tt, sharedHists, network},
                    updateContext);
        threads.ensure_network_replicated();
    }

    choose_search_algorithm(limits);

    // Avoid_AdvDraw: hysteresis activation (>= +100 cp ON, <= 0 cp OFF)
    // when user Draw Rule is None and not ForcedDraw or HumanLike*; forced OFF in engine matches.
    {
        const auto advMode     = Search::Attack::parse(options);
        const bool advEligible = bool(options["Avoid_AdvDraw"])
                              && !limits.engineMatch
                              && drawRuleOption == DrawRuleOption::NONE
                              && advMode != Search::AttackMode::FORCED_DRAW
                              && !Search::Attack::human_like(advMode)
                              && !limits.forceImproved;
        if (!advEligible)
            advantageDrawActive = false;
        else
        {
            if (threads.advantageDrawFallback.load(std::memory_order_relaxed))
                advantageDrawActive = false;

            Value prev = threads.main_manager()->bestPreviousScore;
            if (prev != VALUE_INFINITE)
            {
                // If side to move flipped since last search (e.g. stepping ply-by-ply
                // in infinite analysis), negate prev so it reflects the current side.
                if (advantageDrawColor != COLOR_NB && pos.side_to_move() != advantageDrawColor)
                    prev = -prev;

                if (is_loss(prev))
                    advantageDrawActive = false;
                else if (is_win(prev))
                    advantageDrawActive = true;
                else
                {
                    const int prevCp = UCIEngine::to_cp_normalized(prev, pos);
                    if (!advantageDrawActive && prevCp >= 100)
                        advantageDrawActive = true;
                    else if (advantageDrawActive && prevCp <= 0)
                        advantageDrawActive = false;
                }
            }
            else if (!advantageDrawActive)
            {
                auto mat = [&](Color c) {
                    Value    v = VALUE_ZERO;
                    Bitboard b = pos.pieces(c);
                    while (b)
                        v += PieceValue[pos.piece_on(pop_lsb(b))];
                    return v;
                };
                const Color us = pos.side_to_move();
                if (mat(us) - mat(~us) >= 200)
                    advantageDrawActive = true;
            }
        }
        advantageDrawColor = pos.side_to_move();
        sync_draw_rule(false);
        if (advantageDrawActive && RuleConfig::sixtyMoveRule)
            RuleConfig::refresh_rule60(pos.rule60_count());
        limits.advantageDrawGuard = advantageDrawActive;
    }

    avoid_sixty_move_draw(limits);

    // Opening book with a strength handicap, only for game moves (a clock, go
    // movetime / depth / nodes), never in analysis (go infinite or no limit),
    // pondering, bench or with a searchmoves list. The book move is the only
    // root move and a depth 1 search sends the usual info and bestmove.
    if (!limits.infinite && !limits.ponderMode && !limits.forceImproved
        && limits.searchmoves.empty() && limits.banmoves.empty()
        && (limits.use_time_management() || limits.movetime || limits.depth || limits.nodes))
    {
        // Except in Forced Draw and IronPawn, when EngineKnowledge is on and
        // readable it takes precedence over (and replaces) the built-in Wizard
        // book of xqbook.h even under TianTian Skill Level / Skill Level /
        // UCI_LimitStrength, inheriting both the skill depth limit and the
        // Opening Persona repertoire (4/5 fixed style, 1/5 weighted variation).
        // When no readable knowledge book is available, a strength handicap
        // falls back to the built-in Wizard book.
        Move       m                  = Move::none();
        bool       knowledgeAvailable = false;
        const auto attackMode         = Search::Attack::parse(options);
        const int  maxDepth           = book_max_depth(options);
        const bool withinDepth        = !maxDepth || pos.game_ply() < maxDepth;
        const u64  persona            = maxDepth ? persona_seed(options) : 0;
        if (options["Attack Mode"] == "DoubleIronSlider")
            m = double_iron_slider_move(pos);
        if (m)
            ;  // Forced DoubleIronSlider opening move takes precedence over books
        else if (withinDepth && bool(options["EngineKnowledge"])
                 && attackMode != Search::AttackMode::FORCED_DRAW
                 && attackMode != Search::AttackMode::IRON_PAWN)
        {
            const auto km = options["Knowledge Mode"] == "Normal"      ? Knowledge::Mode::NORMAL
                          : options["Knowledge Mode"] == "FullyRandom" ? Knowledge::Mode::FULLY_RANDOM
                                                                       : Knowledge::Mode::BEST_MOVE;
            usize             n    = 0;
            const std::string file = std::string(options["EngineKnowledge File"]);
            if (NetFetch::is_url(file))
            {
                // Remote book: at most 1/40 of the remaining time (1/4 of a
                // fixed move time), never more than 2 s, skipped below 100 ms
                const Color us     = pos.side_to_move();
                TimePoint   budget = 2000;
                if (limits.use_time_management())
                    budget = std::min<TimePoint>(budget, limits.time[us] / 40 + limits.inc[us] / 4);
                else if (limits.movetime)
                    budget = std::min<TimePoint>(budget, limits.movetime / 4);
                if (budget >= 100)
                    m = Knowledge::probe_remote(file, pos, km, &n, int(budget),
                                                &knowledgeAvailable, persona);
            }
            else
                m = Knowledge::probe(knowledge_path(), pos, km, &n, &knowledgeAvailable, persona);
            if (m)
                sync_cout << "info string EngineKnowledge: " << UCIEngine::move(m) << " ("
                          << n << " book move" << (n > 1 ? "s" : "") << ")" << sync_endl;
        }
        if (!m && !knowledgeAvailable && withinDepth && maxDepth)
            m = book_move(pos, maxDepth, persona);
        if (m)
        {
            limits.searchmoves = {UCIEngine::move(m)};
            limits.depth       = 1;
        }
    }

    // Human rating handicap: a fixed node budget per move, so that the strength
    // does not depend on the hardware or the time control.
    if (const int elo = Search::Skill::human_elo(options))
    {
        const u64 n = Search::Skill::human_nodes(elo);
        if (!limits.nodes || limits.nodes > n)
            limits.nodes = n;
    }

    // Non-blocking Cloud EGTB query (runs in parallel with search, never blocks).
    limits.egtbGen    = 0;
    limits.egtbUseDTC = false;
    if (bool(options["EGTB Support"]) && !limits.forceImproved && !limits.depth && !limits.nodes
        && !limits.mate && int(options["Skill Level"]) >= 20
        && !bool(options["UCI_LimitStrength"]) && options["TianTian Skill Level"] == "None")
    {
        const auto attackMode = Search::Attack::parse(options);
        if (attackMode == Search::AttackMode::BEST_MOVE
            || attackMode == Search::AttackMode::BARE_KING)
        {
            const Color     us        = pos.side_to_move();
            const bool      fixedMove = limits.movetime > 0
                                     || (limits.movestogo == 1 && limits.time[us] > 0);
            const TimePoint fixedTime = limits.movetime > 0 ? limits.movetime : limits.time[us];
            const bool      timedGame =
              !fixedMove && limits.use_time_management() && limits.time[us] > 0;
            const bool analysis =
              limits.infinite
              || (!limits.use_time_management() && !limits.movetime && !limits.depth
                  && !limits.nodes && !limits.mate);

            const bool timeDisallowed =
              (fixedMove && fixedTime < 1000)
              || (timedGame
                  && ((gameBaseTime <= 60000 && limits.inc[us] < 1000)
                      || (limits.time[us] < 1000 && limits.inc[us] < 1000)));

            if (RuleConfig::drawRule == RuleConfig::DrawRule::NONE
                && (analysis || fixedMove || timedGame || limits.ponderMode) && !timeDisallowed
                && CloudEGTB::eligible_material(pos))
            {
                const bool nearSixty = RuleConfig::rule60Limit < RuleConfig::RULE60_UNLIMITED
                                    && (RuleConfig::rule60Limit - pos.rule60_count()) <= 30;
                const bool useDTC = (options["EGTB Metric"] == "DTC")
                                 || attackMode == Search::AttackMode::BARE_KING
                                 || nearSixty;
                limits.egtbRuleBans = CloudEGTB::collect_rule_bans(pos, limits.banmoves);
                limits.egtbUseDTC   = useDTC;
                limits.egtbGen      = CloudEGTB::start_query(pos, useDTC, limits.egtbRuleBans);
            }
        }
    }

    {
        const bool isAnalysis =
          limits.infinite
          || (!limits.use_time_management() && !limits.movetime && !limits.depth
              && !limits.nodes && !limits.mate);
        FortressConfig::detect(pos, isAnalysis);
    }
    const auto curAttackMode   = Search::Attack::parse(options);
    const bool curBareKing     = Search::Attack::bare_king(curAttackMode);
    const int  curBareKingSide = curBareKing ? int(pos.side_to_move()) : -1;
    bool       needTTClear     = false;
    if (curBareKing != lastBareKing || (curBareKing && curBareKingSide != lastBareKingSide))
    {
        needTTClear      = true;
        lastBareKing     = curBareKing;
        lastBareKingSide = curBareKingSide;
    }
    const bool avoidSubEligible = !curBareKing
                               && curAttackMode != Search::AttackMode::FORCED_DRAW
                               && curAttackMode != Search::AttackMode::IRON_PAWN
                               && options["Attack Mode"] != "DoubleIronSlider"
                               && !(limits.engineMatch
                                    && curAttackMode == Search::AttackMode::BEST_MOVE);
    if (avoidSubEligible && bool(options["Avoid_Exchange"]))
    {
        const int sig = (pos.count<ROOK>(WHITE) << 12)
                      | ((pos.count<KNIGHT>(WHITE) + pos.count<CANNON>(WHITE)) << 8)
                      | (pos.count<ROOK>(BLACK) << 4)
                      | (pos.count<KNIGHT>(BLACK) + pos.count<CANNON>(BLACK))
                      | (int(pos.side_to_move()) << 16);
        if (lastAvoidExchangeSig != -1 && lastAvoidExchangeSig != sig)
            needTTClear = true;
        lastAvoidExchangeSig = sig;
    }
    if (avoidSubEligible && bool(options["Avoid_Chasing"]))
    {
        const int side = int(pos.side_to_move());
        if (lastAvoidChasingSide != -1 && lastAvoidChasingSide != side)
            needTTClear = true;
        lastAvoidChasingSide = side;
    }
    if (needTTClear)
        tt.clear(threads);
    threads.start_thinking(pos, states, limits);
}

std::filesystem::path Engine::knowledge_path() const {
    const std::filesystem::path p = path_from_utf8(std::string(options["EngineKnowledge File"]));
    if (p.is_absolute() || binaryDirectory.empty())
        return p;
    std::error_code ec;
    const auto      beside = binaryDirectory / p;
    return std::filesystem::exists(beside, ec) ? beside : p;
}

// Search Algorithm (no UCI option), chosen automatically for every go:
//  1. analysis (go infinite, or no limit at all)              -> ImprovedMultiPV3
//  2. sudden death of at most 5 minutes with at most 1 s increment, or at most
//     1 s per move (go movetime, or movestogo 1), also when pondering
//                                                              -> ImprovedMultiPV2
//  3. pondering on (Ponder option, go ponder in this game)     -> ImprovedMultiPV3
//  4. pondering off                                            -> ImprovedMultiPV2
// The base time of the game is the largest remaining time seen since the last
// ucinewgame (or since the game ply went backwards, i.e. a new game).
void Engine::choose_search_algorithm(Search::LimitsType& limits) {
    using Search::SearchAlgorithm;

    if (limits.forceImproved)  // bench: always ImprovedMultiPV3, the signature stays fixed
    {
        limits.algo       = SearchAlgorithm::IMPROVED_MULTIPV3;
        limits.ponderAlgo = SearchAlgorithm::IMPROVED_MULTIPV3;
        limits.algoReason = nullptr;
        limits.engineMatch = false;
        sixtyFastGame     = false;
        RuleConfig::skySearchChase = false;  // as for go depth / nodes
        return;
    }

    const int ply = pos.game_ply();
    if (ply < gameLastPly)
        new_game_state();
    gameLastPly = ply;

    const Color     us        = pos.side_to_move();
    const bool      fixedMove = limits.movetime > 0 || (limits.movestogo == 1 && limits.time[us] > 0);
    const TimePoint fixedTime = limits.movetime > 0 ? limits.movetime : limits.time[us];
    if (!fixedMove)
        gameBaseTime = std::max(gameBaseTime, limits.time[us]);
    gamePonder = gamePonder || limits.ponderMode;

    constexpr TimePoint ShortGameMax = 5 * 60 * 1000;
    constexpr TimePoint FixedFastMax = 5 * 1000;
    constexpr TimePoint FastMoveTime = 1000;

    const bool analysis = limits.infinite
                       || (!limits.use_time_management() && !limits.movetime && !limits.depth
                           && !limits.nodes && !limits.mate);
    const bool fastMove = fixedMove
                       && fixedTime <= FastMoveTime + (limits.movetime > 0 ? TimePoint(0) : limits.inc[us]);
    const bool ponder    = bool(options["Ponder"]) || limits.ponderMode || gamePonder;
    const bool timedGame = !fixedMove && limits.use_time_management() && limits.time[us] > 0;
    const bool shortGame = timedGame && gameBaseTime <= ShortGameMax + limits.inc[us];

    // Avoid_Sixty_Move_Draw for BestMove / BareKing: 0-1 s per move, a 1 minute
    // game without increment (sudden death), or analysis.
    constexpr TimePoint OneMinuteBase = 60 * 1000;
    const bool oneMinute = timedGame && !limits.movestogo && limits.inc[us] == 0
                        && gameBaseTime <= OneMinuteBase;
    sixtyFastGame = analysis || fastMove || oneMinute;
    // 搜索中连捉／杀判断: analysis, or Ponder (后台思考) except 0-1 s per move and a
    // 1 minute game without increment.
    RuleConfig::skySearchChase = analysis || (ponder && !fastMove && !oneMinute);

    limits.engineMatch = WinPerf::is_engine_match();
    if (limits.engineMatch)
    {
        limits.algo = limits.ponderAlgo = SearchAlgorithm::ORIGINAL;
        limits.algoReason               = "Engine Match";
    }
    else if (analysis)
    {
        limits.algo = limits.ponderAlgo = SearchAlgorithm::IMPROVED_MULTIPV3;
        limits.algoReason               = "Analysis";
    }
    else if (fixedMove)
    {
        if (!ponder)
        {
            limits.algo = limits.ponderAlgo = SearchAlgorithm::ORIGINAL;
            limits.algoReason               = "Fixed time, Ponder off";
        }
        else if (fixedTime <= FixedFastMax)
        {
            limits.algo       = SearchAlgorithm::ORIGINAL;
            limits.ponderAlgo = SearchAlgorithm::IMPROVED_MULTIPV2;
            limits.algoReason = "0-5s, Ponder on";
        }
        else
        {
            limits.algo       = SearchAlgorithm::IMPROVED_MULTIPV2;
            limits.ponderAlgo = SearchAlgorithm::IMPROVED_MULTIPV3;
            limits.algoReason = "5s+, Ponder on";
        }
    }
    else if (timedGame)
    {
        if (!ponder)
        {
            limits.algo = limits.ponderAlgo = SearchAlgorithm::ORIGINAL;
            limits.algoReason               = "Timed game, Ponder off";
        }
        else if (shortGame)
        {
            limits.algo       = SearchAlgorithm::ORIGINAL;
            limits.ponderAlgo = SearchAlgorithm::IMPROVED_MULTIPV2;
            limits.algoReason = "<=5m game, Ponder on";
        }
        else
        {
            limits.algo       = SearchAlgorithm::IMPROVED_MULTIPV2;
            limits.ponderAlgo = SearchAlgorithm::IMPROVED_MULTIPV3;
            limits.algoReason = ">5m game, Ponder on";
        }
    }
    else
    {
        limits.algo = limits.ponderAlgo = SearchAlgorithm::ORIGINAL;
        limits.algoReason               = "Fixed depth/nodes";
    }
}

void Engine::new_game_state() {
    Search::Attack::killerFull = false;  // HumanKiller: HumanLike again
    gameBaseTime = 0;
    gamePonder   = false;
    gameLastPly          = -1;
    lastAvoidExchangeSig = -1;
    lastAvoidChasingSide = -1;
    lastBareKing         = false;
    lastBareKingSide     = -1;
    advantageDrawActive  = false;
    advantageDrawColor   = COLOR_NB;
}

void Engine::new_game() {
    new_game_state();
    search_clear();
}

// Avoid_Sixty_Move_Draw (see the option for the modes it applies to): with more material than
// the opponent and at most SixtyWindow plies left before the natural-move draw,
// restrict the root to captures, then to moves after which the opponent can
// capture a piece (giving material away resets the counter too, never our last
// attacking piece), then all moves. The search picks the best move of a tier and
// moves on to the next one when that move loses by force or by more than
// Attack::SixtyMaxDeficitCp (see Search::Worker::iterative_deepening()). A forced
// mate (previous score) and an explicit searchmoves list are left alone; at the
// very last ply only a capture helps, so offers are not used there.
void Engine::avoid_sixty_move_draw(Search::LimitsType& limits) {
    constexpr int SixtyWindow = 6;

    if (!limits.searchmoves.empty() || !limits.banmoves.empty() || limits.forceImproved)
        return;

    // HumanLike / HumanKiller / HumanLikeBareKing: always, whatever the option. BestMove / BareKing:
    // only with the option, in a fast game or analysis (sixtyFastGame). Forced Draw:
    // never.
    const auto mode = Search::Attack::parse(options);
    if (mode == Search::AttackMode::FORCED_DRAW
        || (!Search::Attack::human_like(mode)
            && (!options["Avoid_Sixty_Move_Draw"] || !sixtyFastGame)))
        return;

    const int left = RuleConfig::rule60Limit - pos.rule60_count();
    if (RuleConfig::rule60Limit >= RuleConfig::RULE60_UNLIMITED || left > SixtyWindow || left < 1)
        return;

    // Under DrawAsBlackWin/DrawAsRedWin the side that wins on a 60-move draw
    // must never be forced to reset the counter by capturing or offering a piece.
    if ((RuleConfig::drawRule == RuleConfig::DrawRule::BLACK_WIN && pos.side_to_move() == BLACK)
        || (RuleConfig::drawRule == RuleConfig::DrawRule::RED_WIN && pos.side_to_move() == WHITE))
        return;

    constexpr int SixtyMinAdvantageCp = 150;
    const Value   prev                = threads.main_manager()->bestPreviousScore;
    if (prev != VALUE_INFINITE)
    {
        if (is_win(prev))
            return;
        if (UCIEngine::to_cp_normalized(prev, pos) < SixtyMinAdvantageCp)
            return;
    }

    auto material = [&](Color c) {
        Value    v = VALUE_ZERO;
        Bitboard b = pos.pieces(c);
        while (b)
            v += PieceValue[pos.piece_on(pop_lsb(b))];
        return v;
    };
    const Color us = pos.side_to_move();
    if (material(us) <= material(~us))
        return;

    std::vector<std::string> captures, offers;
    for (const auto& m : MoveList<ALL>(pos))
    {
        if (pos.capture(m))
        {
            captures.push_back(UCIEngine::move(m));
            continue;
        }
        if (left < 2)
            continue;

        // The offered piece must not be our last attacking piece (rook, knight,
        // cannon or pawn): losing it would turn the draw into a lost game.
        StateInfo st;
        pos.do_move(m, st);
        const int attackers = popcount(pos.pieces(us) & pos.pieces(ROOK, KNIGHT, CANNON, PAWN));
        bool      offer     = false;
        for (const auto& r : MoveList<ALL>(pos))
            if (pos.capture(r))
            {
                const PieceType pt = type_of(pos.piece_on(r.to_sq()));
                if (attackers > 1 || pt == ADVISOR || pt == BISHOP)
                {
                    offer = true;
                    break;
                }
            }
        pos.undo_move(m);

        if (offer)
            offers.push_back(UCIEngine::move(m));
    }

    if (!captures.empty())
    {
        limits.searchmoves = std::move(captures);
        limits.sixtyOffers = std::move(offers);
    }
    else if (!offers.empty())
        limits.searchmoves = std::move(offers);
    limits.sixtyGuard = !limits.searchmoves.empty();
}

void Engine::stop() {
    threads.userStopped.store(true, std::memory_order_release);
    threads.stop = true;
}

// Windows: other processes whose name contains "pikafish", "pika", "fish",
// "cyclone" or "bugchess" (same user, not this executable) get CPU priority
// "Idle", I/O / memory priority "Very low" and EcoQoS; xiangqi GUIs (visible
// window, name with "chess", "象棋", "ethinker", "pengfei" ...) get "High".
// Called at start-up, isready and ucinewgame.
void Engine::idle_other_pikafish() const {
    if (WinPerf::refresh_engine_match_mode() || !WinPerf::real_play_active())
        return;
    WinPerf::idle_other_pikafish();
    WinPerf::boost_chess_guis();
}

void Engine::search_clear() {
    threads.stop = true;
    wait_for_search_finished();
    idle_other_pikafish();

    if (!dirty)
        return;

    tt.clear(threads);  // initializes TT
    threads.clear();    // initializes histories

    dirty = false;
}

void Engine::set_on_update_no_moves(std::function<void(const Engine::InfoShort&)>&& f) {
    updateContext.onUpdateNoMoves = std::move(f);
}

void Engine::set_on_update_full(std::function<void(const Engine::InfoFull&)>&& f) {
    updateContext.onUpdateFull = std::move(f);
}

void Engine::set_on_iter(std::function<void(const Engine::InfoIter&)>&& f) {
    updateContext.onIter = std::move(f);
}

void Engine::set_on_bestmove(std::function<void(std::string_view, std::string_view)>&& f) {
    updateContext.onBestmove = std::move(f);
}

void Engine::set_on_start(std::function<void()>&& f) { updateContext.onStart = std::move(f); }

void Engine::set_on_verify_network(std::function<void(std::string_view)>&& f) {
    onVerifyNetwork = std::move(f);
}

void Engine::wait_for_search_finished() const {
    threads.main_thread()->wait_for_search_finished();
}

std::optional<PositionSetError> Engine::set_position(const std::string&              fen,
                                                     const std::vector<std::string>& moves) {
    const std::uint64_t pos_nonce = HuanShen::LicenseGuard::vm_runtime_nonce(
      0x5C9E'71A3'4B28'D61FULL, fen.size() ^ reinterpret_cast<std::uintptr_t>(this), moves.size());
    const std::uint64_t pos_tk = HWIDLock::session_ticket();
    if (pos_tk == 0
        || HuanShen::LicenseGuard::vm_challenge(pos_nonce, 1)
             != HuanShen::LicenseGuard::vm_bind_expected(pos_tk, pos_nonce, 1))
        HWIDLock::is_authorized(std::string(options["License Key"]), nullptr, false);
    // Drop the old state and create a new one
    lastFen   = fen;
    lastMoves = moves;
    states    = StateListPtr(new std::deque<StateInfo>(1));
    auto err = pos.set(fen, &states->back());
    if (err.has_value())
        return err;

    for (const auto& move : moves)
    {
        auto m = UCIEngine::to_move(pos, move);

        if (m == Move::none())
            return PositionSetError("Illegal move: " + move);

        states->emplace_back();
        pos.do_move(m, states->back());
    }

    return std::nullopt;
}

void Engine::sync_draw_rule(bool fullClear) {
    using DR     = RuleConfig::DrawRule;
    DR effective = DR::NONE;
    switch (drawRuleOption)
    {
    case DrawRuleOption::OPPONENT_WIN :
        effective = (pos.side_to_move() == WHITE) ? DR::BLACK_WIN : DR::RED_WIN;
        break;
    case DrawRuleOption::REP_OPPONENT_WIN :
        effective = (pos.side_to_move() == WHITE) ? DR::REP_BLACK_WIN : DR::REP_RED_WIN;
        break;
    case DrawRuleOption::BLACK_WIN :
        effective = DR::BLACK_WIN;
        break;
    case DrawRuleOption::RED_WIN :
        effective = DR::RED_WIN;
        break;
    case DrawRuleOption::REP_BLACK_WIN :
        effective = DR::REP_BLACK_WIN;
        break;
    case DrawRuleOption::REP_RED_WIN :
        effective = DR::REP_RED_WIN;
        break;
    default :
        effective = advantageDrawActive
                      ? ((pos.side_to_move() == WHITE) ? DR::BLACK_WIN : DR::RED_WIN)
                      : DR::NONE;
        break;
    }

    if (effective != RuleConfig::drawRule)
    {
        RuleConfig::drawRule = effective;
        if (fullClear)
            search_clear();
        else
            tt.clear(threads);
    }
}

// modifiers

bool Engine::set_numa_config_from_option(const std::string& o) {
    engineMatchNumaApplied = false;
    if (o == "auto" || o == "system")
    {
        numaContext.set_numa_config(NumaConfig::from_system(DefaultNumaPolicy));
    }
    else if (o == "hardware")
    {
        // Don't respect affinity set in the system.
        numaContext.set_numa_config(NumaConfig::from_system(DefaultNumaPolicy, false));
    }
    else if (o == "none")
    {
        numaContext.set_numa_config(NumaConfig{});
    }
    else
    {
        auto parsed = NumaConfig::from_string(o);
        if (!parsed.has_value())
            return false;
        numaContext.set_numa_config(std::move(*parsed));
    }

    // Force reallocation of threads in case affinities need to change.
    resize_threads();
    threads.ensure_network_replicated();
    return true;
}

void Engine::resize_threads() {
    engineMatchNumaApplied = false;
    threads.stop = true;
    if (threads.num_threads() > 0)
        wait_for_search_finished();
    threads.wait_for_search_finished();
    threads.set(numaContext.get_numa_config(), {options, threads, tt, sharedHists, network},
                updateContext);

    // Reallocate the hash with the new threadpool size
    set_tt_size(options["Hash"]);
    dirty = false;  // threads.set clears histories, set_tt_size clears tt
    threads.ensure_network_replicated();
}

void Engine::set_tt_size(usize mb) {
    threads.stop = true;
    wait_for_search_finished();
    tt.resize(mb, threads);
}

void Engine::set_ponderhit(bool b) { threads.main_manager()->ponder = b; }

// network related

void Engine::verify_network() const {
    const auto file = path_from_utf8(EvalFileDefaultName);
    network->verify(onVerifyNetwork, networkFile, file);

    auto statuses = network.get_status_and_errors();
    for (usize i = 0; i < statuses.size(); ++i)
    {
        const auto [status, error] = statuses[i];
        std::string message        = "Network replica " + std::to_string(i + 1) + ": ";
        if (status == SystemWideSharedConstantAllocationStatus::NoAllocation)
        {
            message += "No allocation.";
        }
        else if (status == SystemWideSharedConstantAllocationStatus::LocalMemory)
        {
            message += "Local memory.";
        }
        else if (status == SystemWideSharedConstantAllocationStatus::SharedMemory)
        {
            message += "Shared memory.";
        }
        else
        {
            message += "Unknown status.";
        }

        if (error.has_value())
        {
            message += " " + *error;
        }

        onVerifyNetwork(message);
    }
}

LargePagePtr<Eval::NNUE::Network> Engine::get_default_network() {

    auto network_ = make_unique_large_page<NN::Network>();

    network_->load(binaryDirectory, std::filesystem::path{}, networkFile);

    return network_;
}

void Engine::load_network(const std::filesystem::path& file) {
    network.modify_and_replicate(
      [this, &file](NN::Network& network_) { network_.load(binaryDirectory, file, networkFile); });
    threads.clear();
    threads.ensure_network_replicated();
}

void Engine::save_network(const std::optional<std::filesystem::path>& file) {
    network.modify_and_replicate(
      [&file, this](NN::Network& network_) { network_.save(networkFile, file); });
}

// utility functions

void Engine::trace_eval() const {
    StateListPtr trace_states(new std::deque<StateInfo>(1));
    Position     p;
    p.set(pos.fen(), &trace_states->back());

    verify_network();

    sync_cout << "\n" << Eval::trace(p, *network) << sync_endl;
}

const OptionsMap& Engine::get_options() const { return options; }
OptionsMap&       Engine::get_options() { return options; }

std::string Engine::fen() const { return pos.fen(); }

std::optional<PositionSetError> Engine::flip() {
    wait_for_search_finished();
    return pos.flip();
}

std::string Engine::visualize() const {
    std::stringstream ss;
    ss << pos;
    return ss.str();
}

int Engine::get_hashfull(int maxAge) const { return tt.hashfull(maxAge); }

std::vector<std::pair<usize, usize>> Engine::get_bound_thread_count_by_numa_node() const {
    auto                                 counts = threads.get_bound_thread_count_by_numa_node();
    const NumaConfig&                    cfg    = numaContext.get_numa_config();
    std::vector<std::pair<usize, usize>> ratios;
    NumaIndex                            n = 0;
    for (; n < counts.size(); ++n)
        ratios.emplace_back(counts[n], cfg.num_cpus_in_numa_node(n));
    if (!counts.empty())
        for (; n < cfg.num_numa_nodes(); ++n)
            ratios.emplace_back(0, cfg.num_cpus_in_numa_node(n));
    return ratios;
}

std::string Engine::get_numa_config_as_string() const {
    return numaContext.get_numa_config().to_string();
}

std::string Engine::numa_config_information_as_string() const {
    auto cfgStr = get_numa_config_as_string();
    return "Available processors: " + cfgStr;
}

std::string Engine::thread_binding_information_as_string() const {
    auto              boundThreadsByNode = get_bound_thread_count_by_numa_node();
    std::stringstream ss;
    if (boundThreadsByNode.empty())
        return ss.str();

    bool isFirst = true;

    for (auto&& [current, total] : boundThreadsByNode)
    {
        if (!isFirst)
            ss << ":";
        ss << current << "/" << total;
        isFirst = false;
    }

    return ss.str();
}

std::string Engine::thread_allocation_information_as_string() const {
    std::stringstream ss;

    usize threadsSize = threads.size();
    ss << "Using " << threadsSize << (threadsSize > 1 ? " threads" : " thread");

    const auto& pins = threads.get_core_pins();
    if (!pins.empty())
    {
        ss << " preferring physical cores (logical processors ";
        for (usize i = 0; i < pins.size(); ++i)
            ss << (i ? "," : "") << pins[i];
        ss << ")";
    }

    auto boundThreadsByNodeStr = thread_binding_information_as_string();
    if (boundThreadsByNodeStr.empty())
        return ss.str();

    ss << " with NUMA node thread binding: ";
    ss << boundThreadsByNodeStr;

    return ss.str();
}
}
