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

#ifndef POSITION_H_INCLUDED
#define POSITION_H_INCLUDED

#include <array>
#include <algorithm>
#include <cassert>
#include <cstring>
#include <deque>
#include <iosfwd>
#include <memory>
#include <new>
#include <optional>
#include <stdexcept>
#include <string>
#include <utility>

#include "attacks.h"
#include "bitboard.h"
#include "misc.h"
#include "nnue/features/k6h4.h"
#include "types.h"

namespace Stockfish {

namespace RuleConfig {

enum class RepetitionRule {
    ASIAN,
    CHINESE,
    SKY,
    COMPUTER,
    YITIAN,
    QIZHE,
    ALLOW_CHASE,
    NO_JUDGEMENT
};

enum class DrawRule {
    NONE,
    BLACK_WIN,
    RED_WIN,
    REP_BLACK_WIN,
    REP_RED_WIN
};

extern RepetitionRule repetitionRule;
extern DrawRule       drawRule;
extern int            mateThreatDepth;
// SkyRule / QiZheRule: whether the search itself judges the chase / kill counters
// (搜索中连捉／杀判断). Only in analysis, or with Ponder (后台思考) when the game is
// neither 0-1 s per move nor a 1 minute game without increment; otherwise chases
// are judged by the root counters and the repetition cycles only. Set per search
// by Engine::choose_search_algorithm(). Consecutive checks are always counted.
extern bool           skySearchChase;
extern bool           sixtyMoveRule;
extern int            rule60MaxPly;
// Attack Mode = IronPawn (铁中兵让子模式): tracks unmoved center pawn (e3/e6) of the
// handicap-giving side; the opponent may only capture it while giving check.
extern bool           ironPawnMode;

// Derived rule-60 constants, refreshed by refresh_rule60() whenever one of the two
// options above changes. Every hot path reads exactly one of these instead of
// re-deriving "is the rule on, and what is the limit" node by node.
//   rule60Limit  : ply count at which the natural-move draw is claimed. When the
//                  rule is switched off it is RULE60_UNLIMITED, so "count >= limit",
//                  "count < limit - 4" and "limit - count" keep working unchanged.
//   rule60KeyCap : the rule60 counter is clamped to this value before it is mixed
//                  into the TT key and before the evaluation damping. With the rule
//                  on the counter can never reach it (no-op); with the rule off it
//                  stops the TT from being split into ever more buckets and keeps
//                  the damping from running past 100% and flipping the sign.
//   rule60EvalDiv: evaluation damping divisor, 2 * rule60KeyCap + 4 (244 for 120).
constexpr int RULE60_UNLIMITED = 1 << 14;
extern int    rule60Limit;
extern int    rule60KeyCap;
extern int    rule60EvalDiv;
extern int    checkCap;
// Start value of StateInfo::check10 so that "> 10" still means "beyond checkCap".
inline i16 check_base() { return i16(10 - checkCap); }
void          refresh_rule60(int rootRule60 = 0);

inline bool chinese_like() {
    return repetitionRule == RepetitionRule::CHINESE || repetitionRule == RepetitionRule::SKY;
}

inline bool uses_sky_state() {
    return repetitionRule == RepetitionRule::SKY || repetitionRule == RepetitionRule::QIZHE;
}

}  // namespace RuleConfig



struct SkyChaseMap {
    u16 attackers[16]{};

    void add(int victim, int attacker) {
        if (victim >= 0 && victim < 16 && attacker >= 0 && attacker < 16)
            attackers[victim] |= u16(1u << attacker);
    }

    SkyChaseMap exact_diff(const SkyChaseMap& before) const {
        SkyChaseMap ret;
        for (int i = 0; i < 16; ++i)
            ret.attackers[i] = attackers[i] & ~before.attackers[i];
        return ret;
    }

    u16 victims() const {
        u16 ret = 0;
        for (int i = 0; i < 16; ++i)
            if (attackers[i])
                ret |= u16(1u << i);
        return ret;
    }

    u16 chasers() const {
        u16 ret = 0;
        for (u16 a : attackers)
            ret |= a;
        return ret;
    }
};

// One move of the game history as seen by the SkyRule counters.
struct SkyMoveRecord {
    u16  checkers;     // identities of the checking pieces (check moves, sky_check_owner)
    u16  altCheckers;  // actual checking piece identities (for multi-piece 将捉 counting)
    u16  victims;      // newly chased victims (also for a check that chases)
    u16  chasers;      // identities of the chasing pieces
    bool check;
    bool capture;
    bool evasion;  // the mover was in check before the move
    bool kill;     // QiZheRule only: a non-checking move that makes a kill (一步杀)
};

// Records needed by the root counters: the longest counter (18 own moves) + this move.
constexpr int SkyCounterPlies = 2 * 19;

class TranspositionTable;
struct SharedHistories;

// StateInfo struct stores information needed to restore a Position object to
// its previous state when we retract a move. Stored inside Position::stateInfos[MAX_HIST].

struct alignas(64) StateInfo {

    // Copied when making a move (exact 64-byte cache line 0)
    Key   pawnKey;
    Key   minorPieceKey;
    Key   nonPawnKey[COLOR_NB];
    Value majorMaterial[COLOR_NB];
    i16   check10[COLOR_NB];
    int   rule60;
    // Cached repetition look-behind window (resets on capture or null move) and
    // IronPawn mask (0 when off):
    //   bit 0: WHITE e3 center pawn unmoved
    //   bit 1: BLACK e6 center pawn unmoved
    //   bit 2/3: two-knight handicap side's left/right corner rook (a0/i0 or a9/i9) unmoved
    //   bit 4/5: two-knight handicap side's straight rook on b0/h0 (or b9/h9) protected from enemy cannon
    //   bit 6: two-knight handicap side is BLACK (0 = WHITE)
    u16   repWindow;
    u8    ironPawnMask;

    // Recomputed by every move, filling cache line 0
    Piece capturedPiece;
    int   repetition;
    int   pliesFromNull;

    // Not copied when making a move (will be recomputed anyhow). A null move keeps the key.
    alignas(64) Key key;
    Bitboard        checkersBB;
    Move            move;
    Bitboard        blockersForKing[COLOR_NB];
    Bitboard        pinners[COLOR_NB];
    alignas(64) Bitboard checkSquares[PIECE_TYPE_NB];
    Bitboard             threats[PIECE_TYPE_NB];
};

static_assert(sizeof(StateInfo) == 448 && offsetof(StateInfo, key) == 64);

// SkyRule / QiZheRule per-ply sidecar state, stored in Position::skyStates[MAX_HIST]
// and only touched when RuleConfig::uses_sky_state() is true.
struct SkyStateInfo {
    u16 skyVictims;
    u16 skyCheckers;
    u16 skyChasers;
    u16 skyAltCheckers;
    u8  skyCapturedId;
    u8  skyCheckRun;
    u8  skyMaybeRun;
    u8  pad;
};
static_assert(sizeof(SkyStateInfo) == 12);

// This error should be used whenever a position is suspected to be unsupported
// by the engine. In particular positions that may cause hard errors like segmentation fault.
struct PositionSetError: std::runtime_error {
    using std::runtime_error::runtime_error;
};

// Position class stores information regarding the board representation as
// pieces, side to move, hash keys, etc. Important methods are
// do_move() and undo_move(), used by the search to update node info when
// traversing the search tree.

namespace FortressConfig {
inline bool     active       = false;
inline Color    trappedColor = BLACK;
inline Bitboard cageBB       = 0;
inline Bitboard barrierPawns = 0;
inline Bitboard barrierOpp   = 0;
inline int      trappedR     = 0;
inline int      trappedN     = 0;
inline int      trappedC     = 0;
inline int      trappedB     = 0;
inline int      trappedP     = 0;

void     detect(const class Position& pos, bool analysisMode);
Bitboard active_strip_mask(const class Position& pos, Color c);
}  // namespace FortressConfig

class Position {
   public:
    Position()                           = default;
    Position(const Position&)            = delete;
    Position& operator=(const Position&) = delete;

    // FEN string input/output
    std::optional<PositionSetError> set(const std::string& fenStr);
    void                            copy_state_infos(const Position& other);
    std::string                     fen() const;

    // Position representation
    Bitboard pieces() const;  // All pieces
    template<typename... PieceTypes>
    Bitboard pieces(PieceTypes... pts) const;
    Bitboard pieces(Color c) const;
    template<typename... PieceTypes>
    Bitboard                      pieces(Color c, PieceTypes... pts) const;
    Piece                         piece_on(Square s) const;
    const std::array<Piece, 128>& piece_array() const;
#ifdef USE_AVX512ICL
    Bitboard add_threats(Bitboard attackers, DirtyThreats& dts) const;
#endif
    bool empty(Square s) const;
    template<PieceType Pt>
    int count(Color c) const;
    template<PieceType Pt>
    int    count() const;
    Square king_square(Color c) const;
    u64    mid_encoding(Color c) const;

    // Checking
    Bitboard checkers() const;
    Bitboard blockers_for_king(Color c) const;
    Bitboard check_squares(PieceType pt) const;
    void     ensure_check_info() const;
    Bitboard pinners(Color c) const;

    // Attacks to/from a given square
    Bitboard attackers_to(Square s) const;
    Bitboard attackers_to(Square s, Bitboard occupied) const;
    template<Color c>
    void     update_blockers() const;
    Bitboard checkers_to(Color c, Square s) const;
    Bitboard checkers_to(Color c, Square s, Bitboard occupied) const;
    Bitboard xattacks_by(PieceType pt, Color c, Bitboard occupied) const;
    Bitboard threats_by(PieceType pt) const;

    // Properties of moves
    bool   legal(Move m) const;
    bool     iron_pawn_active() const;
    Square   enemy_iron_pawn_sq() const;
    Bitboard enemy_iron_rook_bb() const;
    bool  capture(Move m) const;
    bool  gives_check(Move m) const;
    Piece moved_piece(Move m) const;
    Piece captured_piece() const;

    // Doing and undoing moves
    void do_move(Move m, const TranspositionTable* tt = nullptr);
    void do_move(Move                      m,
                 bool                      givesCheck,
                 Dirties&                  dirties,
                 const TranspositionTable* tt,
                 const SharedHistories*    worker);
    void undo_move(Move m);
    void do_null_move();
    void undo_null_move();

    // Static Exchange Evaluation
    bool see_ge(Move m, int threshold = 0) const;

    // Accessing hash keys
    Key key() const;
    Key prefetch_key(Move m) const;
    Key key_after(Move m) const;
    Key pawn_key() const;
    Key minor_piece_key() const;
    Key defender_piece_key() const;
    Key non_pawn_key(Color c) const;

    // Other properties of the position
    Color side_to_move() const;
    int   game_ply() const;
    bool  rule_judge(Value& result, int ply = 0, const TranspositionTable* tt = nullptr);
    bool  rule_judge_slow(Value& result, int ply = 0, const TranspositionTable* tt = nullptr);
    bool  idle_repetition() const;
    int   rule60_count() const;
    // chased() returns a ChaseMap (victim, attacker) pair set so that the
    // perpetual-chase accumulation can correctly verify the SAME attacker keeps
    // chasing the SAME victim across the repetition cycle. This is the core of
    // the "常捉无根子" detector shared by AsianRule, SkyRule and YiTianRule.
    ChaseMap chased(Color c);
    bool  has_mate_threat(Depth d = -1,
                          int   maxDepth = RuleConfig::mateThreatDepth,
                          const TranspositionTable* tt = nullptr);
    bool  mate_threat_without(Square s, int maxDepth = RuleConfig::mateThreatDepth) const;
    // SkyRule 计数器 (天天象棋): whether playing m here exceeds one of the mover's
    // per-side check / chase / alternation counters. Used only to filter root moves.
    int   sky_counter_history(struct SkyMoveRecord* hist);
    bool  sky_counter_forbidden(Move m, const struct SkyMoveRecord* hist, int own);
    int   sky_records(struct SkyMoveRecord* out, int maxPlies, int killParity = -1);
    void  publish_sky_history();
    Value major_material(Color c) const;
    Value major_material() const;

    // Position consistency check, for debugging
    bool                            pos_is_ok() const;
    std::optional<PositionSetError> flip();

    StateInfo* state() const;
    int        hist_depth() const;
    u16        state_idx() const;
    StateInfo* state_at(int back);
    const StateInfo* state_at(int back) const;
    SkyStateInfo* sky_state();
    const SkyStateInfo* sky_state() const;
    SkyStateInfo* sky_state_at(int back);
    const SkyStateInfo* sky_state_at(int back) const;

    void put_piece(Piece pc, Square s);
    void remove_piece(Square s);
    void make_stripped_copy(Bitboard mask, Position& out) const;

   private:
    // Initialization helpers (used while setting up a position)
    void set_state() const;
    void clear_extra_bitboards() const;
    void compute_check_info() const;
    void set_threats() const;
    bool gives_special_check(Move m) const;

    // Other helpers
#ifndef USE_AVX2
    template<bool PutPiece, bool ComputeRay = true>
    void update_piece_threats(Piece pc, Square s, DirtyThreats* const dts, Bitboard line = 0) const;
#endif
    void move_piece(Square from, Square to, DirtyThreats* const dts = nullptr);
    void capture_piece(Square from, Square to, DirtyThreats* const dts);
    std::pair<Piece, int> do_move_lite(Move m);
    void                  undo_move(Move m, Piece captured, int id = 0);
    Value                 detect_chases(const Position& owner, int d, int ply = 0, const TranspositionTable* tt = nullptr);
    bool                  has_mate_threat_dfs(Depth d, int maxDepth, int& nodesLeft);
    void                  set_sky_info(Position& owner, int d);
    Value                 detect_sky_cycle(int d, int ply = 0);
    bool                  sky_chase_exceeded();
    [[gnu::noinline]] bool sky_chase_verify(int run);
    [[gnu::noinline]] bool sky_check_exceeded() const;
    [[gnu::noinline]] int  sky_check_run_limit(bool prev) const;
    [[gnu::noinline]] bool sky_check_verdict() const;
    [[gnu::noinline]] Value sky_mutual_check(int ply) const;
    // The extra bitboard b masks out checkers that should be ignored (e.g. the
    // pre-existing checkers on our own king), so that we only flag moves that
    // create NEW attacks on the king. Shared by all chasing detectors.
    bool                  chase_legal(Move m, Bitboard b = 0) const;
    bool                  has_hidden_root(Move captureMove);
    bool                  hidden_root_check(Square targetSq, int balance, int depth, int maxChecks, int& nodesLeft);
    bool                  has_forced_mate_in(int maxChecks, int& nodesLeft);
    int                   chinese_see_on_square(Square sq, int balance, Color attackerColor, int depth, int& nodesLeft);
    bool                  chinese_is_protected(Move captureMove);
    bool                  chinese_capture_is_suicide(Move captureMove);
    bool                  chinese_is_defensive_hold_chase(Square from, Square to, Color c);
    u16                   chinese_check_skewer_dfs(Color c, int checksLeft, int balSoFar, int& nodesLeft);
    u16                   chinese_check_skewer_victims(Color c);
    SkyChaseMap           sky_chased(Color c);
    template<bool AfterMove = false>
    Key adjust_key60(Key k) const;
    template<bool SkyState>
    void do_move_impl(Move m, bool givesCheck, Dirties& dirties, const SharedHistories* history);
    template<bool SkyState>
    void undo_move_impl(Move m);
    void update_iron_pawn_mask(Square from, Square to, Key& k);
    void init_id_board();
    void load_scratch_state(const StateInfo* s) {
        stateIdx                = 0;
        histDepth               = 0;
        stateInfos[0]           = *s;
        stateInfos[0].repWindow = 0;
        st                      = &stateInfos[0];
    }

    // Data members
    alignas(64) std::array<Piece, 128>  board;
    std::array<Bitboard, PIECE_TYPE_NB> byTypeBB;
    std::array<Bitboard, COLOR_NB>      byColorBB;

    int        pieceCount[PIECE_NB];
    u64        midEncoding[COLOR_NB];
    StateInfo* st;
    int        gamePly;
    int        histDepth;
    u16        stateIdx;
    Color      sideToMove;

    // Board for chasing detection
    u8 idBoard[SQUARE_NB];

    Dirties scratchDirties;

    alignas(64) StateInfo                       stateInfos[MAX_HIST];
    mutable std::unique_ptr<SkyStateInfo[]>     skyStates;

    void ensure_sky_states() const {
        if (!skyStates) [[unlikely]]
            skyStates = std::make_unique<SkyStateInfo[]>(MAX_HIST);
    }
};

std::ostream& operator<<(std::ostream& os, const Position& pos);

inline Color Position::side_to_move() const { return sideToMove; }

inline bool Position::iron_pawn_active() const { return st->ironPawnMask != 0; }

inline Square Position::enemy_iron_pawn_sq() const {
    const Color them = ~sideToMove;
    return (st->ironPawnMask & (1u << them)) ? (them == WHITE ? SQ_E3 : SQ_E6) : SQ_NONE;
}

inline Bitboard Position::enemy_iron_rook_bb() const {
    const u8 prot = st->ironPawnMask & 0x30u;
    if (!prot)
        return 0;
    const Color owner = (st->ironPawnMask & 0x40u) ? BLACK : WHITE;
    if (owner == sideToMove)
        return 0;
    Bitboard bb = 0;
    if (owner == WHITE)
    {
        if (prot & 0x10u)
            bb |= SQ_B0;
        if (prot & 0x20u)
            bb |= SQ_H0;
    }
    else
    {
        if (prot & 0x10u)
            bb |= SQ_B9;
        if (prot & 0x20u)
            bb |= SQ_H9;
    }
    return bb;
}

inline Piece Position::piece_on(Square s) const {
    assert(is_ok(s));
    return board[s];
}

inline const std::array<Piece, 128>& Position::piece_array() const { return board; }

inline bool Position::empty(Square s) const { return piece_on(s) == NO_PIECE; }

inline Piece Position::moved_piece(Move m) const { return piece_on(m.from_sq()); }

inline Bitboard Position::pieces() const { return byTypeBB[ALL_PIECES]; }

template<typename... PieceTypes>
inline Bitboard Position::pieces(PieceTypes... pts) const {
    return (byTypeBB[pts] | ...);
}

inline Bitboard Position::pieces(Color c) const { return byColorBB[c]; }

template<typename... PieceTypes>
inline Bitboard Position::pieces(Color c, PieceTypes... pts) const {
    return pieces(c) & pieces(pts...);
}

template<PieceType Pt>
inline int Position::count(Color c) const {
    return pieceCount[make_piece(c, Pt)];
}

template<PieceType Pt>
inline int Position::count() const {
    return count<Pt>(WHITE) + count<Pt>(BLACK);
}

// White's king is always in the low 64 bits (0..63), Black's in the high bits (64..89).
inline Square Position::king_square(Color c) const {
    const u64 king = c == WHITE ? u64(pieces(KING)) : u64(pieces(KING) >> 64);
    return Square(64 * c + lsb(king));
}

inline u64 Position::mid_encoding(Color c) const { return midEncoding[c]; }

inline Bitboard Position::attackers_to(Square s) const { return attackers_to(s, pieces()); }

inline Bitboard Position::checkers_to(Color c, Square s) const {
    return checkers_to(c, s, pieces());
}

// Includes X-ray attacks through the king of color ~c.
sf_always_inline Bitboard Position::xattacks_by(PieceType pt, Color c, Bitboard occupied) const {

    Bitboard threats   = 0;
    Bitboard attackers = pieces(c, pt);
    if (pt == PAWN)
        return Attacks::pawn_attacks_bb(c, attackers);
    while (attackers)
    {
        Square s = pop_lsb(attackers);
        if (pt == KING)
            threats |=
              Attacks::attacks_bb(KING, s) | (Attacks::attacks_bb(ROOK, s, occupied) & file_bb(s));
        else
            threats |= Attacks::attacks_bb(pt, s, occupied);
    }
    return threats;
}

inline Bitboard Position::threats_by(PieceType pt) const {
    if (!st->threats[ALL_PIECES])
        set_threats();
    return st->threats[pt];
}

inline Bitboard Position::checkers() const { return st->checkersBB; }

// Blockers, pinners and check squares are computed on demand like the threats, since most nodes
// return before they look at a move. generate() and legal() see to it, so they are there for every
// move that has been generated or tested. A rook on the king's square always attacks something:
// an empty set of squares means that they have not been computed yet.
inline void Position::ensure_check_info() const {
    if (!st->checkSquares[ROOK])
        compute_check_info();
}

inline void Position::clear_extra_bitboards() const {
    st->checkSquares[ROOK]  = 0;
    st->threats[ALL_PIECES] = 0;
}

inline Bitboard Position::blockers_for_king(Color c) const {
    assert(st->checkSquares[ROOK]);
    return st->blockersForKing[c];
}

inline Bitboard Position::pinners(Color c) const {
    assert(st->checkSquares[ROOK]);
    return st->pinners[c];
}

inline Bitboard Position::check_squares(PieceType pt) const {
    assert(st->checkSquares[ROOK]);
    return st->checkSquares[pt];
}

inline Key Position::key() const {
    return adjust_key60(st->key) ^ (st->repetition ? make_key(14) << 1 : 0);
}

template<bool AfterMove>
inline Key Position::adjust_key60(Key k) const {
    constexpr int R60KeyStart = 14;  // 起點：計數到呢個值先開始分桶
    constexpr int R60KeyWidth = 8;   // 桶寬：每隔幾多 ply 換一個 key 鹽

    if (st->rule60 < (R60KeyStart - AfterMove))
        return k;
    const int r = std::min(st->rule60, RuleConfig::rule60KeyCap);
    return k ^ make_key((r - (R60KeyStart - AfterMove)) / R60KeyWidth) << 1;
}

inline Key Position::pawn_key() const { return st->pawnKey ^ sideToMove; }

inline Key Position::minor_piece_key() const { return st->minorPieceKey ^ sideToMove; }

inline Key Position::non_pawn_key(Color c) const { return st->nonPawnKey[c] ^ sideToMove; }

inline Value Position::major_material(Color c) const { return st->majorMaterial[c]; }

inline Value Position::major_material() const {
    return major_material(WHITE) + major_material(BLACK);
}

inline int Position::game_ply() const { return gamePly; }

inline int Position::rule60_count() const { return st->rule60; }

inline bool Position::capture(Move m) const {
    assert(m.is_ok());
    return !empty(m.to_sq());
}

inline Piece Position::captured_piece() const { return st->capturedPiece; }

// Tests whether a legal move gives check
inline bool Position::gives_check(Move m) const {

    assert(m.is_ok());
    assert(color_of(moved_piece(m)) == sideToMove);

    const auto test = [](const Bitboard& b, Square s) {
        return bool((u64(b >> (int(s) & 64)) >> (int(s) & 63)) & 1);
    };

    const Square    from      = m.from_sq();
    const PieceType pt        = type_of(moved_piece(m));
    const bool      isBlocker = test(blockers_for_king(~sideToMove), from);
    const bool      facesKing = test(check_squares(ROOK), from);

    // Most moves neither uncover an attack nor move a cannon facing the enemy king.
    if (!(isBlocker | (facesKing & (pt == CANNON))))
        return test(check_squares(pt), m.to_sq());

    return gives_special_check(m);
}

inline void Position::put_piece(Piece pc, Square s) {

    board[s] = pc;
    byTypeBB[ALL_PIECES] |= byTypeBB[type_of(pc)] |= s;
    byColorBB[color_of(pc)] |= s;
    pieceCount[pc]++;
    pieceCount[make_piece(color_of(pc), ALL_PIECES)]++;
    midEncoding[color_of(pc)] += Eval::NNUE::Features::K6H4::MidMirrorEncoding[pc][s];
}

inline void Position::remove_piece(Square s) {

    Piece pc = board[s];

    byTypeBB[ALL_PIECES] ^= s;
    byTypeBB[type_of(pc)] ^= s;
    byColorBB[color_of(pc)] ^= s;
    board[s] = NO_PIECE;
    pieceCount[pc]--;
    pieceCount[make_piece(color_of(pc), ALL_PIECES)]--;
    midEncoding[color_of(pc)] -= Eval::NNUE::Features::K6H4::MidMirrorEncoding[pc][s];
}

#ifdef USE_AVX2
void update_piece_threats_on_move(
  std::array<Piece, 128>& board, Piece pc, Square from, Square to, DirtyThreats* const dts);
void update_piece_threats_on_capture(std::array<Piece, 128>& board,
                                     Piece                   pc,
                                     Piece                   captured,
                                     Square                  from,
                                     Square                  to,
                                     DirtyThreats* const     dts);
#endif

inline void Position::move_piece(Square from, Square to, DirtyThreats* const dts) {

    Piece    pc     = board[from];
    Bitboard fromTo = from | to;

#ifndef USE_AVX2
    const Bitboard line = dts ? Attacks::line_bb(from, to) : Bitboard(0);

    if (dts)
        update_piece_threats<false>(pc, from, dts, line);
#endif

    byTypeBB[ALL_PIECES] ^= fromTo;
    byTypeBB[type_of(pc)] ^= fromTo;
    byColorBB[color_of(pc)] ^= fromTo;
    midEncoding[color_of(pc)] -= Eval::NNUE::Features::K6H4::MidMirrorEncoding[pc][from];
    midEncoding[color_of(pc)] += Eval::NNUE::Features::K6H4::MidMirrorEncoding[pc][to];

#ifdef USE_AVX2
    if (dts)
        return update_piece_threats_on_move(board, pc, from, to, dts);
#endif

    board[from] = NO_PIECE;
    board[to]   = pc;

#ifndef USE_AVX2
    if (dts)
        update_piece_threats<true>(pc, to, dts, line);
#endif
}

inline void Position::capture_piece(Square from, Square to, DirtyThreats* const dts) {

    Piece pc       = board[from];
    Piece captured = board[to];

#ifdef USE_AVX2
    Bitboard fromTo = from | to;

    byTypeBB[ALL_PIECES] ^= from;
    byTypeBB[type_of(captured)] ^= to;
    byColorBB[color_of(captured)] ^= to;
    byTypeBB[type_of(pc)] ^= fromTo;
    byColorBB[color_of(pc)] ^= fromTo;

    pieceCount[captured]--;
    pieceCount[make_piece(color_of(captured), ALL_PIECES)]--;

    midEncoding[color_of(captured)] -= Eval::NNUE::Features::K6H4::MidMirrorEncoding[captured][to];
    midEncoding[color_of(pc)] -= Eval::NNUE::Features::K6H4::MidMirrorEncoding[pc][from];
    midEncoding[color_of(pc)] += Eval::NNUE::Features::K6H4::MidMirrorEncoding[pc][to];

    update_piece_threats_on_capture(board, pc, captured, from, to, dts);
#else
    update_piece_threats<false>(pc, from, dts);
    remove_piece(from);
    remove_piece(to);
    update_piece_threats<false, false>(captured, to, dts);
    put_piece(pc, to);
    update_piece_threats<true, false>(pc, to, dts);
#endif
}

inline void Position::do_move(Move                                       m,
                              bool                                       givesCheck,
                              Dirties&                                   dirties,
                              [[maybe_unused]] const TranspositionTable* tt,
                              const SharedHistories*                     history) {
    if (RuleConfig::uses_sky_state())
        do_move_impl<true>(m, givesCheck, dirties, history);
    else
        do_move_impl<false>(m, givesCheck, dirties, history);
}

inline void Position::undo_move(Move m) {
    if (RuleConfig::uses_sky_state())
        undo_move_impl<true>(m);
    else
        undo_move_impl<false>(m);
}

inline void Position::do_move(Move m, const TranspositionTable* tt) {
    new (&scratchDirties.dirtyThreats) DirtyThreats;
    do_move(m, gives_check(m), scratchDirties, tt, nullptr);
}

inline bool Position::rule_judge(Value& result, int ply, const TranspositionTable* tt) {
    if (!st->repetition && st->rule60 < RuleConfig::rule60Limit && gamePly < 400
        && count<PAWN>() != 0) [[likely]]
    {
        if (!RuleConfig::uses_sky_state()) [[likely]]
            return false;
        if (!RuleConfig::skySearchChase && (!skyStates || skyStates[stateIdx].skyCheckRun < 6)) [[likely]]
            return false;
    }
    return rule_judge_slow(result, ply, tt);
}

inline StateInfo*          Position::state() const { return st; }
inline int                 Position::hist_depth() const { return histDepth; }
inline u16                 Position::state_idx() const { return stateIdx; }
inline StateInfo*          Position::state_at(int back) { return &stateInfos[(stateIdx - back) & (MAX_HIST - 1)]; }
inline const StateInfo*    Position::state_at(int back) const { return &stateInfos[(stateIdx - back) & (MAX_HIST - 1)]; }
inline SkyStateInfo*       Position::sky_state() { return &skyStates[stateIdx]; }
inline const SkyStateInfo* Position::sky_state() const { return &skyStates[stateIdx]; }
inline SkyStateInfo*       Position::sky_state_at(int back) { return &skyStates[(stateIdx - back) & (MAX_HIST - 1)]; }
inline const SkyStateInfo* Position::sky_state_at(int back) const { return &skyStates[(stateIdx - back) & (MAX_HIST - 1)]; }

}  // namespace Stockfish

#endif  // #ifndef POSITION_H_INCLUDED
