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

#include "position.h"

#include <algorithm>
#include <array>
#include <cassert>
#include <cctype>
#include <climits>
#include <cstddef>
#include <initializer_list>
#include <cstring>
#include <iomanip>
#include <iostream>
#include <sstream>
#include <string_view>
#include <utility>
#include <vector>

#include "attacks.h"
#include "bitboard.h"
#include "history.h"
#include "misc.h"
#include "movegen.h"
#include "nnue/nnue_common.h"
#include "nnue/nnue_architecture.h"
#include "tt.h"
#include "uci.h"
#include "zobrist.h"

#ifdef USE_AVX2
    #include <immintrin.h>
    #include "geometry.h"
#endif

using std::string;

namespace Stockfish {

using namespace Attacks;

namespace RuleConfig {
// Defaults: AsianRule with rule120, Sixty Move Rule on.
// AsianRule/SkyRule/ChineseRule/QiZheRule keep the Sixty Move Rule on;
// YiTianRule completely disables it (弈天需手动提和，防止超过 120 步后误判和而送子).
#ifdef HS_YITIAN_EDITION
RepetitionRule repetitionRule  = RepetitionRule::YITIAN;
#elif defined(HS_DEFAULT_RULE_SKY)
RepetitionRule repetitionRule  = RepetitionRule::SKY;
#else
RepetitionRule repetitionRule  = RepetitionRule::ASIAN;
#endif
DrawRule       drawRule        = DrawRule::NONE;
int            mateThreatDepth = 4;
bool           skySearchChase  = false;
bool           sixtyMoveRule   = true;
int            rule60MaxPly    = 120;
bool           ironPawnMode    = false;
int            rule60Limit     = 120;
int            rule60KeyCap    = 120;
int            rule60EvalDiv   = 244;
// Checks counted per side towards rule 60: 10 for every rule, 20 for QiZheRule
// （棋者象棋：判断中双方将军最多只计算 20 回合）. Set by the Repetition Rule option.
// The hot path in do_move() keeps comparing with the constant 10; instead the
// per-side counters start at 10 - checkCap (see check_base()).
int            checkCap        = 10;

void refresh_rule60(int rootRule60) {
    // YiTianRule：弈天棋缘 120 步自然限著需手动提和。未达限步前正常启用，
    // 若对局到达或超过限步仍继续（如挂机对局），则自动关闭自然限著以正常行棋、
    // 防止送子；一旦发生吃子使计数归零，下一手自动恢复。
    const int  maxPly  = std::max(1, rule60MaxPly);
    const bool enabled =
      sixtyMoveRule && (repetitionRule != RepetitionRule::YITIAN || rootRule60 < maxPly);
    rule60Limit = enabled ? maxPly : RULE60_UNLIMITED;
    // With the rule off keep the upstream rule-120 shape for the TT buckets and the
    // evaluation damping instead of letting the counter run away.
    rule60KeyCap  = enabled ? maxPly : 120;
    rule60EvalDiv = 2 * rule60KeyCap + 4;
}
}  // namespace RuleConfig

namespace {

// SkyStateInfo::skyChasers doubles as the "SkyRule info computed" marker. Kings and
// pawns never chase, so a real chaser mask can never have all 16 bits set.
constexpr u16 SKY_UNCOMPUTED = 0xFFFF;

inline bool sky_cached(const SkyStateInfo* s) {
#if defined(__GNUC__) || defined(__clang__)
    return __atomic_load_n(&s->skyChasers, __ATOMIC_ACQUIRE) != SKY_UNCOMPUTED;
#else
    return s->skyChasers != SKY_UNCOMPUTED;
#endif
}

inline void sky_publish(SkyStateInfo* s, u16 victims, u16 checkers, u16 chasers,
                        u16 altCheckers = 0) {
    s->skyVictims     = victims;
    s->skyCheckers    = checkers;
    s->skyAltCheckers = altCheckers;
#if defined(__GNUC__) || defined(__clang__)
    __atomic_store_n(&s->skyChasers, chasers, __ATOMIC_RELEASE);
#else
    s->skyChasers = chasers;
#endif
}

// 天天象棋 identity of a checking piece for the 连将 counters: a cannon whose screen
// (炮架) is the piece that just moved (to) is a check by that moved piece (e.g. a cannon
// moving in front of the other cannon, 重炮), UNLESS the moved piece itself is already
// checking the king (double check such as 炮车双将, 棋例13, where both checking pieces
// must keep their own identities); otherwise the checking piece itself (also for a
// discovered check, 闪将). A checker can only have pieces between it and the king when it
// is a cannon.
inline Square sky_check_owner(Square checker, Square king, Square to, Bitboard allChecks) {
    if (allChecks & to)
        return checker;
    const int cf = file_of(checker), cr = rank_of(checker), kf = file_of(king),
              kr = rank_of(king), tf = file_of(to), tr = rank_of(to);
    const bool screen = cf == kf ? tf == cf && (tr - cr) * (tr - kr) < 0
                      : cr == kr ? tr == cr && (tf - cf) * (tf - kf) < 0
                                 : false;
    return screen ? to : checker;
}

inline void sky_invalidate(SkyStateInfo* s) {
    s->skyVictims     = 0;
    s->skyCheckers    = 0;
    s->skyAltCheckers = 0;
    s->skyChasers     = SKY_UNCOMPUTED;
}

}  // namespace

namespace Zobrist {

// The least significant bit of keys is used to store the side to move.
constexpr Key side = 1ULL;

static_assert(
  [] {
      bool any = false;
      for (int pc = 0; pc < PIECE_NB; ++pc)
          for (int sq = 0; sq < SQUARE_NB; ++sq)
              any |= (psq[pc][sq] & 1ULL);
      return !any;
  }(),
  "Least significant bit of psq keys must be zero");

struct IronKeys {
    Key ironPawn[COLOR_NB];
    Key ironRook[4];
};

constexpr IronKeys generate_iron_keys() {
    IronKeys k{};
    u64      s    = 0x9E3779B97F4A7C15ULL;
    auto     next = [&s] {
        s ^= s >> 12;
        s ^= s << 25;
        s ^= s >> 27;
        return Key(s * 2685821657736338717ULL) << 1;
    };
    k.ironPawn[WHITE] = next();
    k.ironPawn[BLACK] = next();
    for (int i = 0; i < 4; ++i)
        k.ironRook[i] = next();
    return k;
}

inline constexpr IronKeys ironKeys = generate_iron_keys();
inline constexpr auto&    ironPawn = ironKeys.ironPawn;
inline constexpr auto&    ironRook = ironKeys.ironRook;
}

namespace {

constexpr std::string_view PieceToChar(" RACPNBK racpnbk");

static constexpr Piece Pieces[] = {W_ROOK, W_ADVISOR, W_CANNON, W_PAWN, W_KNIGHT, W_BISHOP, W_KING,
                                   B_ROOK, B_ADVISOR, B_CANNON, B_PAWN, B_KNIGHT, B_BISHOP, B_KING};
}  // namespace

// Returns an ASCII representation of the position
std::ostream& operator<<(std::ostream& os, const Position& pos) {

    os << "\n +---+---+---+---+---+---+---+---+---+\n";

    for (Rank r = RANK_9;; --r)
    {
        for (File f = FILE_A; f <= FILE_I; ++f)
            os << " | " << PieceToChar[pos.piece_on(make_square(f, r))];

        os << " | " << int(r) << "\n +---+---+---+---+---+---+---+---+---+\n";

        if (r == RANK_0)
            break;
    }

    os << "   a   b   c   d   e   f   g   h   i\n"
       << "\nFen: " << pos.fen() << "\nKey: " << std::hex << std::uppercase << std::setfill('0')
       << std::setw(16) << pos.key() << std::setfill(' ') << std::dec << "\nCheckers: ";

    for (Bitboard b = pos.checkers(); b;)
        os << UCIEngine::square(pop_lsb(b)) << " ";

    return os;
}


// Initializes the position object with the given FEN string.
// The FEN string is strictly validated; if it is invalid or inconsistent,
// a PositionSetError describing the problem is returned, otherwise std::nullopt.
std::optional<PositionSetError> Position::set(const string& fenStr) {
    /*
   A FEN string defines a particular position using only the ASCII character set.

   A FEN string contains six fields separated by a space. The fields are:

   1) Piece placement (from white's perspective). Each rank is described, starting
      with rank 9 and ending with rank 0. Within each rank, the contents of each
      square are described from file A through file I. Following the Standard
      Algebraic Notation (SAN), each piece is identified by a single letter taken
      from the standard English names. White pieces are designated using upper-case
      letters ("RACPNBK") whilst Black uses lowercase ("racpnbk"). Blank squares are
      noted using digits 1 through 9 (the number of blank squares), and "/"
      separates ranks.

   2) Active color. "w" means white moves next, "b" means black.

   3) Halfmove clock. This is the number of halfmoves since the last pawn advance
      or capture. This is used to determine if a draw can be claimed under the
      fifty-move rule.

   4) Fullmove number. The number of the full move. It starts at 1, and is
      incremented after Black's move.
*/

    unsigned char      token;
    std::istringstream ss(fenStr);

    std::memset(reinterpret_cast<char*>(this), 0, offsetof(Position, stateInfos));
    std::memset(&stateInfos[0], 0, sizeof(StateInfo));
    if (RuleConfig::uses_sky_state())
    {
        ensure_sky_states();
        std::memset(&skyStates[0], 0, sizeof(SkyStateInfo));
    }
    stateIdx  = 0;
    histDepth = 0;
    st        = &stateInfos[0];
    st->check10[WHITE] = st->check10[BLACK] = RuleConfig::check_base();

    midEncoding[WHITE] = midEncoding[BLACK] = Eval::NNUE::Features::K6H4::BalanceEncoding;

    ss >> std::noskipws;

    int numPieces = 0;
    int file      = FILE_A;
    int rank      = RANK_9;

    // 1. Piece placement
    for (;;)
    {
        if (!(ss >> token))
            return PositionSetError("Invalid FEN. Unexpected end of stream.");

        if (isspace(token))
            break;

        if (isdigit(token))
        {
            const int diff = (token - '0');
            if (diff < 1)
                return PositionSetError("Invalid FEN. Invalid number of squares to skip.");

            file += diff;
            if (file > FILE_NB)
                return PositionSetError("Invalid FEN. Invalid file reached.");
        }
        else if (token == '/')
        {
            if (file != FILE_NB)
                return PositionSetError(
                  "Invalid FEN. Trying to end rank when not at the end of it.");

            --rank;
            file = FILE_A;

            if (rank < RANK_0)
                return PositionSetError("Invalid FEN. Invalid rank reached.");
        }
        else
        {
            if (file >= FILE_NB)
                return PositionSetError("Invalid FEN. Invalid file reached.");

            const usize idx = PieceToChar.find(token);
            if (idx == string::npos)
                return PositionSetError(std::string("Invalid FEN. Invalid piece: ")
                                        + std::string(1, token));

            if (++numPieces > 32)
                return PositionSetError("Invalid FEN. More than 32 pieces on the board.");

            const Square sq = make_square(File(file), Rank(rank));
            put_piece(Piece(idx), sq);

            ++file;
        }
    }

    if (rank != RANK_0 || file != FILE_NB)
        return PositionSetError("Invalid FEN. Board state encoding ended but cursor not at end.");

    if (count<KING>(WHITE) != 1 || count<KING>(BLACK) != 1)
        return PositionSetError("Unsupported position. Incorrect number of kings.");

    const std::string PieceTypeToStr[PIECE_TYPE_NB] = {"",     "rook",   "advisor", "cannon",
                                                       "pawn", "knight", "bishop",  "king"};
    constexpr int     MaxPieces[PIECE_TYPE_NB - 1]  = {0, 2, 2, 2, 5, 2, 2};
    for (Color c : {WHITE, BLACK})
    {
        for (PieceType pt = ROOK; pt < KING; ++pt)
            if (popcount(pieces(c, pt)) > MaxPieces[pt])
                return PositionSetError(std::string("Unsupported position. ")
                                        + (c == WHITE ? "WHITE " : "BLACK ") + "has more than "
                                        + std::to_string(MaxPieces[pt]) + " " + PieceTypeToStr[pt]
                                        + "s.");

        for (PieceType pt : {ADVISOR, PAWN, BISHOP, KING})
        {
            Bitboard valid = Eval::NNUE::Features::K6H4::ValidBB[make_piece(c, pt)];
            // NNUE mirroring feature does not allow white king on the right flank, we allow here.
            if (c == WHITE && pt == KING)
                valid = HalfBB[WHITE] & Palace;
            if (pieces(c, pt) & ~valid)
                return PositionSetError(std::string("Unsupported position. ")
                                        + (c == WHITE ? "WHITE " : "BLACK ") + PieceTypeToStr[pt]
                                        + "(s) on invalid positions.");
        }
    }

    // 2. Active color
    if (!(ss >> token))
        return PositionSetError("Invalid FEN. Unexpected end of stream.");
    if (token != 'w' && token != 'b')
        return PositionSetError(std::string("Invalid FEN. Invalid side to move: ")
                                + std::string(1, token));
    sideToMove = (token == 'w' ? WHITE : BLACK);
    if (!(ss >> token) || !isspace(token) || ss.eof())
        return PositionSetError("Invalid FEN. Expected whitespace after side to move.");

    while ((ss >> token) && !isspace(token))
        ;

    while ((ss >> token) && !isspace(token))
        ;

    // 3-4. Halfmove clock and fullmove number
    ss >> std::skipws >> st->rule60 >> gamePly;

    // With the Sixty Move Rule off (or YiTianRule where the 120-ply draw is manual)
    // any non-negative counter is acceptable; with it on, a position at or beyond
    // the limit is already over.
    if (st->rule60 < 0
        || (RuleConfig::repetitionRule != RuleConfig::RepetitionRule::YITIAN
            && st->rule60 >= RuleConfig::rule60Limit))
        return PositionSetError("Unsupported position. Rule60 counter out of range.");

    if (gamePly < 0 || gamePly > 100000)
        return PositionSetError("Unsupported position. Game ply out of range.");

    // Convert from fullmove starting from 1 to gamePly starting from 0,
    // handle also common incorrect FEN with fullmove = 0.
    gamePly = std::max(2 * (gamePly - 1), 0) + (sideToMove == BLACK);

    // Persistent per-colour piece identities (0..15) used by the chase detectors.
    // They follow the pieces in do_move()/undo_move(), so the SkyRule information
    // attached to a StateInfo stays valid for as long as that state exists.
    {
        int whiteId = 0, blackId = 0;
        for (Square s = SQ_A0; s <= SQ_I9; ++s)
            if (board[s] != NO_PIECE)
                idBoard[s] = color_of(board[s]) == WHITE ? whiteId++ : blackId++;
    }

    set_state();

    if (checkers_to(sideToMove, king_square(~sideToMove)))
        return PositionSetError("Unsupported position. King can be captured.");

    assert(pos_is_ok());

    return std::nullopt;
}


void Position::compute_check_info() const {

    update_blockers<WHITE>();
    update_blockers<BLACK>();

    Square ksq = king_square(~sideToMove);

    const auto [rookAtt, cannonAtt] = SliderMagics[ksq].attack_bb_both(ksq, pieces());

    st->checkSquares[PAWN]   = attacks_bb(PAWN_TO, ksq, sideToMove);
    st->checkSquares[KNIGHT] = attacks_bb(KNIGHT_TO, ksq, pieces());
    st->checkSquares[CANNON] = cannonAtt;
    st->checkSquares[ROOK]   = rookAtt;
    st->checkSquares[KING] = st->checkSquares[ADVISOR] = st->checkSquares[BISHOP] = 0;

    Bitboard hollowCannons = st->checkSquares[ROOK] & pieces(sideToMove, CANNON);
    if (hollowCannons)
    {
        Bitboard hollowCannonDiscover = Bitboard(0);
        while (hollowCannons)
            hollowCannonDiscover |= between_bb(pop_lsb(hollowCannons), ksq);
        for (PieceType pt = ROOK; pt < KING; ++pt)
            st->checkSquares[pt] |= hollowCannonDiscover;
    }
}


void Position::copy_state_infos(const Position& other) {
    std::memcpy(stateInfos, other.stateInfos, sizeof(stateInfos));
    stateIdx  = other.stateIdx;
    histDepth = other.histDepth;
    st        = &stateInfos[stateIdx];
    if (RuleConfig::uses_sky_state())
    {
        ensure_sky_states();
        if (other.skyStates)
            std::memcpy(skyStates.get(), other.skyStates.get(), sizeof(SkyStateInfo) * MAX_HIST);
        else
            std::memset(skyStates.get(), 0, sizeof(SkyStateInfo) * MAX_HIST);
        std::memcpy(idBoard, other.idBoard, sizeof(idBoard));
    }
}


// Computes the threat cache only when move generation or scoring needs it.
// Squares threatened by ~sideToMove, including x-ray attacks through our king
// (this only matters when sideToMove is in check).
void Position::set_threats() const {

    Bitboard occ            = pieces() ^ king_square(sideToMove);
    st->threats[ALL_PIECES] = st->threats[PAWN]     = xattacks_by(PAWN, ~sideToMove, occ);
    st->threats[ALL_PIECES] |= st->threats[BISHOP]  = xattacks_by(BISHOP, ~sideToMove, occ);
    st->threats[ALL_PIECES] |= st->threats[ADVISOR] = xattacks_by(ADVISOR, ~sideToMove, occ);
    st->threats[ALL_PIECES] |= st->threats[KNIGHT]  = xattacks_by(KNIGHT, ~sideToMove, occ);
    st->threats[ALL_PIECES] |= st->threats[CANNON]  = xattacks_by(CANNON, ~sideToMove, occ);
    st->threats[ALL_PIECES] |= st->threats[ROOK]    = xattacks_by(ROOK, ~sideToMove, occ);
    st->threats[ALL_PIECES] |= st->threats[KING]    = xattacks_by(KING, ~sideToMove, occ);
}


// Computes the hash keys of the position, and other
// data that once computed is updated incrementally as moves are made.
// The function is only used when a new position is set up
void Position::set_state() const {

    st->key               = 0ULL;
    st->minorPieceKey     = 0ULL;
    st->nonPawnKey[WHITE] = st->nonPawnKey[BLACK] = 0ULL;
    st->pawnKey                                   = 0ULL;
    st->majorMaterial[WHITE] = st->majorMaterial[BLACK] = VALUE_ZERO;
    st->checkersBB = checkers_to(~sideToMove, king_square(sideToMove));
    st->move       = Move::none();
    if (RuleConfig::uses_sky_state())
    {
        ensure_sky_states();
        SkyStateInfo* sky  = &skyStates[stateIdx];
        sky->skyCapturedId = 0;
        sky->skyCheckRun   = 0;
        sky->skyMaybeRun   = 0;
        sky_invalidate(sky);
    }

    clear_extra_bitboards();

    for (Bitboard b = pieces(); b;)
    {
        Square    s  = pop_lsb(b);
        Piece     pc = piece_on(s);
        PieceType pt = type_of(pc);
        st->key ^= Zobrist::psq[pc][s];

        if (pt == PAWN)
            st->pawnKey ^= Zobrist::psq[pc][s];

        else
        {
            st->nonPawnKey[color_of(pc)] ^= Zobrist::psq[pc][s];

            if (pt != KING && (pt & 1))
            {
                st->majorMaterial[color_of(pc)] += PieceValue[pc];
                if (pt != ROOK)
                    st->minorPieceKey ^= Zobrist::psq[pc][s];
            }
        }
    }

    if (sideToMove == BLACK)
        st->key ^= Zobrist::side;

    // Attack Mode = IronPawn (铁中兵让子模式): auto-detect the handicap-giving side
    // from the root FEN (fewer knights first, then lower weighted material; if equal,
    // both unmoved center pawns e3/e6 are protected). For two-knight handicaps only,
    // also enforce "不打出林车": once a straight rook moves a0->b0 / i0->h0 (or a9->b9 /
    // i9->h9 for BLACK), enemy cannons cannot capture it until it leaves that square.
    st->ironPawnMask = 0;
    if (RuleConfig::ironPawnMode)
    {
        const bool redMid = piece_on(SQ_E3) == W_PAWN;
        const bool blkMid = piece_on(SQ_E6) == B_PAWN;
        const int  wN     = count<KNIGHT>(WHITE);
        const int  bN     = count<KNIGHT>(BLACK);
        u8         mask   = 0;

        if (redMid || blkMid)
        {
            auto mat_score = [&](Color c) {
                return 9 * count<ROOK>(c) + 4 * count<CANNON>(c) + 4 * count<KNIGHT>(c)
                     + 2 * count<ADVISOR>(c) + 2 * count<BISHOP>(c) + count<PAWN>(c);
            };
            if (wN < bN)
                mask = redMid ? 1u : 0u;
            else if (bN < wN)
                mask = blkMid ? 2u : 0u;
            else
            {
                const int wM = mat_score(WHITE);
                const int bM = mat_score(BLACK);
                if (wM < bM)
                    mask = redMid ? 1u : 0u;
                else if (bM < wM)
                    mask = blkMid ? 2u : 0u;
                else
                    mask = (redMid ? 1u : 0u) | (blkMid ? 2u : 0u);
            }
        }

        if (wN == 0 && bN == 2)
        {
            if (piece_on(SQ_A0) == W_ROOK)
                mask |= 0x04u;
            else if (piece_on(SQ_B0) == W_ROOK && empty(SQ_A0))
                mask |= 0x10u;

            if (piece_on(SQ_I0) == W_ROOK)
                mask |= 0x08u;
            else if (piece_on(SQ_H0) == W_ROOK && empty(SQ_I0))
                mask |= 0x20u;
        }
        else if (bN == 0 && wN == 2)
        {
            u8 rmask = 0;
            if (piece_on(SQ_A9) == B_ROOK)
                rmask |= 0x04u;
            else if (piece_on(SQ_B9) == B_ROOK && empty(SQ_A9))
                rmask |= 0x10u;

            if (piece_on(SQ_I9) == B_ROOK)
                rmask |= 0x08u;
            else if (piece_on(SQ_H9) == B_ROOK && empty(SQ_I9))
                rmask |= 0x20u;

            if (rmask)
                mask |= rmask | 0x40u;
        }

        st->ironPawnMask = mask;
        if (mask & 0x01u)
            st->key ^= Zobrist::ironPawn[WHITE];
        if (mask & 0x02u)
            st->key ^= Zobrist::ironPawn[BLACK];
        if (mask & 0x04u)
            st->key ^= Zobrist::ironRook[0];
        if (mask & 0x08u)
            st->key ^= Zobrist::ironRook[1];
        if (mask & 0x10u)
            st->key ^= Zobrist::ironRook[2];
        if (mask & 0x20u)
            st->key ^= Zobrist::ironRook[3];
    }
}


// Returns a FEN representation of the position.
string Position::fen() const {

    int                emptyCnt;
    std::ostringstream ss;

    for (Rank r = RANK_9;; --r)
    {
        for (File f = FILE_A; f <= FILE_I; ++f)
        {
            for (emptyCnt = 0; f <= FILE_I && empty(make_square(f, r)); ++f)
                ++emptyCnt;

            if (emptyCnt)
                ss << emptyCnt;

            if (f <= FILE_I)
                ss << PieceToChar[piece_on(make_square(f, r))];
        }

        if (r == RANK_0)
            break;
        ss << '/';
    }

    ss << (sideToMove == WHITE ? " w " : " b ");

    ss << '-';

    ss << " - " << st->rule60 << " " << 1 + (gamePly - (sideToMove == BLACK)) / 2;

    return ss.str();
}


// Calculates st->blockersForKing[c] and st->pinners[~c],
// which store respectively the pieces preventing king of color c from being in check
// and the slider pieces of color ~c pinning pieces of color c to the king.
template<Color c>
void Position::update_blockers() const {

    const Square   ksq       = king_square(c);
    const Bitboard rookLines = attacks_bb(ROOK, ksq);
    const Bitboard themBB    = pieces(~c);
    const Bitboard usBB      = pieces(c);
    const Bitboard allPieces = pieces();

    Bitboard blockers = 0;
    Bitboard pinners  = 0;

    // Non-cannon snipers (rooks, enemy king, knights)
    Bitboard nonCannonSnipers =
      ((rookLines & pieces(ROOK, KING)) | (attacks_bb(KNIGHT, ksq) & pieces(KNIGHT))) & themBB;
    const Bitboard occupancy = allPieces ^ nonCannonSnipers;

    while (nonCannonSnipers)
    {
        const Square   sniperSq = pop_lsb(nonCannonSnipers);
        const Bitboard b        = between_bb(ksq, sniperSq) & occupancy;

        if (b && !more_than_one(b))
        {
            blockers |= b;
            if (b & usBB)
                pinners |= sniperSq;
        }
    }

    // Cannon snipers require two pieces strictly between ksq and sniperSq
    Bitboard cannonSnipers = rookLines & pieces(CANNON) & themBB;
    while (cannonSnipers)
    {
        const Square   sniperSq = pop_lsb(cannonSnipers);
        const Bitboard b        = (between_bb(ksq, sniperSq) ^ sniperSq) & allPieces;

        if (popcount(b) == 2)
        {
            blockers |= b;
            if (b & usBB)
                pinners |= sniperSq;
        }
    }

    st->blockersForKing[c] = blockers;
    st->pinners[~c]        = pinners;
}


// Computes a bitboard of all pieces which attack a given square.
// Slider attacks use the occupied bitboard to indicate occupancy.
Bitboard Position::attackers_to(Square s, Bitboard occupied) const {

    const auto [rookAtt, cannonAtt] = SliderMagics[s].attack_bb_both(s, occupied);
    return (attacks_bb(PAWN_TO, s, WHITE) & pieces(WHITE, PAWN))
         | (attacks_bb(PAWN_TO, s, BLACK) & pieces(BLACK, PAWN))
         | (attacks_bb(KNIGHT_TO, s, occupied) & pieces(KNIGHT)) | (rookAtt & pieces(ROOK))
         | (cannonAtt & pieces(CANNON)) | (attacks_bb(BISHOP, s, occupied) & pieces(BISHOP))
         | (attacks_bb(ADVISOR, s) & pieces(ADVISOR)) | (attacks_bb(KING, s) & pieces(KING));
}


// Computes a bitboard of all pieces of a given color
// which gives check to a given square. Slider attacks use the occupied bitboard
// to indicate occupancy.
Bitboard Position::checkers_to(Color c, Square s, Bitboard occupied) const {

    const auto [rookAtt, cannonAtt] = SliderMagics[s].attack_bb_both(s, occupied);
    return ((attacks_bb(PAWN_TO, s, c) & pieces(PAWN))
            | (attacks_bb(KNIGHT_TO, s, occupied) & pieces(KNIGHT)) | (rookAtt & pieces(KING, ROOK))
            | (cannonAtt & pieces(CANNON)))
         & pieces(c);
}


// Takes a random move and tests whether the move is legal. It is used to validate moves
// from TT that can be corrupted due to SMP concurrent access or hash position key aliasing.
// Move generation itself only produces legal moves, so the search never calls this on
// generated moves.
bool Position::legal(Move m) const {

    if (!m.is_ok() || !is_ok(m.from_sq()) || !is_ok(m.to_sq()))
        return false;

    Color  us   = sideToMove;
    Square from = m.from_sq();
    Square to   = m.to_sq();
    Piece  pc   = moved_piece(m);

    // If the 'from' square is not occupied by a piece belonging to the side to
    // move, the move is obviously not legal.
    if (pc == NO_PIECE || color_of(pc) != us)
        return false;

    // The destination square cannot be occupied by a friendly piece
    if (pieces(us) & to)
        return false;

    // Handle the special cases
    if (type_of(pc) == PAWN)
    {
        if (!(attacks_bb(PAWN, from, us) & to))
            return false;
    }
    else if (type_of(pc) == CANNON && !capture(m))
    {
        if (!(attacks_bb(ROOK, from, pieces()) & to))
            return false;
    }
    else if (!(attacks_bb(type_of(pc), from, pieces()) & to))
        return false;

    ensure_check_info();

    Bitboard occupied = (pieces() ^ from) | to;

    // If the moving piece is a king, check whether the destination square is
    // attacked by the opponent.
    bool ok;
    if (type_of(piece_on(from)) == KING)
        ok = !(to & threats_by(ALL_PIECES));
    // Moving an unpinned piece cannot expose an attack.
    else if (!checkers() && !(blockers_for_king(us) & from))
    {
        // Only a quiet move onto a king ray can create a new cannon screen.
        if (capture(m) || !(attacks_bb(ROOK, king_square(us)) & to))
            ok = true;
        else
            ok = !(attacks_bb(CANNON, king_square(us), occupied) & pieces(~us, CANNON));
    }
    else
        // A non-king move is legal if the king is not under attack after the move.
        ok = !(checkers_to(~us, king_square(us), occupied) & ~square_bb(to));

    if (!ok)
        return false;

    // IronPawn rules:
    // 1. The opponent's unmoved center pawn can only be captured while giving check.
    // 2. Two-knight handicap "不打出林车": enemy cannons cannot capture a protected straight rook.
    if (st->ironPawnMask) [[unlikely]]
    {
        if (const Square ironSq = enemy_iron_pawn_sq(); ironSq != SQ_NONE && to == ironSq)
            return gives_check(m);
        if (const Bitboard rookBB = enemy_iron_rook_bb();
            rookBB && (rookBB & to) && type_of(piece_on(from)) == CANNON)
            return false;
    }

    return true;
}


// Makes a move, and saves all information necessary
// to a StateInfo object. The move is assumed to be legal. Pseudo-legal
// moves should be filtered out before this function is called.
// If a pointer to the shared histories is passed, their entries for the
// new position will be prefetched. The TT entry is already prefetched by
// Search::Worker::do_move() via prefetch_key(), so tt is no longer used here.
void Position::init_id_board() {
    std::memset(idBoard, 0, sizeof(idBoard));
    u8 whiteId = 0, blackId = 0;
    for (Square s = SQ_A0; s <= SQ_I9; ++s)
        if (board[s] != NO_PIECE)
            idBoard[s] = color_of(board[s]) == WHITE ? whiteId++ : blackId++;
}

[[gnu::noinline]] void Position::update_iron_pawn_mask(Square from, Square to, Key& k) {
    if ((st->ironPawnMask & 0x01u) && (from == SQ_E3 || to == SQ_E3))
    {
        st->ironPawnMask &= ~0x01u;
        k ^= Zobrist::ironPawn[WHITE];
    }
    if ((st->ironPawnMask & 0x02u) && (from == SQ_E6 || to == SQ_E6))
    {
        st->ironPawnMask &= ~0x02u;
        k ^= Zobrist::ironPawn[BLACK];
    }
    if (st->ironPawnMask & 0x3Cu)
    {
        const bool   blkOwner = (st->ironPawnMask & 0x40u) != 0;
        const Square origL    = blkOwner ? SQ_A9 : SQ_A0;
        const Square origR    = blkOwner ? SQ_I9 : SQ_I0;
        const Square outL     = blkOwner ? SQ_B9 : SQ_B0;
        const Square outR     = blkOwner ? SQ_H9 : SQ_H0;

        if (st->ironPawnMask & 0x04u)
        {
            if (from == origL || to == origL)
            {
                st->ironPawnMask &= ~0x04u;
                k ^= Zobrist::ironRook[0];
                if (from == origL && to == outL)
                {
                    st->ironPawnMask |= 0x10u;
                    k ^= Zobrist::ironRook[2];
                }
            }
        }
        else if ((st->ironPawnMask & 0x10u) && (from == outL || to == outL))
        {
            st->ironPawnMask &= ~0x10u;
            k ^= Zobrist::ironRook[2];
        }

        if (st->ironPawnMask & 0x08u)
        {
            if (from == origR || to == origR)
            {
                st->ironPawnMask &= ~0x08u;
                k ^= Zobrist::ironRook[1];
                if (from == origR && to == outR)
                {
                    st->ironPawnMask |= 0x20u;
                    k ^= Zobrist::ironRook[3];
                }
            }
        }
        else if ((st->ironPawnMask & 0x20u) && (from == outR || to == outR))
        {
            st->ironPawnMask &= ~0x20u;
            k ^= Zobrist::ironRook[3];
        }

        if (!(st->ironPawnMask & 0x3Cu))
            st->ironPawnMask &= ~0x40u;
    }
}

template<bool SkyState>
void Position::do_move_impl(Move                   m,
                            bool                   givesCheck,
                            Dirties&               dirties,
                            const SharedHistories* history) {

    using namespace Eval::NNUE;

    assert(m.is_ok());

    Key k = st->key ^ Zobrist::side;

    // Copy some fields of the old state to our new StateInfo object except the
    // ones which are going to be recalculated from scratch anyway and then switch
    // our state pointer to point to the new (ready to be updated) state.
    StateInfo* previousSt = st;
    stateIdx              = (stateIdx + 1) & (MAX_HIST - 1);
    st                    = &stateInfos[stateIdx];
    ++histDepth;
    std::memcpy(st, previousSt, offsetof(StateInfo, key));
    st->move = m;
    if constexpr (SkyState)
    {
        ensure_sky_states();
        sky_invalidate(&skyStates[stateIdx]);
    }

    // Increment ply counters. Clamp to 10 checks for each side in rule 60
    // (20 for QiZheRule: the counters then start at -10, see RuleConfig::check_base()).
    // In particular, rule60 will be reset to zero later on in case of a capture.
    ++gamePly;
    if (!givesCheck || ++st->check10[sideToMove] <= 10)
    {
        if (st->check10[~sideToMove] > 10 && previousSt->checkersBB)
            ++st->check10[~sideToMove];
        else
            ++st->rule60;
    }
    if constexpr (SkyState)
        ++st->pliesFromNull;
    st->repWindow = u16(std::min<int>(st->repWindow + 1, MAX_HIST - MAX_PLY - 10 - 1));

    auto& dts = dirties.dirtyThreats;
    auto& dp  = dirties.dirtyPiece;

    Color  us       = sideToMove;
    Color  them     = ~us;
    Square from     = m.from_sq();
    Square to       = m.to_sq();
    Piece  pc       = piece_on(from);
    Piece  captured = piece_on(to);

    dp.pc   = pc;
    dp.from = from;
    dp.to   = to;

    assert(color_of(pc) == us);
    assert(captured == NO_PIECE || color_of(captured) == them);
    assert(type_of(captured) != KING);

    if (captured)
    {
        Square capsq = to;

        // If the captured piece is a pawn, update pawn hash key, otherwise
        // update major material.
        if (type_of(captured) == PAWN)
            st->pawnKey ^= Zobrist::psq[captured][capsq];

        else
        {
            st->nonPawnKey[them] ^= Zobrist::psq[captured][capsq];

            if (type_of(captured) & 1)
            {
                st->majorMaterial[them] -= PieceValue[captured];
                if (type_of(captured) != ROOK)
                    st->minorPieceKey ^= Zobrist::psq[captured][capsq];
            }
        }

        dp.remove_pc = captured;
        dp.remove_sq = capsq;

        // Update hash key
        k ^= Zobrist::psq[captured][capsq];

        // Reset rule 60 counter and repetition window
        if constexpr (SkyState)
            st->check10[WHITE] = st->check10[BLACK] = RuleConfig::check_base();
        else
            st->check10[WHITE] = st->check10[BLACK] = 0;
        st->rule60 = st->repWindow = 0;
    }
    else
        dp.remove_sq = SQ_NONE;

    // Update hash key
    k ^= Zobrist::psq[pc][from] ^ Zobrist::psq[pc][to];
    // IronPawn: update center-pawn and two-knight straight-rook ("出林车") protection masks.
    if (st->ironPawnMask) [[unlikely]]
        update_iron_pawn_mask(from, to, k);

    // Update the key with the final value
    st->key = dirties.key = k;

    // If the moving piece is a pawn, update pawn hash key.
    if (type_of(pc) == PAWN)
        st->pawnKey ^= Zobrist::psq[pc][from] ^ Zobrist::psq[pc][to];
    else
    {
        st->nonPawnKey[us] ^= Zobrist::psq[pc][from] ^ Zobrist::psq[pc][to];

        if (type_of(pc) == KNIGHT || type_of(pc) == CANNON)
            st->minorPieceKey ^= Zobrist::psq[pc][from] ^ Zobrist::psq[pc][to];
    }

    // Switch side before prefetching to get correct history entries
    sideToMove = ~sideToMove;

    if (history)
    {
        prefetch(&history->pawn_entry(*this)[pc][to]);
        prefetch(&history->pawn_correction_entry(*this));
        prefetch(&history->minor_piece_correction_entry(*this));
        prefetch(&history->nonpawn_correction_entry<WHITE>(*this));
        prefetch(&history->nonpawn_correction_entry<BLACK>(*this));
    }

    if (captured)
        capture_piece(from, to, &dts);
    else
        move_piece(from, to, &dts);

    // Set capture piece
    st->capturedPiece = captured;

    // Keep the persistent piece identities in step with the board (SkyRule / QiZheRule only)
    if constexpr (SkyState)
    {
        skyStates[stateIdx].skyCapturedId = idBoard[to];
        idBoard[to]                       = idBoard[from];
        idBoard[from]                     = 0;
    }

    // Calculate checkers bitboard (if move gives check)
    st->checkersBB = givesCheck ? checkers_to(us, king_square(them)) : Bitboard(0);
    assert(givesCheck == bool(checkers_to(us, king_square(them))));

    // 天天象棋 / 棋者象棋 连续将军 counter of the mover (its own capture clears it).
    if constexpr (SkyState)
    {
        SkyStateInfo&       sky     = skyStates[stateIdx];
        const SkyStateInfo* ownPrev = histDepth >= 2 ? sky_state_at(2) : nullptr;
        sky.skyCheckRun             = givesCheck && !captured
                                      ? u8(std::min(ownPrev ? ownPrev->skyCheckRun + 1 : 1, 255))
                                      : 0;
        sky.skyMaybeRun             = 0;
    }

    // Update king attacks used for fast check detection
    clear_extra_bitboards();

    // Calculate the repetition info. It is the ply distance from the previous
    // occurrence of the same position, negative in the 3-fold case, or zero
    // if the position was not repeated.
    st->repetition = 0;
    const int end  = st->repWindow;
    for (int i = 4; i <= end; i += 2)
    {
        const StateInfo* stp = &stateInfos[(stateIdx - i) & (MAX_HIST - 1)];
        if (stp->key == st->key)
        {
            st->repetition = stp->repetition ? -i : i;
            break;
        }
    }

    assert(pos_is_ok());

    assert(dp.pc != NO_PIECE);
    assert(!bool(captured) ^ (dp.remove_sq != SQ_NONE));
    assert(dp.from != SQ_NONE && dp.to != SQ_NONE);
}


template void Position::do_move_impl<false>(Move, bool, Dirties&, const SharedHistories*);
template void Position::do_move_impl<true>(Move, bool, Dirties&, const SharedHistories*);


// Unmakes a move. When it returns, the position should
// be restored to exactly the same state as before the move was made.
template<bool SkyState>
void Position::undo_move_impl(Move m) {

    assert(m.is_ok());

    sideToMove = ~sideToMove;

    Square from = m.from_sq();
    Square to   = m.to_sq();

    assert(empty(from));
    assert(type_of(st->capturedPiece) != KING);

    // Put back the persistent piece identities (SkyRule / QiZheRule only)
    if constexpr (SkyState)
    {
        idBoard[from] = idBoard[to];
        idBoard[to]   = skyStates ? skyStates[stateIdx].skyCapturedId : u8(0);
    }

    move_piece(to, from);  // Put the piece back at the source square

    if (st->capturedPiece)
    {
        Square capsq = to;

        put_piece(st->capturedPiece, capsq);  // Restore the captured piece
    }

    // Finally point our state pointer back to the previous state
    stateIdx = (stateIdx - 1) & (MAX_HIST - 1);
    st       = &stateInfos[stateIdx];
    --histDepth;
    --gamePly;

    assert(pos_is_ok());
}

template void Position::undo_move_impl<false>(Move);
template void Position::undo_move_impl<true>(Move);

#ifdef USE_AVX2

namespace {

using Geometry::RayBytes;

    #ifdef USE_AVX512ICL

template<bool PutPiece, bool Incoming>
sf_always_inline void write_multiple_dirties(
  __m512i squares, __m512i pieces, u64 br, Piece pc, Square s, DirtyThreats* dts) {
    static_assert(sizeof(DirtyThreat) == 4);
    static_assert(DirtyThreat::PcSqOffset == 0);

    const int dt_count = int(_mm_popcnt_u64(br));

    const DirtyThreat dt_template = Incoming ? DirtyThreat{NO_PIECE, pc, Square(0), s, PutPiece}
                                             : DirtyThreat{pc, NO_PIECE, s, Square(0), PutPiece};

    auto* write = dts->list.make_space(dt_count);

    const __m128i comp_sq = _mm512_castsi512_si128(_mm512_maskz_compress_epi8(br, squares));
    const __m128i comp_pc = _mm512_castsi512_si128(_mm512_maskz_compress_epi8(br, pieces));

    if constexpr (Incoming)
    {
        assert(dt_count <= 16);
        assert(dts->list.size() - dt_count + 16 <= 96);
        const __m512i template_v     = _mm512_set1_epi32(static_cast<int>(dt_template.raw()));
        const __m512i threat_squares = _mm512_cvtepu8_epi32(comp_sq);
        const __m512i threat_pieces =
          _mm512_slli_epi32(_mm512_cvtepu8_epi32(comp_pc), DirtyThreat::PcOffset);
        const __m512i dirties =
          _mm512_ternarylogic_epi32(template_v, threat_squares, threat_pieces, 254 /* A | B | C */);
        _mm512_storeu_si512(write, dirties);
    }
    else
    {
        assert(dt_count <= 8);
        assert(dts->list.size() - dt_count + 8 <= 96);
        const __m256i template_v = _mm256_set1_epi32(static_cast<int>(dt_template.raw()));
        const __m256i threat_squares =
          _mm256_slli_epi32(_mm256_cvtepu8_epi32(comp_sq), DirtyThreat::ThreatenedSqOffset);
        const __m256i threat_pieces =
          _mm256_slli_epi32(_mm256_cvtepu8_epi32(comp_pc), DirtyThreat::ThreatenedPcOffset);
        const __m256i dirties =
          _mm256_ternarylogic_epi32(template_v, threat_squares, threat_pieces, 254 /* A | B | C */);
        _mm256_storeu_si256(reinterpret_cast<__m256i*>(write), dirties);
    }
}

// Threats of marked pieces against those in the opposite lane (Opposite=true)
// or in the next lane (Opposite=false).
template<bool Add, bool Opposite = true>
sf_always_inline void write_pair_dirties(
  Square, __m512i squares, __m512i pieces, u64 sliders, u64 victims, DirtyThreats* dts) {
    static_assert(sizeof(DirtyThreat) == 4);
    static_assert(DirtyThreat::PcSqOffset == 0);

    const int dt_count = int(_mm_popcnt_u64(sliders));
    assert(dt_count == int(_mm_popcnt_u64(victims)) && dt_count <= 8);

    const auto compress = [](u64 m, __m512i v) {
        return _mm256_cvtepu8_epi32(_mm512_castsi512_si128(_mm512_maskz_compress_epi8(m, v)));
    };

    const auto rotate = [](__m512i v) {
        return Opposite ? Geometry::flip_lanes(v) : Geometry::rot16_lanes(v);
    };

    auto* write = dts->list.make_space(dt_count);
    assert(dts->list.size() - dt_count + 8 <= 96);

    const __m256i p1  = _mm256_slli_epi32(compress(sliders, pieces), DirtyThreat::PcOffset);
    const __m256i sq1 = compress(sliders, squares);
    const __m256i p2 =
      _mm256_slli_epi32(compress(victims, rotate(pieces)), DirtyThreat::ThreatenedPcOffset);
    const __m256i sq2 =
      _mm256_slli_epi32(compress(victims, rotate(squares)), DirtyThreat::ThreatenedSqOffset);

    const __m256i t1 = _mm256_ternarylogic_epi32(p1, sq1, p2, 254);
    __m256i       dirties;
    if constexpr (Add)
        dirties = _mm256_ternarylogic_epi32(
          t1, sq2, _mm256_set1_epi32(static_cast<int>(1u << DirtyThreat::AddOffset)), 254);
    else
        dirties = _mm256_or_si256(t1, sq2);
    _mm256_storeu_si256(reinterpret_cast<__m256i*>(write), dirties);
}

    #else

template<bool PutPiece, bool Incoming>
sf_always_inline void write_multiple_dirties(
  const RayBytes&, const RayBytes& pieces, u64 br, Piece pc, Square s, DirtyThreats* dts) {
    const int dt_count = int(_mm_popcnt_u64(br));
    auto*     write    = dts->list.make_space(dt_count);
    assert(dts->list.size() - dt_count + 2 <= 96);

    const auto& perm = Geometry::Permutations[s];

    const auto write_at = [&](int i) {
        const int    slot    = int(_tzcnt_u64(br)) & 63;
        const Piece  otherPc = Piece(pieces[slot]);
        const Square otherSq = perm[slot];
        write[i]             = Incoming ? DirtyThreat{otherPc, pc, otherSq, s, PutPiece}
                                        : DirtyThreat{pc, otherPc, s, otherSq, PutPiece};
    };

    // Unroll the first two writes branchlessly (most pieces have 0..2 threats);
    // unused scratch slots past `write + dt_count` stay within list capacity.
    write_at(0);
    br &= br - 1;
    write_at(1);
    br &= br - 1;
    for (int i = 2; br; br &= br - 1, ++i)
        write_at(i);
}

template<bool Add, bool Opposite = true>
sf_always_inline void write_pair_dirties(
  Square s, const RayBytes&, const RayBytes& pieces, u64 sliders, u64 victims, DirtyThreats* dts) {
    const auto& perm = Geometry::Permutations[s];
    for (; sliders; sliders &= sliders - 1, victims &= victims - 1)
    {
        const int slider = int(_tzcnt_u64(sliders));
        const int victim = (int(_tzcnt_u64(victims)) + (Opposite ? 32 : 16)) & 63;
        dts->list.push_back(
          {Piece(pieces[slider]), Piece(pieces[victim]), perm[slider], perm[victim], Add});
    }
}

    #endif

template<bool PutPiece>
sf_always_inline void write_discoveries(Square          s,
                                        const RayBytes& squares,
                                        const RayBytes& pieces,
                                        const RayBytes& pbit,
                                        u64             occupied,
                                        u64             first_disc,
                                        u64             second_disc,
                                        u64             is_cannon,
                                        DirtyThreats*   dts) {
    using namespace Geometry;

    const u64 is_rook   = test_pbit(pbit, PBIT_ROOK);
    const u64 is_bishop = test_pbit(pbit, PBIT_BISHOP);
    const u64 is_knight = test_pbit(pbit, PBIT_KNIGHT);

    const u64 opp_first  = ray_flip(first_disc);
    const u64 opp_second = ray_flip(second_disc);

    const u64 opp_first_fill  = ray_fill16(opp_first);
    const u64 opp_second_fill = ray_fill16(opp_second);

    const u64 rook_s    = first_disc & is_rook;
    const u64 cannon1_s = first_disc & is_cannon;
    const u64 cannon2_s = second_disc & is_cannon;

    const u64 diag1_occ = occupied & DIAG1_MASK;
    const u64 opp_diag1 = ray_flip(diag1_occ);

    // Discovered threats are rare per focus square, so guard each writer with a branch.

    // Rook (first -> opp first), cannon (first -> opp second), and bishop (diag1 -> opp diag1)
    // share sign !PutPiece and have strictly ordered lane bits (bits 0..8 below bit 9).
    const u64 bishop_disc = diag1_occ & is_bishop & opp_diag1 & BishopDiscMask[s];
    if (const u64 fused_sliders =
          (rook_s & opp_first_fill) | (cannon1_s & opp_second_fill) | bishop_disc)
        write_pair_dirties<!PutPiece>(s, squares, pieces, fused_sliders,
                                      (opp_first & ray_fill16(rook_s))
                                        | (opp_second & ray_fill16(cannon1_s)) | bishop_disc,
                                      dts);

    // Cannon at first jumping over `s` -> opposite first
    if (const u64 c1_sliders = cannon1_s & opp_first_fill)
        write_pair_dirties<PutPiece>(s, squares, pieces, c1_sliders,
                                     opp_first & ray_fill16(cannon1_s), dts);

    // Cannon at second jumping over first -> opposite first
    if (const u64 c2_sliders = cannon2_s & opp_first_fill)
        write_pair_dirties<!PutPiece>(s, squares, pieces, c2_sliders,
                                      opp_first & ray_fill16(c2_sliders), dts);

    // Knight at orth1 (lane d bit 0) jumping over `s` to diag1 in lanes (d + 1) % 4 and (d + 2) % 4
    const u64 knight_s = occupied & ORTH1_MASK & is_knight;
    if (const u64 kA_s = knight_s & (rotr64(diag1_occ, 16) >> 9))
        write_pair_dirties<!PutPiece, false>(s, squares, pieces, kA_s, kA_s << 9, dts);
    if (const u64 kB_s = knight_s & (opp_diag1 >> 9))
        write_pair_dirties<!PutPiece>(s, squares, pieces, kB_s, kB_s << 9, dts);
}

template<bool PutPiece, bool ExcludeAxis = false>
sf_always_inline void update_focus_threats(Piece                   pc,
                                           Square                  s,
                                           const RayBytes&         squares,
                                           const RayBytes&         pieces,
                                           DirtyThreats*           dts,
                                           [[maybe_unused]] Square excludeSq = SQ_NONE) {
    using namespace Geometry;

    const u64      occupied    = non_zero(pieces);
    const RayBytes pbit        = convert_pieces_to_pbit(pieces);
    const u64      occ_orth    = occupied & ORTH_MASK;
    const u64      first       = find_first(occ_orth);
    const u64      second      = find_first(occ_orth ^ first);
    const u64      diag1_empty = (~occupied) & DIAG1_MASK;
    const u64      is_cannon   = test_pbit(pbit, PBIT_CANNON);

    const u64 outgoing = outgoing_threats(pc, s, pieces, occupied, first, second, diag1_empty);
    const u64 incoming =
      incoming_threats(pc, s, pieces, pbit, first, second, diag1_empty, is_cannon);

    write_multiple_dirties<PutPiece, false>(squares, pieces, outgoing, pc, s, dts);
    write_multiple_dirties<PutPiece, true>(squares, pieces, incoming, pc, s, dts);

    if constexpr (ExcludeAxis)
    {
        const u64 axis = orthogonal_axis_exclude(s, excludeSq);
        write_discoveries<PutPiece>(s, squares, pieces, pbit, occupied, first & axis, second & axis,
                                    is_cannon, dts);
    }
    else
        write_discoveries<PutPiece>(s, squares, pieces, pbit, occupied, first, second, is_cannon,
                                    dts);
}

}  // namespace

    #ifdef USE_AVX512ICL
Bitboard Position::add_threats(Bitboard attackers, DirtyThreats& dts) const {
    using namespace Geometry;

    const BoardBytes before = load_board(board);

    while (attackers && dts.list.size() + 8 <= 96)
    {
        const Square  s           = pop_lsb(attackers);
        const Piece   pc          = piece_on(s);
        const __m512i squares     = rayspace_permutation_for(s);
        const __m512i pieces      = permute_board(squares, before);
        const u64     occupied    = non_zero(pieces);
        const u64     occ_orth    = occupied & ORTH_MASK;
        const u64     first       = find_first(occ_orth);
        const u64     second      = find_first(occ_orth ^ first);
        const u64     diag1_empty = (~occupied) & DIAG1_MASK;

        const u64 outgoing = outgoing_threats(pc, s, pieces, occupied, first, second, diag1_empty);
        write_multiple_dirties<true, false>(squares, pieces, outgoing, pc, s, &dts);
    }
    return attackers;
}
    #endif

void update_piece_threats_on_move(
  std::array<Piece, 128>& board, Piece pc, Square from, Square to, DirtyThreats* const dts) {
    using namespace Geometry;

    const BoardBytes before = load_board(board);

    board[from] = NO_PIECE;
    board[to]   = pc;

    const RayBytes src_squares = rayspace_permutation_for(from);
    const RayBytes dst_squares = rayspace_permutation_for(to);
    const RayBytes src_pieces  = permute_board(src_squares, before);
    const RayBytes dst_pieces  = permute_board_without(from, dst_squares, before);

    update_focus_threats<false, true>(pc, from, src_squares, src_pieces, dts, to);
    update_focus_threats<true, true>(pc, to, dst_squares, dst_pieces, dts, from);
}

void update_piece_threats_on_capture(std::array<Piece, 128>& board,
                                     Piece                 pc,
                                     Piece                 captured,
                                     Square                from,
                                     Square                to,
                                     DirtyThreats* const   dts) {
    using namespace Geometry;

    const BoardBytes before = load_board(board);

    board[from] = NO_PIECE;
    board[to]   = pc;

    const RayBytes src_squares = rayspace_permutation_for(from);
    const RayBytes src_pieces  = permute_board(src_squares, before);
    const RayBytes squares     = rayspace_permutation_for(to);
    const RayBytes pieces      = permute_board_without(from, squares, before);

    update_focus_threats<false>(pc, from, src_squares, src_pieces, dts);

    const u64      occupied    = non_zero(pieces);
    const RayBytes pbit        = convert_pieces_to_pbit(pieces);
    const u64      occ_orth    = occupied & ORTH_MASK;
    const u64      first       = find_first(occ_orth);
    const u64      second      = find_first(occ_orth ^ first);
    const u64      diag1_empty = (~occupied) & DIAG1_MASK;
    const u64      is_cannon   = test_pbit(pbit, PBIT_CANNON);

    const u64 raw_incoming = incoming_threats_raw(to, pbit, first, second, diag1_empty, is_cannon);
    const u64 old_outgoing =
      outgoing_threats(captured, to, pieces, occupied, first, second, diag1_empty);
    const u64 old_incoming = raw_incoming & incoming_keep_mask(captured, pieces);
    const u64 new_outgoing = outgoing_threats(pc, to, pieces, occupied, first, second, diag1_empty);
    const u64 new_incoming = raw_incoming & incoming_keep_mask(pc, pieces);

    write_multiple_dirties<false, false>(squares, pieces, old_outgoing, captured, to, dts);
    write_multiple_dirties<false, true>(squares, pieces, old_incoming, captured, to, dts);
    write_multiple_dirties<true, false>(squares, pieces, new_outgoing, pc, to, dts);
    write_multiple_dirties<true, true>(squares, pieces, new_incoming, pc, to, dts);
}

#else

inline void add_dirty_threat(DirtyThreats* const dts,
                             bool                PutPiece,
                             Piece               pc,
                             Piece               threatened,
                             Square              s,
                             Square              threatenedSq) {
    dts->list.push_back({pc, threatened, s, threatenedSq, PutPiece});
}


// Discovered threats along the line of a quiet move cancel out and are skipped.
template<bool PutPiece, bool ComputeRay>
void Position::update_piece_threats(Piece                     pc,
                                    Square                    s,
                                    DirtyThreats* const       dts,
                                    [[maybe_unused]] Bitboard line) const {
    Bitboard occupied = pieces();

    const auto [rAttacks, cAttacks] = SliderMagics[s].attack_bb_both(s, occupied);

    // Outgoing threats
    Bitboard threatened;

    switch (type_of(pc))
    {
    case PAWN :
        threatened = attacks_bb(PAWN, s, color_of(pc));
        break;
    case ROOK :
        threatened = rAttacks;
        break;
    case CANNON :
        threatened = cAttacks;
        break;

    default :
        threatened = attacks_bb(type_of(pc), s, occupied);
    }

    threatened &= occupied;

    while (threatened)
    {
        Square threatenedSq = pop_lsb(threatened);
        Piece  threatenedPc = piece_on(threatenedSq);

        assert(threatenedSq != s);
        assert(threatenedPc);

        add_dirty_threat(dts, PutPiece, pc, threatenedPc, s, threatenedSq);
    }

    // Incoming threats
    Bitboard incoming_threats = (attacks_bb(PAWN_TO, s, WHITE) & pieces(WHITE, PAWN))
                              | (attacks_bb(PAWN_TO, s, BLACK) & pieces(BLACK, PAWN))
                              | (attacks_bb(KNIGHT_TO, s, occupied) & pieces(KNIGHT))
                              | (attacks_bb(BISHOP, s, occupied) & pieces(BISHOP))
                              | (attacks_bb(ADVISOR, s) & pieces(ADVISOR))
                              | (attacks_bb(KING, s) & pieces(KING));

    // Discovered threats
    if constexpr (ComputeRay)
    {
        const auto discover = [&](bool add, Piece slider, Square sliderSq, Bitboard attacks) {
            const Bitboard discovered = ray_pass_bb(sliderSq, s) & attacks & occupied & ~line;

            assert(!more_than_one(discovered));
            if (discovered)
            {
                const Square threatenedSq = lsb(discovered);
                const Piece  threatenedPc = piece_on(threatenedSq);
                add_dirty_threat(dts, add, slider, threatenedPc, sliderSq, threatenedSq);
            }
        };

        // Rooks and cannons (jumping over the first piece before 's') threat pieces on the other side
        Bitboard sliders = (rAttacks & pieces(ROOK)) | (cAttacks & pieces(CANNON));
        while (sliders)
        {
            Square sliderSq = pop_lsb(sliders);
            Piece  slider   = piece_on(sliderSq);

            discover(!PutPiece, slider, sliderSq, rAttacks);
            add_dirty_threat(dts, PutPiece, slider, pc, sliderSq, s);
        }

        sliders = rAttacks & pieces(CANNON);
        while (sliders)
        {
            Square sliderSq = pop_lsb(sliders);
            Piece  slider   = piece_on(sliderSq);

            // Jumping over 's'
            discover(PutPiece, slider, sliderSq, rAttacks);
            // Jumping over the first piece after 's'
            discover(!PutPiece, slider, sliderSq, cAttacks);
        }

        // Knights with 's' in between threat pieces on the other side
        // Bishops with 's' in between threat pieces on the other side
        Bitboard leapers = (unconstrained_attacks_bb(KING, s) & pieces(KNIGHT))
                         | (unconstrained_attacks_bb(ADVISOR, s) & pieces(BISHOP));
        while (leapers)
        {
            Square leaperSq = pop_lsb(leapers);
            Piece  leaper   = piece_on(leaperSq);

            Bitboard discovered = leaper_pass_bb(leaperSq, s) & occupied;

            assert(type_of(leaper) == KNIGHT ? popcount(discovered) <= 2
                                             : !more_than_one(discovered));
            while (discovered)
            {
                const Square threatenedSq = pop_lsb(discovered);
                const Piece  threatenedPc = piece_on(threatenedSq);
                add_dirty_threat(dts, !PutPiece, leaper, threatenedPc, leaperSq, threatenedSq);
            }
        }
    }
    else
        incoming_threats |= (rAttacks & pieces(ROOK)) | (cAttacks & pieces(CANNON));

    while (incoming_threats)
    {
        Square srcSq = pop_lsb(incoming_threats);
        Piece  srcPc = piece_on(srcSq);

        assert(srcSq != s);
        assert(srcPc != NO_PIECE);

        add_dirty_threat(dts, PutPiece, srcPc, pc, srcSq, s);
    }
}

#endif

// Handles the rare cases of gives_check(): moving a blocker for the enemy king
// (potential discovered check) or a cannon facing the enemy king (needs a screen).
bool Position::gives_special_check(Move m) const {

    const Square    from = m.from_sq();
    const Square    to   = m.to_sq();
    const PieceType pt   = type_of(moved_piece(m));
    const Square    ksq  = king_square(~sideToMove);

    // Direct check (a cannon aligned with the enemy king needs a screen via capture)
    if (pt == CANNON && (check_squares(ROOK) & from) && aligned(from, to, ksq))
    {
        if (capture(m) && (ray_pass_bb(ksq, from) & to))
            return true;
    }
    else if (check_squares(pt) & to)
        return true;

    // Discovered check
    return (blockers_for_king(~sideToMove) & from) && (!aligned(from, to, ksq) || capture(m));
}

Key Position::prefetch_key(Move m) const {
    Square from     = m.from_sq();
    Square to       = m.to_sq();
    Piece  pc       = piece_on(from);
    Piece  captured = piece_on(to);
    Key    k        = st->key ^ Zobrist::side;

    k ^= Zobrist::psq[captured][to] ^ Zobrist::psq[pc][to] ^ Zobrist::psq[pc][from];

    if (captured)
        return k;

    return adjust_key60<true>(k);
}

Key Position::key_after(Move m) const {
    const Square from     = m.from_sq();
    const Square to       = m.to_sq();
    const Piece  pc       = piece_on(from);
    const Piece  captured = piece_on(to);
    Key          k = st->key ^ Zobrist::side ^ Zobrist::psq[captured][to] ^ Zobrist::psq[pc][to]
                   ^ Zobrist::psq[pc][from];

    if (captured)
        return k;

    Key foldMask = 0;
    for (int i = 3; i <= st->repWindow; i += 2)
    {
        const StateInfo* stp = &stateInfos[(stateIdx - i) & (MAX_HIST - 1)];
        if (stp->key == k)
        {
            foldMask = make_key(1000);
            break;
        }
    }

    int r60 = st->rule60;
    if (r60 >= 13)
    {
        if ((st->check10[sideToMove] < 10 || !gives_check(m))
            && (st->check10[~sideToMove] <= 10 || !st->checkersBB))
            ++r60;

        const int r = std::min(r60, RuleConfig::rule60KeyCap);
        if (r >= 14)
            k ^= make_key((r - 14) / 8);
    }

    return k ^ foldMask;
}


// Used to do a "null move": it flips
// the side to move without executing any move on the board.
void Position::do_null_move() {

    assert(!checkers());

    StateInfo* previousSt = st;
    stateIdx              = (stateIdx + 1) & (MAX_HIST - 1);
    st                    = &stateInfos[stateIdx];
    ++histDepth;

    // Remaining fields are recomputed, invalidated or overwritten below.
    std::memcpy(st, previousSt, offsetof(StateInfo, move));
    st->move = Move::none();

    st->key ^= Zobrist::side;

    st->repWindow     = 0;
    st->repetition    = 0;

    st->capturedPiece = NO_PIECE;
    if (RuleConfig::uses_sky_state())
    {
        st->pliesFromNull = 0;
        ensure_sky_states();
        SkyStateInfo& sky = skyStates[stateIdx];
        sky.skyCapturedId = 0;
        sky.skyCheckRun   = 0;
        sky.skyMaybeRun   = 0;
        sky_invalidate(&sky);
    }

    sideToMove = ~sideToMove;

    clear_extra_bitboards();

    assert(pos_is_ok());
}


// Must be used to undo a "null move"
void Position::undo_null_move() {

    assert(!checkers());

    stateIdx   = (stateIdx - 1) & (MAX_HIST - 1);
    st         = &stateInfos[stateIdx];
    --histDepth;
    sideToMove = ~sideToMove;
}


// Tests if the SEE (Static Exchange Evaluation)
// value of the move is greater or equal to the given threshold. We'll use an
// algorithm similar to alpha-beta pruning with a null window.
bool Position::see_ge(Move m, int threshold) const {

    assert(m.is_ok());

    Square from = m.from_sq(), to = m.to_sq();

    assert(piece_on(from) != NO_PIECE);

    int swap = PieceValue[piece_on(to)] - threshold;
    if (swap < 0)
        return false;

    swap = PieceValue[piece_on(from)] - swap;
    if (swap <= 0)
        return true;

    assert(color_of(piece_on(from)) == sideToMove);

#ifdef USE_AVX2
    using namespace Geometry;

    const RayBytes squares      = rayspace_permutation_for(to);
    const RayBytes pieces_v     = permute_board(squares, load_board(board));
    u64            occupied     = non_zero(pieces_v) & slots_without(from, squares);
    const u64      initOccupied = occupied;
    const RayBytes pbit         = convert_pieces_to_pbit(pieces_v);
    const u64      isBlack      = is_black_mask(pieces_v);

    const u64 occ_orth    = occupied & ORTH_MASK;
    const u64 first       = find_first(occ_orth);
    const u64 second      = find_first(occ_orth ^ first);
    const u64 diag1_empty = (~occupied) & DIAG1_MASK;

    const RayBytes inMask   = load_bytes(IncomingThreatsMask[to].data());
    const u64      staticIn = mask_test_bytes(occupied, pbit, inMask);
    const u64      isCannon = mask_test_pbit(occ_orth, pbit, PBIT_CANNON);
    const u64      isKing   = mask_test_pbit(occ_orth, pbit, PBIT_KING);

    u64 nonCannons = staticIn & non_cannon_reachable(first, diag1_empty);
    u64 cannons    = second & isCannon;

    // Flying general: if a king attacks `to` directly, include orthogonal king X-rays.
    const bool kingAttacks = (nonCannons & isKing) != 0;
    if (kingAttacks)
        nonCannons |= first & isKing;

    u64 attackers = nonCannons | cannons;

    // Fast exit when the opponent has no attackers to `to`.
    Color stm          = ~sideToMove;
    u64   stmAttackers = attackers & (stm == BLACK ? isBlack : ~isBlack);
    if (!stmAttackers)
        return true;

    // If the moved piece uncovers a check or is the screen of a checking cannon, the checker
    // isn't on `to`, hence capturing the moved piece is only possible with the king.
    if (((blockers_for_king(stm) & from) || (check_squares(BISHOP) & to))
        && (piece_on(to) || !aligned(from, to, king_square(stm))) && !(stmAttackers &= isKing))
        return true;

    // Ordered by ascending SEE value: PAWN(0), BISHOP(1), ADVISOR(2), CANNON(3), KNIGHT(4), ROOK(5), KING(6).
    static constexpr int SeeValues[8] = {
      PawnValue, BishopValue, AdvisorValue, CannonValue, KnightValue, RookValue, 0, 0};

    // Note: when kingAttacks is false, no king sits at ORTH1_MASK in `staticIn`, so
    // `ORTH1_MASK & ~rookOrFlyKing` always isolates pawn attackers in `stmAttackers`.
    const u64 isRook        = mask_test_pbit(occ_orth, pbit, PBIT_ROOK);
    const u64 rookOrFlyKing = kingAttacks ? (isRook | isKing) : isRook;
    const u64 allNonCannon  = staticIn | (kingAttacks ? isKing : 0ULL);

    #ifdef USE_AVX512ICL
    // Insert the variable masks in registers to avoid a 64-byte load stalling on scalar stores.
    __m512i pieceMasks = _mm512_setr_epi64(0, DIAG2_MASK, DIAG1_MASK, 0, KNIGHT_SLOTS, 0, -1, 0);
    pieceMasks         = _mm512_mask_set1_epi64(pieceMasks, 1 << 0, ORTH1_MASK & ~rookOrFlyKing);
    pieceMasks         = _mm512_mask_set1_epi64(pieceMasks, 1 << 3, isCannon);
    pieceMasks         = _mm512_mask_set1_epi64(pieceMasks, 1 << 5, isRook);
    #else
    const __m256i pmLo = _mm256_setr_epi64x(
      static_cast<long long>(ORTH1_MASK & ~rookOrFlyKing), static_cast<long long>(DIAG2_MASK),
      static_cast<long long>(DIAG1_MASK), static_cast<long long>(isCannon));
    const __m256i   pmHi = _mm256_setr_epi64x(static_cast<long long>(KNIGHT_SLOTS),
                                              static_cast<long long>(isRook), -1LL, 0LL);
    alignas(32) u64 maskArr[8];
    _mm256_store_si256(reinterpret_cast<__m256i*>(maskArr), pmLo);
    _mm256_store_si256(reinterpret_cast<__m256i*>(maskArr + 4), pmHi);
    #endif

    // Lazily project 128-bit pinners/blockers into rayspace only when a side has active pinners.
    u64 rayPinnersW = 0, rayPinnersB = 0;
    u64 rayBlockersW = 0, rayBlockersB = 0;
    u8  pinnerReady = 0;

    int res = 1;

    while (true)
    {
        // Don't allow pinned pieces to attack as long as there are
        // pinners on their original square.
        if (const Bitboard rawP = pinners(~stm))
        {
            u64&     rp   = stm == WHITE ? rayPinnersW : rayPinnersB;
            u64&     rb   = stm == WHITE ? rayBlockersW : rayBlockersB;
            const u8 flag = u8(1u << stm);
            if (!(pinnerReady & flag))
            {
                pinnerReady |= flag;
                if (const Bitboard p = rawP & (pieces() ^ from ^ to))
                {
                    const RayBytes sq   = rayspace_permutation_for(to);
                    const u64      proj = ray_bitboard_mask(sq, p) & initOccupied;
                    rp                  = int(_mm_popcnt_u64(proj)) == popcount(p) ? proj : ~0ULL;
                    rb                  = ray_bitboard_mask(sq, blockers_for_king(stm));
                }
            }

            if (rp & occupied)
            {
                stmAttackers &= ~rb;

                if (!stmAttackers)
                    break;
            }
        }

        res ^= 1;

        // Branchless least-valuable attacker selection across all 7 piece types.
    #ifdef USE_AVX512ICL
        const __m512i byType =
          _mm512_and_si512(pieceMasks, _mm512_set1_epi64(static_cast<long long>(stmAttackers)));
        const u8  hitMask = _mm512_test_epi64_mask(byType, byType);
        const int nextIdx = static_cast<int>(_tzcnt_u32(hitMask));

        if (nextIdx != 6 && (swap = SeeValues[nextIdx] - swap) < res)
            break;

        const u64 leastValuable = static_cast<u64>(
          _mm_cvtsi128_si64(_mm512_castsi512_si128(_mm512_maskz_compress_epi64(hitMask, byType))));
    #else
        const __m256i stmV    = _mm256_set1_epi64x(static_cast<long long>(stmAttackers));
        const __m256i zero    = _mm256_setzero_si256();
        const u32     z0      = static_cast<u32>(_mm256_movemask_pd(
          _mm256_castsi256_pd(_mm256_cmpeq_epi64(_mm256_and_si256(pmLo, stmV), zero))));
        const u32     z1      = static_cast<u32>(_mm256_movemask_pd(
          _mm256_castsi256_pd(_mm256_cmpeq_epi64(_mm256_and_si256(pmHi, stmV), zero))));
        const int     nextIdx = static_cast<int>(_tzcnt_u32(~(z0 | (z1 << 4))));

        if (nextIdx != 6 && (swap = SeeValues[nextIdx] - swap) < res)
            break;

        const u64 leastValuable = stmAttackers & maskArr[nextIdx];
    #endif
        occupied ^= pop_min_sq_bit(leastValuable, to);

        const u64 oo = occupied & ORTH_MASK;
        const u64 f1 = find_first(oo);
        const u64 f2 = find_first(oo ^ f1);
        const u64 d1 = (~occupied) & DIAG1_MASK;
        attackers    = (allNonCannon & non_cannon_reachable(f1, d1)) | (f2 & isCannon);

        stm = ~stm;
        attackers &= occupied;
        stmAttackers = attackers & (stm == BLACK ? isBlack : ~isBlack);

        // If we "capture" with the king but the opponent still has attackers, reverse the result.
        if (nextIdx == 6)
            return stmAttackers ? res ^ 1 : res;

        if (!stmAttackers)
            break;
    }

    return bool(res);
#else
    Bitboard occupied  = pieces() ^ from ^ to;  // xoring to is important for pinned piece logic
    Color    stm       = sideToMove;
    Bitboard attackers = attackers_to(to, occupied);

    // Flying general
    bool kingAttacks = attackers & pieces(KING);
    if (kingAttacks)
        attackers |= attacks_bb(ROOK, to, occupied) & pieces(KING);

    Bitboard nonCannons = attackers & ~pieces(CANNON);
    Bitboard cannons    = attackers & pieces(CANNON);
    Bitboard stmAttackers, bb;
    int      res = 1;

    // If the moved piece uncovers a check or is the screen of a checking cannon, the checker
    // isn't on `to`, hence capturing the moved piece is only possible with the king.
    if (((blockers_for_king(~stm) & from) || (check_squares(BISHOP) & to))
        && (piece_on(to) || !aligned(from, to, king_square(~stm))))
        attackers &= pieces(stm) | pieces(KING);

    while (true)
    {
        stm = ~stm;
        attackers &= occupied;

        // If stm has no more attackers then give up: stm loses
        if (!(stmAttackers = attackers & pieces(stm)))
            break;

        // Don't allow pinned pieces to attack as long as there are
        // pinners on their original square.
        if (pinners(~stm) & occupied)
        {
            stmAttackers &= ~blockers_for_king(stm);

            if (!stmAttackers)
                break;
        }

        res ^= 1;

        // Locate and remove the next least valuable attacker, and add to the
        // bitboard 'attackers' any protential attackers when it is removed.
        if ((bb = stmAttackers & pieces(PAWN)))
        {
            if ((swap = PawnValue - swap) < res)
                break;
            occupied ^= least_significant_square_bb(bb);

            nonCannons |=
              attacks_bb(ROOK, to, occupied) & (kingAttacks ? pieces(KING, ROOK) : pieces(ROOK));
            cannons   = attacks_bb(CANNON, to, occupied) & pieces(CANNON);
            attackers = nonCannons | cannons;
        }

        else if ((bb = stmAttackers & pieces(BISHOP)))
        {
            if ((swap = BishopValue - swap) < res)
                break;
            occupied ^= least_significant_square_bb(bb);
        }

        else if ((bb = stmAttackers & pieces(ADVISOR)))
        {
            if ((swap = AdvisorValue - swap) < res)
                break;
            occupied ^= least_significant_square_bb(bb);

            nonCannons |= attacks_bb(KNIGHT_TO, to, occupied) & pieces(KNIGHT);
            attackers = nonCannons | cannons;
        }

        else if ((bb = stmAttackers & pieces(CANNON)))
        {
            if ((swap = CannonValue - swap) < res)
                break;
            occupied ^= least_significant_square_bb(bb);

            cannons   = attacks_bb(CANNON, to, occupied) & pieces(CANNON);
            attackers = nonCannons | cannons;
        }

        else if ((bb = stmAttackers & pieces(KNIGHT)))
        {
            if ((swap = KnightValue - swap) < res)
                break;
            occupied ^= least_significant_square_bb(bb);
        }

        else if ((bb = stmAttackers & pieces(ROOK)))
        {
            swap = RookValue - swap;
            occupied ^= least_significant_square_bb(bb);

            nonCannons |=
              attacks_bb(ROOK, to, occupied) & (kingAttacks ? pieces(KING, ROOK) : pieces(ROOK));
            cannons   = attacks_bb(CANNON, to, occupied) & pieces(CANNON);
            attackers = nonCannons | cannons;
        }

        else  // KING
        {
            // If we "capture" with the king but the opponent still has attackers,
            // reverse the result.
            occupied ^= stmAttackers;
            nonCannons |= attacks_bb(ROOK, to, occupied) & pieces(KING, ROOK);
            cannons   = attacks_bb(CANNON, to, occupied) & pieces(CANNON);
            attackers = (nonCannons | cannons) & occupied;
            return (attackers & ~pieces(stm)) ? res ^ 1 : res;
        }
    }

    return bool(res);
#endif
}


// A lighter version of do_move(), used in chasing detection
std::pair<Piece, int> Position::do_move_lite(Move m) {

    assert(capture(m));

    Square from     = m.from_sq();
    Square to       = m.to_sq();
    Piece  captured = piece_on(to);
    int    id       = idBoard[to];

    // Update id board
    idBoard[to]   = idBoard[from];
    idBoard[from] = 0;

    // Update board and piece lists
    remove_piece(to);
    move_piece(from, to);

    sideToMove = ~sideToMove;

    return {captured, id};
}


// A lighter version of undo_move(), used in chasing detection
void Position::undo_move(Move m, Piece captured, int id) {

    sideToMove = ~sideToMove;

    Square from = m.from_sq();
    Square to   = m.to_sq();

    // Put back id board
    idBoard[from] = idBoard[to];
    idBoard[to]   = id;

    move_piece(to, from);  // Put the piece back at the source square

    if (captured)
        put_piece(captured, to);  // Restore the captured piece
}


// Tests whether a pseudo-legal move is chase legal
bool Position::chase_legal(Move m, Bitboard b) const {

    assert(m.is_ok());

    Color    us       = sideToMove;
    Square   from     = m.from_sq();
    Square   to       = m.to_sq();
    Bitboard occupied = (pieces() ^ from) | to;

    assert(color_of(moved_piece(m)) == us);
    assert(piece_on(king_square(us)) == make_piece(us, KING));

    // If the moving piece is a king, check whether the destination
    // square is not under new attack after the move.
    if (type_of(piece_on(from)) == KING)
        return !(checkers_to(~us, to, occupied) & ~b);

    // A non-king move is chase legal if the king is not under new attack after the move.
    return !((checkers_to(~us, king_square(us), occupied) & ~square_bb(to)) & ~b);
}


// Calculates the exact SkyRule attacker -> victim relation for a given color.
// Unlike chased(), this keeps the attacker's identity. The supplied SkyRule
// binary stores both the victim union and the chaser union for each historical move.
// Shares the same chase_legal(m, b) primitive and the same checkUs/checkThem
// semantics as chased(), so the "常捉无根子" detection stays consistent across rules.
SkyChaseMap Position::sky_chased(Color c) {

    SkyChaseMap chase;

    ensure_check_info();

    // Checkers bitboard for both sides, computed before the sideToMove swap so
    // that the semantics match chased(): checkUs is c's checker state, checkThem
    // is c's checking state. Passed to the shared chase_legal(m, b) so it only
    // flags moves that create NEW attacks on the king.
    Bitboard checkUs   = st->checkersBB;
    Bitboard checkThem = checkers_to(sideToMove, king_square(~sideToMove));
    if (c != sideToMove)
        std::swap(checkUs, checkThem);

    std::swap(c, sideToMove);

    Bitboard attackers = pieces(sideToMove) ^ pieces(sideToMove, KING, PAWN);
    while (attackers)
    {
        Square    from         = pop_lsb(attackers);
        int       attackerId   = idBoard[from];
        PieceType attackerType = type_of(piece_on(from));
        Bitboard  attacks      = attacks_bb(attackerType, from, pieces());

        // 天天象棋棋规【一】4：受牵制的子捉其他子不算捉。吃掉牵制子本身不会暴露
        // 帅（将），所以被牵子仍可捉牵制它的子（例如绊马腿的车捉该马）。
        // 【一】2 / 【二】2：未过河卒不算，过河卒算；帅（将）不算被捉子。
        if (blockers_for_king(sideToMove) & from)
            attacks &= pinners(~sideToMove) & ~pieces(KING);
        else
            attacks &= (pieces(~sideToMove) ^ pieces(~sideToMove, KING, PAWN))
                     | (pieces(~sideToMove, PAWN) & HalfBB[sideToMove]);

        // 天天象棋棋规【三】1：除车、兵外其他子捉车，无论车是否有根，算捉。
        // （车捉车走同类子路径；帅兵不在 attackers 之内。）
        Bitboard candidates = attackerType != ROOK ? attacks & pieces(~sideToMove, ROOK) : 0;

        attacks ^= candidates;
        while (candidates)
        {
            Square to = pop_lsb(candidates);
            if (chase_legal(Move(from, to), checkUs))
                chase.add(idBoard[to], attackerId);
        }

        while (attacks)
        {
            Square to = pop_lsb(attacks);
            Move   m(from, to);
            if (!chase_legal(m, checkUs))
                continue;

            // Recapturers after the capture, computed on the current board with the
            // post-capture occupancy: the victim never attacks its own square and the
            // mover is filtered out by colour, so this equals attackers_to(to) after
            // do_move(m). Only when somebody can recapture do we need the real
            // post-capture position for chase_legal().
            bool     trueChase  = true;
            Bitboard recaptures = attackers_to(to, (pieces() ^ from) | to) & pieces(~sideToMove);
            if (recaptures)
            {
                const auto [captured, id] = do_move_lite(m);
                while (recaptures)
                {
                    Square sq = pop_lsb(recaptures);
                    if (chase_legal(Move(sq, to), checkThem))
                    {
                        trueChase = false;
                        break;
                    }
                }
                undo_move(m, captured, id);
            }

            if (!trueChase)
                continue;

            if (attackerType == type_of(piece_on(to)))
            {
                sideToMove = ~sideToMove;
                // 天天象棋棋规【三】2：捉同类子不算捉，但一方受牵制不能吃子（或马被绊脚）时，算捉。
                if ((attackerType == KNIGHT && ((between_bb(from, to) ^ to) & pieces()))
                    || !chase_legal(Move(to, from), checkThem))
                    chase.add(idBoard[to], attackerId);
                sideToMove = ~sideToMove;
            }
            else
                chase.add(idBoard[to], attackerId);
        }
    }

    std::swap(c, sideToMove);
    return chase;
}


// Calculates the chase information for a given color.
// Returns a ChaseMap that encodes (victim, attacker) id pairs, so that the
// perpetual-chase accumulation in detect_chases can correctly verify that the
// SAME attacker keeps chasing the SAME victim across the repetition cycle.
// This is the shared "常捉无根子" detector used by AsianRule, ChineseRule, YiTianRule and
// QiZheRule (SkyRule has its own sky_chased() with the same 天天象棋 definition);
// each rule still applies its own scoring on top of the resulting victim mask.
ChaseMap Position::chased(Color c) {

    ChaseMap chase;

    ensure_check_info();

    // No early return on the root state (st->move == none): the standing attacks of
    // the root position are the "before" set of the first move of a cycle that
    // includes the root. Returning an empty map there made every attack of that
    // first move look newly created (24.3: a chase is what the move creates).

    // Checkers bitboard for both sides. checkUs is c's checker state, checkThem
    // is c's checking state. Passed to the shared chase_legal(m, b) so it only
    // flags moves that create NEW attacks on the king.
    Bitboard checkUs   = st->checkersBB;
    Bitboard checkThem = checkers_to(sideToMove, king_square(~sideToMove));
    if (c != sideToMove)
        std::swap(checkUs, checkThem);

    std::swap(c, sideToMove);

    // King and pawn can legally perpetual chase.
    Bitboard attackers = pieces(sideToMove) ^ pieces(sideToMove, KING, PAWN);
    while (attackers)
    {
        Square    from         = pop_lsb(attackers);
        PieceType attackerType = type_of(piece_on(from));
        Bitboard  attacks      = attacks_bb(attackerType, from, pieces());

        // Restrict to pinners if pinned, otherwise exclude attacks on unpromoted pawns and checks.
        // 天天象棋棋规【一】4：受牵制的子捉其他子不算捉。吃掉牵制子本身不会暴露
        // 帅（将），所以被牵子仍可捉牵制它的子（例如绊马腿的车捉该马）。
        // 【一】2 / 【二】2：未过河卒不算，过河卒算；帅（将）不算被捉子。
        if (blockers_for_king(sideToMove) & from)
            attacks &= pinners(~sideToMove) & ~pieces(KING);
        else
            attacks &= (pieces(~sideToMove) ^ pieces(~sideToMove, KING, PAWN))
                     | (pieces(~sideToMove, PAWN) & HalfBB[sideToMove]);

        // Rooks chased regardless of protection.
        // ChineseRule（天天象棋棋规【三】1）：除车、兵外其他子捉车，无论车是否有根，算捉。
        // AsianRule（亚象联棋例总纲 6、细则 15/20/21/37）/ YiTianRule（弈天规则 14）/
        // QiZheRule（棋者象棋棋规：长捉和亚规相同）：
        // 只有马或炮捉有根车仍算捉；士、象捉有真根之车属“长捉真根子作和”。
        // （车捉车走同类子路径；帅兵不在 attackers 之内。）
        Bitboard candidates =
          (attackerType == KNIGHT || attackerType == CANNON
           || (attackerType != ROOK
               && RuleConfig::repetitionRule == RuleConfig::RepetitionRule::CHINESE))
            ? attacks & pieces(~sideToMove, ROOK)
            : 0;

        attacks ^= candidates;
        while (candidates)
        {
            Square to = pop_lsb(candidates);
            Move   m  = Move(from, to);
            if (chase_legal(m, checkUs))
            {
                if (RuleConfig::repetitionRule == RuleConfig::RepetitionRule::CHINESE
                    && chinese_capture_is_suicide(m))
                    continue;
                chase |= make_chase(idBoard[to], idBoard[from]);
            }
        }

        // Attacks against potentially unprotected pieces.
        while (attacks)
        {
            Square to = pop_lsb(attacks);
            Move   m  = Move(from, to);

            if (chase_legal(m, checkUs))
            {
                // See sky_chased(): only enter the real post-capture position when
                // the victim's side has at least one potential recapturer.
                bool     trueChase  = true;
                Bitboard recaptures = attackers_to(to, (pieces() ^ from) | to) & pieces(~sideToMove);
                if (recaptures)
                {
                    if (RuleConfig::repetitionRule == RuleConfig::RepetitionRule::CHINESE)
                    {
                        if (chinese_is_protected(m))
                            trueChase = false;
                    }
                    else
                    {
                        const auto [captured, id] = do_move_lite(m);
                        while (recaptures)
                        {
                            Square s = pop_lsb(recaptures);
                            if (chase_legal(Move(s, to), checkThem))
                            {
                                trueChase = false;
                                break;
                            }
                        }
                        undo_move(m, captured, id);
                    }
                }

                if (trueChase && RuleConfig::repetitionRule == RuleConfig::RepetitionRule::CHINESE)
                {
                    if (has_hidden_root(m)
                        || chinese_capture_is_suicide(m)
                        || chinese_is_defensive_hold_chase(from, to, sideToMove))
                        trueChase = false;
                }

                if (trueChase)
                {
                    // Exclude mutual/symmetric attacks except pins.
                    if (attackerType == type_of(piece_on(to)))
                    {
                        sideToMove = ~sideToMove;
                        if ((attackerType == KNIGHT && ((between_bb(from, to) ^ to) & pieces()))
                            || !chase_legal(Move(to, from), checkThem))
                            chase |= make_chase(idBoard[to], idBoard[from]);
                        sideToMove = ~sideToMove;
                    }
                    else
                        chase |= make_chase(idBoard[to], idBoard[from]);
                }
            }
        }
    }

    std::swap(c, sideToMove);

    return chase;
}


namespace {

constexpr int hidden_root_piece_val(PieceType pt) {
    switch (pt)
    {
    case ROOK :
        return 9;
    case CANNON :
    case KNIGHT :
        return 4;
    case PAWN :
    case BISHOP :
    case ADVISOR :
        return 2;
    default :
        return 0;
    }
}

}  // namespace

// ChineseRule (2020 版《象棋竞赛规则》24.3 & 24.15):
// Detects "暗根" (hidden root) — after the hypothetical capture `captureMove`,
// the victim's side can force checkmate or win back the capturing piece via
// 1..3 consecutive checks with non-negative net material balance.
bool Position::hidden_root_check(
  Square targetSq, int balance, int depth, int maxChecks, int& nodesLeft) {
    if (depth >= maxChecks || nodesLeft <= 0)
        return false;

    for (const auto& chk : MoveList<ALL>(*this))
    {
        if (!gives_check(chk))
            continue;
        if (--nodesLeft <= 0)
            return false;

        const bool capturedTarget = (chk.to_sq() == targetSq);
        const int  chkGain        = hidden_root_piece_val(type_of(piece_on(chk.to_sq())));

        do_move(chk);

        bool allDefeated = true;
        for (const auto& ev : MoveList<ALL>(*this))
        {
            const int    evLoss     = hidden_root_piece_val(type_of(piece_on(ev.to_sq())));
            const Square nextTarget = capturedTarget
                                      ? SQ_NONE
                                      : (ev.from_sq() == targetSq ? ev.to_sq() : targetSq);
            const int    nextBal    = balance + chkGain - evLoss;

            do_move(ev);

            bool evDefeated = false;
            if (nextTarget == SQ_NONE)
                evDefeated = (nextBal >= 0);
            else if (piece_on(nextTarget) != NO_PIECE
                     && color_of(piece_on(nextTarget)) == ~sideToMove)
            {
                const int targetVal = hidden_root_piece_val(type_of(piece_on(nextTarget)));
                if (nextBal + targetVal >= 0)
                {
                    Bitboard capAttackers =
                      attackers_to(nextTarget, pieces()) & pieces(sideToMove);
                    while (capAttackers)
                    {
                        Square s = pop_lsb(capAttackers);
                        Move   cap(s, nextTarget);
                        if (!legal(cap))
                            continue;

                        const int moverVal = hidden_root_piece_val(type_of(piece_on(s)));
                        if (nextBal + targetVal - moverVal >= 0)
                        {
                            evDefeated = true;
                            break;
                        }

                        do_move(cap);
                        bool     recapturable = false;
                        Bitboard recs =
                          attackers_to(nextTarget, pieces()) & pieces(sideToMove);
                        while (recs)
                        {
                            Square r = pop_lsb(recs);
                            if (legal(Move(r, nextTarget)))
                            {
                                recapturable = true;
                                break;
                            }
                        }
                        undo_move(cap);

                        if (!recapturable)
                        {
                            evDefeated = true;
                            break;
                        }
                    }
                }
            }

            if (!evDefeated && depth + 1 < maxChecks && nodesLeft > 0)
                evDefeated =
                  hidden_root_check(nextTarget, nextBal, depth + 1, maxChecks, nodesLeft);

            undo_move(ev);

            if (!evDefeated)
            {
                allDefeated = false;
                break;
            }
        }

        undo_move(chk);

        if (allDefeated)
            return true;
    }

    return false;
}

bool Position::has_hidden_root(Move captureMove) {
    // Prepare a temporary StateInfo consistent with the (possibly swapped) sideToMove.
    StateInfo savedSt = *st;
    st->checkersBB    = checkers_to(~sideToMove, king_square(sideToMove));
    clear_extra_bitboards();

    if (!legal(captureMove))
    {
        *st = savedSt;
        return false;
    }

    const int victimVal = hidden_root_piece_val(type_of(piece_on(captureMove.to_sq())));
    do_move(captureMove);

    int        nodesLeft = 128;
    const bool found =
      hidden_root_check(captureMove.to_sq(), -victimVal, 0, 3, nodesLeft);

    undo_move(captureMove);
    *st = savedSt;
    return found;
}


// ChineseRule helper: returns true if sideToMove can force checkmate in at most
// maxChecks consecutive checking moves (bounded by nodesLeft).
bool Position::has_forced_mate_in(int maxChecks, int& nodesLeft) {
    if (nodesLeft <= 0 || maxChecks <= 0)
        return false;
    --nodesLeft;

    for (const auto& m : MoveList<ALL>(*this))
    {
        if (!gives_check(m))
            continue;

        do_move(m);

        MoveList<ALL> evasions(*this);
        if (evasions.size() == 0)
        {
            undo_move(m);
            return true;  // checkmate!
        }

        if (maxChecks > 1 && nodesLeft > 0)
        {
            bool allMated = true;
            for (const auto& ev : evasions)
            {
                if (nodesLeft <= 0)
                {
                    allMated = false;
                    break;
                }
                do_move(ev);
                const bool mated = has_forced_mate_in(maxChecks - 1, nodesLeft);
                undo_move(ev);
                if (!mated)
                {
                    allMated = false;
                    break;
                }
            }
            if (allMated)
            {
                undo_move(m);
                return true;
            }
        }

        undo_move(m);
        if (nodesLeft <= 0)
            break;
    }
    return false;
}


// ChineseRule helper: exact capture-only minimax SEE on square `sq` (from
// attackerColor's POV). Each side may stand pat or legally recapture on `sq`.
int Position::chinese_see_on_square(Square sq, int balance, Color attackerColor, int depth, int& nodesLeft) {
    if (depth >= 8 || nodesLeft <= 0)
        return balance;
    --nodesLeft;

    const bool  maximizing = (sideToMove == attackerColor);
    int         best       = balance;
    const Piece targetPc   = piece_on(sq);
    if (targetPc == NO_PIECE || color_of(targetPc) == sideToMove)
        return balance;

    const int gain = hidden_root_piece_val(type_of(targetPc));
    Bitboard  caps = attackers_to(sq, pieces()) & pieces(sideToMove);
    while (caps && nodesLeft > 0)
    {
        Square from = pop_lsb(caps);
        Move   m(from, sq);
        if (!legal(m))
            continue;

        do_move(m);
        const int nextBal = maximizing ? (balance + gain) : (balance - gain);
        const int score   = chinese_see_on_square(sq, nextBal, attackerColor, depth + 1, nodesLeft);
        undo_move(m);

        if (maximizing)
            best = std::max(best, score);
        else
            best = std::min(best, score);
    }
    return best;
}


// ChineseRule (2020 Rules Ch. 6): determines whether the target of `captureMove`
// has a TRUE root (真根). Returns false (NOT protected -> counts as chase) when:
//   - Every legal recapture walks into a forced checkmate (假根, e.g. pinned to mate), OR
//   - After every legal recapture, the attacker still wins net material on `to`
//     (少根 / 長劫) or wins net material via a check-skewer (將軍抽吃劫子).
bool Position::chinese_is_protected(Move captureMove) {
    StateInfo savedSt = *st;
    st->checkersBB    = checkers_to(~sideToMove, king_square(sideToMove));
    clear_extra_bitboards();

    if (!legal(captureMove))
    {
        *st = savedSt;
        return true;
    }

    const Color attackerColor = sideToMove;
    const Square to           = captureMove.to_sq();
    const int    victimVal    = hidden_root_piece_val(type_of(piece_on(to)));
    const int    attackerVal  = hidden_root_piece_val(type_of(piece_on(captureMove.from_sq())));

    do_move(captureMove);

    bool     hasTrueRoot = false;
    Bitboard recaps      = attackers_to(to, pieces()) & pieces(sideToMove);
    while (recaps)
    {
        Square s = pop_lsb(recaps);
        Move   recap(s, to);
        if (!legal(recap))
            continue;

        do_move(recap);

        // 1. Fake root (假根): recapturing allows the attacker a forced checkmate.
        int        mateNodes = 64;
        const bool isFakeMate = has_forced_mate_in(2, mateNodes);
        if (!isFakeMate)
        {
            // 2. Insufficient root (少根 / 長劫): check net SEE balance on `to`.
            int       seeNodes = 32;
            const int initBal  = victimVal - attackerVal;
            const int seeBal   = chinese_see_on_square(to, initBal, attackerColor, 0, seeNodes);
            if (seeBal <= 0)
            {
                // 3. Also check if attacker can win net material (> 0) via check-skewer
                // after this recapture (利用將軍抽吃劫子).
                int        chkNodes = 48;
                const bool canSkewerWin =
                  hidden_root_check(to, initBal - 1, 0, 2, chkNodes);
                if (!canSkewerWin)
                    hasTrueRoot = true;
            }
        }

        undo_move(recap);
        if (hasTrueRoot)
            break;
    }

    undo_move(captureMove);
    *st = savedSt;
    return hasTrueRoot;
}


// ChineseRule: an attacker that cannot leave its defensive post without getting
// immediately checkmated (離開要道即自殺) does not count as chasing.
bool Position::chinese_capture_is_suicide(Move captureMove) {
    StateInfo savedSt = *st;
    st->checkersBB    = checkers_to(~sideToMove, king_square(sideToMove));
    clear_extra_bitboards();

    if (!legal(captureMove))
    {
        *st = savedSt;
        return true;
    }

    do_move(captureMove);
    int        nodesLeft = 64;
    const bool suicide   = has_forced_mate_in(2, nodesLeft);
    undo_move(captureMove);

    *st = savedSt;
    return suicide;
}


// ChineseRule: when a side has ONLY ONE attacking piece (rook/knight/cannon/pawn),
// chasing an opponent advisor or bishop while staying on a defensive draw-holding
// post (守和要道) counts as an IDLE move (閒著), not a chase.
bool Position::chinese_is_defensive_hold_chase(Square from, Square to, Color c) {
    const PieceType victimType = type_of(piece_on(to));
    if (victimType != ADVISOR && victimType != BISHOP)
        return false;

    const int ourAttackers = count<ROOK>(c) + count<KNIGHT>(c) + count<CANNON>(c) + count<PAWN>(c);
    if (ourAttackers != 1)
        return false;

    const Color opp          = ~c;
    const int   oppAttackers = count<ROOK>(opp) + count<KNIGHT>(opp) + count<CANNON>(opp) + count<PAWN>(opp);
    if (oppAttackers == 0)
        return false;

    const Color origStm = sideToMove;
    StateInfo   savedSt = *st;
    sideToMove          = opp;
    st->checkersBB      = checkers_to(c, king_square(opp));
    clear_extra_bitboards();

    // First verify opponent does not already have an unstoppable checking mate
    // with `from` present on its defensive post.
    int        nodesWith = 96;
    const bool mateWith  = has_forced_mate_in(3, nodesWith);
    bool       isHold    = false;

    if (!mateWith)
    {
        const Piece savedPc = piece_on(from);
        remove_piece(from);
        if (checkers_to(opp, king_square(c)))
            isHold = true;  // directly shielding our king
        else
        {
            st->checkersBB = checkers_to(c, king_square(opp));
            clear_extra_bitboards();
            int nodesWithout = 128;
            isHold           = has_forced_mate_in(3, nodesWithout);
        }
        put_piece(savedPc, from);
    }

    sideToMove = origStm;
    *st        = savedSt;
    return isHold;
}


// ChineseRule (長抽 / 要脅抽子): returns a bitmask of opponent piece IDs that `c`
// threatens to win with net material gain via up to 2 consecutive checks (一將／兩將抽吃).
u16 Position::chinese_check_skewer_dfs(Color c, int checksLeft, int balSoFar, int& nodesLeft) {
    u16 victims = 0;

    for (const auto& chk : MoveList<ALL>(*this))
    {
        if (nodesLeft <= 0)
            break;
        if (!gives_check(chk))
            continue;
        --nodesLeft;

        const int chkGain =
          capture(chk) ? hidden_root_piece_val(type_of(piece_on(chk.to_sq()))) : 0;

        do_move(chk);

        MoveList<ALL> evasions(*this);
        if (evasions.size() == 0)
        {
            undo_move(chk);
            // Top-level mate threats are handled by has_mate_threat(); inside a
            // nested evasion branch getting mated is worse than losing any piece.
            if (checksLeft < 2)
                return 0xFFFF;
            continue;
        }

        // Intersection across all legal evasions: a victim ID is threatened by
        // this check-skewer only if EVERY legal evasion still allows `c` to win
        // that victim with net material gain!
        u16 commonVictims = 0xFFFF;
        for (const auto& ev : evasions)
        {
            if (nodesLeft <= 0)
            {
                commonVictims = 0;
                break;
            }
            --nodesLeft;

            const int evLoss =
              capture(ev) ? hidden_root_piece_val(type_of(piece_on(ev.to_sq()))) : 0;
            const int balAfterEv = balSoFar + chkGain - evLoss;

            do_move(ev);

            u16 evVictims = 0;
            for (const auto& cap : MoveList<ALL>(*this))
            {
                if (!capture(cap))
                    continue;
                const Square    to = cap.to_sq();
                const PieceType pt = type_of(piece_on(to));
                if (pt == KING || (pt == PAWN && !(HalfBB[c] & to)))
                    continue;

                const int gain = hidden_root_piece_val(pt);
                if (balAfterEv + gain <= 0)
                    continue;

                do_move(cap);
                int       seeNodes = 16;
                const int net      = chinese_see_on_square(to, balAfterEv + gain, c, 0, seeNodes);
                undo_move(cap);

                if (net > 0 && !has_hidden_root(cap) && !chinese_capture_is_suicide(cap))
                    evVictims |= u16(1) << idBoard[to];
            }

            if (checksLeft > 1 && nodesLeft > 0)
                evVictims |= chinese_check_skewer_dfs(c, checksLeft - 1, balAfterEv, nodesLeft);

            undo_move(ev);
            commonVictims &= evVictims;
            if (!commonVictims)
                break;
        }

        undo_move(chk);
        victims |= commonVictims;
    }

    return victims;
}

u16 Position::chinese_check_skewer_victims(Color c) {
    const Color origStm = sideToMove;
    StateInfo   savedSt = *st;
    sideToMove          = c;
    st->checkersBB      = checkers_to(~c, king_square(c));
    clear_extra_bitboards();

    int nodesLeft = 256;
    u16 victims   = chinese_check_skewer_dfs(c, 2, 0, nodesLeft);

    sideToMove = origStm;
    *st        = savedSt;
    return victims;
}


// Bounded consecutive-check mate DFS used by has_mate_threat().
// Fail-safe on node exhaustion: returns false (never produces false-positive mate threats).
bool Position::has_mate_threat_dfs(Depth d, int maxDepth, int& nodesLeft) {

    if (d >= maxDepth || nodesLeft <= 0)
        return false;

    for (const auto& check : MoveList<ALL>(*this))
    {
        if (!gives_check(check))
            continue;

        if (--nodesLeft <= 0)
            return false;

        do_move(check);
        bool solvable = false;

        if (d + 1 >= maxDepth)
            // Leaf check: mate iff the defender has no legal evasion at all.
            solvable = MoveList<ALL>(*this).size() > 0;
        else
        {
            for (const auto& evasion : MoveList<ALL>(*this))
            {
                do_move(evasion);
                solvable = !has_mate_threat_dfs(d + 1, maxDepth, nodesLeft);
                undo_move(evasion);
                if (solvable)
                    break;
            }
        }

        undo_move(check);
        if (!solvable)
            return true;
    }

    return false;
}


// Calculates whether the side to move has a forced checking mate threat within the configured depth.
// Used by ChineseRule (Mate Threat Depth, with O(1) TT mate probe + iterative deepening + node cap)
// and SkyRule / QiZheRule (always 1: 一步杀, without TT probe).
bool Position::has_mate_threat(Depth d, int maxDepth, const TranspositionTable* tt) {

    if (maxDepth <= 0)
        return false;

    if (d == -1)
    {
        do_null_move();

        bool mateThreat = false;

        // O(1) TT probe (passed only by ChineseRule): if main search already proved
        // a forced mate from this null-moved position, report mate threat immediately
        // (catches both checking mates and quiet/slow mates at zero search cost).
        if (tt && tt->allocated())
        {
            auto [ttHit, ttData, _] = tt->probe(key());
            if (ttHit && (ttData.bound & BOUND_LOWER) && ttData.depth > 0
                && ttData.move != Move::none()
                && ttData.value >= VALUE_MATE_IN_MAX_PLY && ttData.value <= VALUE_MATE)
                mateThreat = true;
        }

        // Iterative deepening from depth 1..maxDepth under a tight node cap so 1-2 move
        // mates return instantly and deep non-mate repetitions never stall search NPS.
        if (!mateThreat)
        {
            // Fast pre-check: if the attacker has no legal checking move at all after the
            // null move, no consecutive-check mate of any depth can exist.
            bool hasCheck = false;
            for (const auto& m : MoveList<ALL>(*this))
                if (gives_check(m))
                {
                    hasCheck = true;
                    break;
                }

            if (hasCheck)
            {
                int nodesLeft = (maxDepth <= 1) ? 256 : std::min(1024, 256 * maxDepth);
                for (int iterDepth = 1; iterDepth <= maxDepth && nodesLeft > 0; ++iterDepth)
                {
                    if (has_mate_threat_dfs(0, iterDepth, nodesLeft))
                    {
                        mateThreat = true;
                        break;
                    }
                }
            }
        }

        undo_null_move();
        return mateThreat;
    }

    int nodesLeft = (maxDepth <= 1) ? 256 : std::min(4096, 512 * maxDepth);
    return has_mate_threat_dfs(d, maxDepth, nodesLeft);
}


// QiZheRule helper: whether the side that just moved would still have a mate threat
// if the piece on square s were not on the board. Only called after a threat has
// been found during a repetition judgement, so the FEN round trip is not on any hot path.
bool Position::mate_threat_without(Square s, int maxDepth) const {

    const std::string f   = fen();
    const size_t      end = f.find(' ');
    std::string       placement;
    int               r = RANK_9, file = FILE_A;
    for (size_t i = 0; i < end; ++i)
    {
        const char c = f[i];
        if (c == '/')
        {
            placement += c;
            --r;
            file = FILE_A;
        }
        else if (c >= '1' && c <= '9')
        {
            placement.append(size_t(c - '0'), '1');
            file += c - '0';
        }
        else
        {
            placement += make_square(File(file), Rank(r)) == s ? '1' : c;
            ++file;
        }
    }

    // Re-compress runs of empty squares.
    std::string packed;
    int         run = 0;
    for (char c : placement)
    {
        if (c == '1')
        {
            ++run;
            continue;
        }
        if (run)
            packed += char('0' + run), run = 0;
        packed += c;
    }
    if (run)
        packed += char('0' + run);

    thread_local std::unique_ptr<Position> tmpPtr;
    if (!tmpPtr)
        tmpPtr = std::make_unique<Position>();
    Position& tmp = *tmpPtr;
    if (tmp.set(packed + f.substr(end)))
        return true;  // cannot tell: keep the threat
    if (tmp.checkers())
        return true;  // removing the piece opens a check: the threat does not depend on it
    return tmp.has_mate_threat(-1, maxDepth);
}


// Collects up to maxPlies SkyMoveRecords of the moves leading to this position, most
// recent first, on a scratch copy (the board is rolled back, nothing is written to
// the StateInfo ring). Returns the number of records.
int Position::sky_records(SkyMoveRecord* out, int maxPlies, int killParity) {

    thread_local std::unique_ptr<Position> scratchPtr;
    if (!scratchPtr)
        scratchPtr = std::make_unique<Position>();
    Position& scratch = *scratchPtr;
    std::memcpy((void*) &scratch, (const void*) this, offsetof(Position, scratchDirties));

    int       n       = 0;
    const int maxHist = std::min(histDepth, MAX_HIST - 1);
    // A null move (pliesFromNull == 0) keeps the previous move in its state: stop.
    while (n < maxPlies && n < maxHist)
    {
        const StateInfo*    cur    = state_at(n);
        const StateInfo*    prev   = state_at(n + 1);
        const SkyStateInfo* curSky = sky_state_at(n);
        if (cur->pliesFromNull <= 0 || !cur->move.is_ok())
            break;
        scratch.load_scratch_state(cur);

        const Color   mover = ~scratch.sideToMove;
        SkyMoveRecord r{};
        r.check   = bool(cur->checkersBB);
        r.capture = cur->capturedPiece != NO_PIECE;
        r.evasion = bool(prev->checkersBB);

        if (r.check)
        {
            Bitboard     checks = cur->checkersBB;
            const Square ksq    = scratch.king_square(scratch.sideToMove);
            while (checks)
            {
                const Square sq = pop_lsb(checks);
                r.checkers |= u16(1u << scratch.idBoard[sky_check_owner(sq, ksq, cur->move.to_sq(),
                                                                        cur->checkersBB)]);
                r.altCheckers |= u16(1u << scratch.idBoard[sq]);
            }
        }

        if (r.capture)
        {
            scratch.undo_move(cur->move, cur->capturedPiece, curSky->skyCapturedId);
            scratch.load_scratch_state(prev);
        }
        else
        {
            // QiZheRule「当前走的棋子造成杀，才算杀」(一步杀): the threat must
            // disappear without the moved piece (a king move: the threat must be new).
            // 将军优先于捉，捉优先于杀: a check is counted as a check and a chase as a
            // chase, never as a kill.
            const bool kingMove = type_of(scratch.piece_on(cur->move.to_sq())) == KING;
            const u16  moverId  = u16(1u << scratch.idBoard[cur->move.to_sq()]);
            bool       kill     = (n & 1) == killParity && !r.check && scratch.has_mate_threat(-1, 1);
            if (kill && !kingMove)
                kill = !scratch.mate_threat_without(cur->move.to_sq(), 1);
            const u16 kingBit = u16(1u << scratch.idBoard[scratch.king_square(scratch.sideToMove)]);

            SkyChaseMap after = scratch.sky_chased(mover);
            scratch.undo_move(cur->move, NO_PIECE, 0);
            scratch.load_scratch_state(prev);
            SkyChaseMap before = scratch.sky_chased(mover);
            SkyChaseMap exact  = after.exact_diff(before);
            r.victims          = exact.victims();
            r.chasers          = exact.chasers();
            r.kill             = kill && !r.victims && !(kingMove && scratch.has_mate_threat(0, 1));
            if (r.kill)
            {
                // 杀与捉同级: a kill is a chase of the opponent's king by the killing piece.
                r.victims = kingBit;
                r.chasers = moverId;
            }
        }
        out[n++] = r;
    }
    return n;
}


namespace {

// Replays the天天象棋 counters of one side over its own moves (oldest first) and tells
// whether the last move exceeds one of them:
//   长捉一子 6 回合（第 7 次捉强制变招）；分捉另一子时清空前一子被捉次数；应将产生的捉
//   算捉，被捉次数保留但不增加；将捉同时出现优先算将，清空之前的被捉次数。
//   连续将军：一子长将（有一子连续两次将军，双将亦算）最多 6 次；两子轮流将军（每次
//   将军的子都与上一次不同）最多 12 次，三子或以上轮流最多 18 次（棋例 13 / 26 / 28）。
//   将捉交替：单子 12 回合，一子以上 18 回合。
//   吃子后清空所有将和捉次数，当前次数为零（连将：将军方自己吃子后重新计算，对方吃子
//   应将不清空）。
// QiZheRule（棋者象棋，实测与天天象棋相同）另计「杀」（一步杀；将军优先于捉，捉优先于
//   杀）：杀与捉同级，视为捉对方将（帅）；单子／多子长杀、一捉一杀、一将一杀交替循环，
//   均最多允许 6 次，第 7 次判变招（一将一捉维持单子 12 回合、一子以上 18 回合）。
// 连将上限: one piece checking on two consecutive own moves -> 6; otherwise (the
// checking piece changes every move) two pieces -> 12, three or more -> 18.
// Both sides keep up a streak (连将 or 长捉), the mover with runA moves so far (limit
// limA), the side to move with runB (limit limB); the moves are played on until 6 回合
// 双方连续 (both runs at least 6: draw, returns 0) or a side passes its limit first:
// -1 the mover, +1 the side to move.
inline int sky_mutual_run(int runA, int limA, int runB, int limB) {
    for (;;)
    {
        if (runA >= 6 && runB >= 6)
            return 0;
        if (++runB > limB)
            return runA >= 6 ? 0 : 1;
        if (runA >= 6 && runB >= 6)
            return 0;
        if (++runA > limA)
            return -1;
    }
}

inline int sky_check_limit(u16 ids) {
    const u16 rest = ids & u16(ids - 1);  // ids without its lowest piece
    return !rest ? 6 : (rest & u16(rest - 1)) ? 18 : 12;
}

struct SkyCounters {
    u8   chaseCnt[16] = {};
    u8   pieceCheckCnt[16] = {};
    int  checkRun = 0, alt = 0;
    u16  altIds = 0, checkIds = 0;
    bool altCheck = false, altChase = false, altKill = false;

    void reset_all() { *this = SkyCounters{}; }
    void clear_checks() {
        std::memset(pieceCheckCnt, 0, sizeof(pieceCheckCnt));
        checkRun = 0;
        checkIds = 0;
    }

    // Counts one own move; true when it exceeds one of the counters.
    bool step(const SkyMoveRecord& r) {
        bool exceeded = false;
        if (r.capture)
        {
            reset_all();
            return false;
        }
        if (r.check)
        {
            std::memset(chaseCnt, 0, sizeof(chaseCnt));
            for (int id = 0; id < 16; ++id)
            {
                if (r.checkers >> id & 1)
                {
                    if (++pieceCheckCnt[id] > 6)
                        exceeded = true;
                }
                else
                    pieceCheckCnt[id] = 0;
            }
            checkIds |= r.checkers;
            exceeded |= ++checkRun > sky_check_limit(checkIds);
            ++alt;
            altIds |= r.checkers | r.altCheckers;
            altCheck = true;
        }
        else if (r.victims)
        {
            clear_checks();
            // A chase that still attacks one of the pieces chased before continues
            // that count (also for the newly chased pieces, 棋例 32 炮２退１ 起长捉).
            u8 carry = 0;
            for (int id = 0; id < 16; ++id)
                if (r.victims >> id & 1)
                    carry = std::max(carry, chaseCnt[id]);
            const u8 next = r.evasion ? carry : u8(carry + 1);
            for (int id = 0; id < 16; ++id)
                chaseCnt[id] = (r.victims >> id & 1) ? next : 0;
            exceeded |= !r.evasion && next > 6;
            // 应将产生的捉算捉，但将捉计数器不上升（棋例9）。
            if (!r.evasion)
                ++alt;
            altIds |= r.chasers;
            // 杀与捉同级 (QiZheRule): a kill is a chase of the king.
            (r.kill ? altKill : altChase) = true;
        }
        else
        {
            reset_all();
            return false;
        }

        // 一将一捉 (12 / 18), QiZheRule 一将一杀 / 一捉一杀 (6, 7th move forbidden).
        if (int(altCheck) + int(altChase) + int(altKill) >= 2
            && alt > (altKill ? 6 : (altIds & u16(altIds - 1)) ? 18 : 12))
            exceeded = true;
        return exceeded;
    }
};

inline bool sky_offensive(const SkyMoveRecord& r) {
    return !r.capture && (r.check || r.victims || r.kill);
}

bool sky_last_move_exceeds(const SkyMoveRecord* const* moves, int n) {

    SkyCounters c;
    bool        exceeded = false;
    for (int k = 0; k < n; ++k)
        exceeded = c.step(*moves[k]);
    return exceeded;
}

}  // namespace


// Collects the history for the root counters once per search: hist[] gets the
// records most recent first (own moves of the side to move at odd indices; QiZheRule
// kills are judged for those only). Returns the number of consecutive offensive own
// moves, or 0 when nothing can reach a limit (fewer than five).
int Position::sky_counter_history(SkyMoveRecord* hist) {

    const bool kills = RuleConfig::repetitionRule == RuleConfig::RepetitionRule::QIZHE;
    const int  n     = sky_records(hist, SkyCounterPlies - 1, kills ? 1 : -1);

    int own = 0;
    for (int i = 1; i < n; i += 2)
    {
        if (hist[i].capture || (!hist[i].check && !hist[i].victims && !hist[i].kill))
            break;
        ++own;
    }
    return own < 5 ? 0 : own;
}


bool Position::sky_counter_forbidden(Move m, const SkyMoveRecord* hist, int own) {

    if (!own)
        return false;

    const bool kills = RuleConfig::repetitionRule == RuleConfig::RepetitionRule::QIZHE;

    do_move(m);
    SkyMoveRecord last;
    const int     got = sky_records(&last, 1, kills ? 0 : -1);
    undo_move(m);
    if (got != 1)
        return false;

    const SkyMoveRecord* seq[SkyCounterPlies];
    int                  k = 0;
    for (int i = 2 * own - 1; i >= 1; i -= 2)
        seq[k++] = &hist[i];
    seq[k++] = &last;
    return sky_last_move_exceeds(seq, k);
}


// Once per search: the exact offensive-move runs (check, chase, QiZheRule kill) of
// the game history before the root, so that the search continues counting a streak
// that started before the root (see sky_chase_exceeded()).
void Position::publish_sky_history() {

    const bool    kills = RuleConfig::repetitionRule == RuleConfig::RepetitionRule::QIZHE;
    SkyMoveRecord rec[2][SkyCounterPlies];
    const int     n = sky_records(rec[0], SkyCounterPlies, kills ? 0 : -1);
    if (kills)
        sky_records(rec[1], SkyCounterPlies, 1);

    for (int i = n - 1; i >= 0; --i)
    {
        const SkyMoveRecord& r   = rec[kills ? (i & 1) : 0][i];
        const u8             run = i + 2 < n ? sky_state_at(i + 2)->skyMaybeRun : 0;
        SkyStateInfo*        si  = sky_state_at(i);
        si->skyMaybeRun          = sky_offensive(r) ? u8(std::min(run + 1, 255)) : 0;
        si->skyChasers           = SKY_UNCOMPUTED;
    }
}


// In search: whether the move just made makes the mover exceed one of its 天天象棋
// counters (长捉 6, 一将一捉 12 / 18, QiZheRule 长杀 6 like 长捉; 连将 is skyCheckRun). The
// counters are only replayed when the mover has made at least 7 consecutive moves
// that may be offensive (skyMaybeRun, a cheap superset), so the normal search path
// costs a few instructions.
bool Position::sky_chase_exceeded() {

    const StateInfo*    cur    = st;
    SkyStateInfo* const curSky = sky_state();
    const SkyStateInfo* ppSky  = histDepth >= 2 ? sky_state_at(2) : nullptr;
    const bool          qizhe  = RuleConfig::repetitionRule == RuleConfig::RepetitionRule::QIZHE;

    bool maybe = false;
    if (cur->capturedPiece == NO_PIECE && cur->move.is_ok())
    {
        if (cur->checkersBB)
            maybe = true;
        else
        {
            const Color     us   = ~sideToMove;
            const Color     them = sideToMove;
            const Square    from = cur->move.from_sq(), to = cur->move.to_sq();
            const PieceType pt   = type_of(piece_on(to));
            if (pt != KING && pt != PAWN)
            {
                const Bitboard att = attacks_bb(pt, to, pieces());
                maybe = (att & ((pieces(them) ^ pieces(them, KING, PAWN))
                                | (pieces(them, PAWN) & HalfBB[us])))
                     || (qizhe && (att & Palace & HalfBB[them]));
            }
            // QiZheRule: a quiet move that can deliver mate on the next move (一步杀)
            // without directly attacking the palace (e.g. rook/cannon reaching the king's
            // rank/file, knight reaching a checking square, crossed-river pawn near the
            // palace, or king moving onto the enemy king's file).
            if (qizhe && !maybe)
            {
                const Square   ksq     = king_square(them);
                const Bitboard occ     = pieces();
                const Bitboard kingPal = Palace & HalfBB[them];
                if (pt == ROOK || pt == CANNON)
                    maybe = bool(attacks_bb(ROOK, to, occ) & (PseudoAttacks[ROOK][ksq] | kingPal));
                else if (pt == KNIGHT)
                    maybe = bool(attacks_bb(KNIGHT, to, occ) & (PseudoAttacks[KNIGHT][ksq] | kingPal));
                else if (pt == PAWN)
                    maybe = bool(PseudoAttacks[KING + 3][to] & kingPal);
                else if (pt == KING)
                    maybe = file_of(to) == file_of(ksq);
            }
            // Uncovered attacks through from (rook / cannon line, knight leg), or
            // the moved piece becoming a cannon screen at to.
            // Empty-board line tables first, so the slider lookups are rarely needed.
            if (!maybe)
            {
                const Bitboard occ = pieces();
                const Bitboard rc  = pieces(us, ROOK, CANNON);
                maybe = (PseudoAttacks[KING + 3][from] & pieces(us, KNIGHT))
                     || ((PseudoAttacks[ROOK][from] & rc)
                         && ((attacks_bb(ROOK, from, occ) & rc)
                             || (attacks_bb(CANNON, from, occ) & pieces(us, CANNON))))
                     || ((PseudoAttacks[ROOK][to] & pieces(us, CANNON))
                         && (attacks_bb(ROOK, to, occ) & pieces(us, CANNON)));
            }
        }
    }
    const u8 run       = maybe ? u8(std::min((ppSky ? ppSky->skyMaybeRun : 0) + 1, 255)) : 0;
    curSky->skyMaybeRun = run;

    // Pure 连将 is skyCheckRun's job.
    if (run < 7 || curSky->skyCheckRun >= run)
        return false;

    return sky_chase_verify(run);
}


// The rare, expensive part of sky_chase_exceeded(), kept out of line so that the
// large scratch objects do not burden every rule_judge() call.
bool Position::sky_chase_verify(int run) {

    const StateInfo*    cur    = st;
    SkyStateInfo* const curSky = sky_state();

    auto fill = [&](int plies) {
        thread_local std::unique_ptr<Position> scratchPtr;
        if (!scratchPtr)
            scratchPtr = std::make_unique<Position>();
        Position& scratch = *scratchPtr;
        std::memcpy((void*) &scratch, (const void*) this, offsetof(Position, scratchDirties));
        scratch.set_sky_info(*this, plies);
    };

    constexpr int MaxOwn  = SkyCounterPlies / 2;
    const int     own     = std::min<int>(run, MaxOwn);
    const int     maxHist = std::min(histDepth, MAX_HIST - 1);

    // SkyRule and QiZheRule: the Sky info (including QiZheRule kills, stored as
    // skyVictims = kingBit, skyCheckers = 1, skyChasers = moverBit) is cached in
    // skyStates[], so every state is computed once per visit.
    if (!sky_cached(curSky))
        fill(1);
    if (!cur->checkersBB && !curSky->skyVictims)
    {
        curSky->skyMaybeRun = 0;  // exact now: not offensive
        return false;
    }

    int chain[MaxOwn];
    int n = 0;
    for (int back = 0; n < own && back < maxHist; back += 2)
    {
        const StateInfo*    p    = state_at(back);
        const SkyStateInfo* pSky = sky_state_at(back);
        if (p->capturedPiece != NO_PIECE)
            break;
        if (!sky_cached(pSky))
            fill(back + 1);
        if (!sky_cached(pSky) || !(p->checkersBB || pSky->skyVictims))
            break;
        chain[n++] = back;
        if (back + 2 > maxHist)
            break;
    }
    curSky->skyMaybeRun = u8(n < own ? n : run);
    if (n < 7)
        return false;

    SkyCounters c;
    bool        exceeded = false;
    for (int i = n - 1; i >= 0; --i)
    {
        const int           back = chain[i];
        const StateInfo*    p    = state_at(back);
        const StateInfo*    prev = state_at(back + 1);
        const SkyStateInfo* pSky = sky_state_at(back);
        SkyMoveRecord       r{};
        r.check       = bool(p->checkersBB);
        r.evasion     = bool(prev->checkersBB);
        r.kill        = !r.check && pSky->skyCheckers != 0;
        r.checkers    = r.check ? pSky->skyCheckers : 0;
        r.altCheckers = r.check ? pSky->skyAltCheckers : 0;
        r.victims     = r.check ? pSky->skyChasers : pSky->skyVictims;
        r.chasers     = r.check ? 0 : pSky->skyChasers;
        exceeded      = c.step(r);
    }
    return exceeded;
}


// 连续将军 (more than 6 consecutive checks by the mover): exceeded unless the checking
// piece changed on every move (then 12 for two pieces, 18 for more), see
// sky_check_limit(). The checkers' identities are followed back through the moves on a
// copy of the identity board; only called for runs of 7 or more.
bool Position::sky_check_exceeded() const {

    const int run = sky_state()->skyCheckRun;
    return run > 18 || run > sky_check_run_limit(false);
}

// In search, the mover has made 6 or more consecutive checks: 6 回合双方连续长将 is a
// draw (the opponent's run is 6 or more as well) or passing the 连将 limit loses.
bool Position::sky_check_verdict() const {

    return (histDepth >= 1 && sky_state_at(1)->skyCheckRun >= 6)
        || (sky_state()->skyCheckRun > 6 && sky_check_exceeded());
}

// 长将 vs 长将 in a repetition: the moves are played on with both 连将 limits.
Value Position::sky_mutual_check(int ply) const {

    const int r = sky_mutual_run(sky_state()->skyCheckRun, sky_check_run_limit(false),
                                 histDepth >= 1 ? sky_state_at(1)->skyCheckRun : 0,
                                 sky_check_run_limit(true));
    return r < 0 ? mate_in(ply) : r > 0 ? mated_in(ply) : VALUE_DRAW;
}

// The 连将 limit of the check run ending at the current move (prev = false) or at the
// move before it (prev = true).
int Position::sky_check_run_limit(bool prev) const {

    u8 id[SQUARE_NB];
    std::memcpy(id, idBoard, sizeof(id));
    // The king squares, followed back with the moves (a king is never captured).
    Square ksq[COLOR_NB] = {king_square(WHITE), king_square(BLACK)};
    auto   step_back     = [&](const Move m, const StateInfo* s, const SkyStateInfo* sSky) {
        for (Square& k : ksq)
            if (k == m.to_sq())
                k = m.from_sq();
        id[m.from_sq()] = id[m.to_sq()];
        id[m.to_sq()]   = s->capturedPiece != NO_PIECE ? sSky->skyCapturedId : 0;
    };

    const int maxHist = std::min(histDepth, MAX_HIST - 1);
    int       back    = 0;
    Color     checked = sideToMove;  // the side to move at back
    if (prev)
    {
        const StateInfo* p = state_at(back);
        const Move       m = p->move;
        if (!m.is_ok() || back >= maxHist)
            return 6;
        step_back(m, p, sky_state_at(back));
        ++back;
        checked = ~checked;
    }
    const int run = std::min(int(sky_state_at(back)->skyCheckRun), 18);
    u16       ids = 0, common = 0xFFFF;
    u8        pieceRun[16] = {};
    for (int k = 0; k < run; ++k)
    {
        const StateInfo* p   = state_at(back);
        u16              cur = 0;
        Bitboard         b   = p->checkersBB;
        while (b)
            cur |= u16(1u << (id[sky_check_owner(pop_lsb(b), ksq[checked], p->move.to_sq(),
                                                 p->checkersBB)]
                              & 15));
        for (int i = 0; i < 16; ++i)
        {
            if (cur >> i & 1)
            {
                if (++pieceRun[i] > 6)
                    return 6;  // 同一子连续将军超过 6 回合（一子长将）
            }
            else
                pieceRun[i] = 0;
        }
        ids |= cur;
        common &= cur;
        if (k + 1 == run)
            break;
        for (int j = 0; j < 2; ++j)
        {
            const StateInfo* pj = state_at(back);
            const Move       m  = pj->move;
            if (!m.is_ok() || back >= maxHist)
                return 6;
            step_back(m, pj, sky_state_at(back));
            ++back;
        }
    }
    // If a single piece checked on every move of a 6-check run (e.g. mutual check),
    // its next check would be its 7th consecutive check -> limit is 6.
    if (run >= 6 && common)
        return 6;
    return sky_check_limit(ids);
}


// Fills the SkyRule state carried by each move while rolling the current line back.
// This runs on a scratch copy of the position: the board is rolled back, owner.skyStates[]
// receives the results.
void Position::set_sky_info(Position& owner, int d) {

    const int maxHist = std::min(owner.histDepth, MAX_HIST - 1);
    for (int i = 0; i < d && i < maxHist; ++i)
    {
        const StateInfo* cur    = owner.state_at(i);
        const StateInfo* prev   = owner.state_at(i + 1);
        SkyStateInfo*    curSky = owner.sky_state_at(i);
        if (cur->pliesFromNull == 0 || !cur->move.is_ok())
            break;
        load_scratch_state(cur);

        if (cur->capturedPiece != NO_PIECE)
        {
            undo_move(cur->move, cur->capturedPiece, curSky->skyCapturedId);
            load_scratch_state(prev);
            continue;
        }

        if (sky_cached(curSky))
        {
            undo_move(cur->move, NO_PIECE, 0);
            load_scratch_state(prev);
            continue;
        }

        const Color mover = ~sideToMove;

        // In the target SkyRule, a checking move is not simultaneously counted as a chase.
        if (cur->checkersBB)
        {
            u16          checkers = 0, altCheckers = 0;
            Bitboard     checks   = cur->checkersBB;
            const Square ksq      = king_square(sideToMove);
            while (checks)
            {
                const Square sq = pop_lsb(checks);
                checkers |=
                  u16(1u << idBoard[sky_check_owner(sq, ksq, cur->move.to_sq(), cur->checkersBB)]);
                altCheckers |= u16(1u << idBoard[sq]);
            }

            // 将捉同时出现: the victims chased by the checking move itself.
            SkyChaseMap after = sky_chased(mover);
            undo_move(cur->move, NO_PIECE, 0);
            load_scratch_state(prev);
            SkyChaseMap before = sky_chased(mover);
            sky_publish(curSky, 0xFFFF, checkers, after.exact_diff(before).victims(), altCheckers);
            continue;
        }

        // QiZheRule 杀 (一步杀, made by the moved piece; a king move: a new threat) is
        // stored as a chase of the opponent's king (a king is never chased otherwise)
        // by the moved piece, with skyCheckers = 1 as the kill marker (skyCheckers is
        // 0 for every other non-checking move). 捉优先于杀: a move that also chases is
        // stored as the chase. SkyRule has no kill.
        bool kill = false;
        u16  kingBit = 0, moverBit = 0;
        if (RuleConfig::repetitionRule == RuleConfig::RepetitionRule::QIZHE && has_mate_threat(-1, 1))
        {
            const Square to = cur->move.to_sq();
            kingBit         = u16(1u << idBoard[king_square(sideToMove)]);
            moverBit        = u16(1u << idBoard[to]);
            kill            = type_of(piece_on(to)) == KING || !mate_threat_without(to, 1);
        }

        SkyChaseMap after = sky_chased(mover);
        undo_move(cur->move, NO_PIECE, 0);
        load_scratch_state(prev);
        if (kill && type_of(piece_on(cur->move.from_sq())) == KING)
            kill = !has_mate_threat(0, 1);
        SkyChaseMap before = sky_chased(mover);
        SkyChaseMap exact  = after.exact_diff(before);
        if (kill && !exact.victims())
            sky_publish(curSky, kingBit, 1, moverBit);
        else
            sky_publish(curSky, exact.victims(), 0, exact.chasers());
    }
}


// SkyRule repetition classifier. A and B are the two alternating movers in the
// repetition cycle. The verdict depends on the moves inside the cycle; only for
// 长捉 vs 一将一捉 and for 一将一捉 on both sides are the moves right before the
// cycle also read, to find which side started its offending streak first
// (天天象棋 uses per-side move counters).
//
// SkyRule priorities (a cycle that repeats is treated as perpetual, i.e. every
// per-side move limit below is eventually exceeded):
//   1. Check/chase alternation (一将一捉 / 一捉一将): a side whose cycle mixes checks
//      with chasing moves changes, whatever the opponent does (idle, chase, or
//      block-and-chase) and even if the chased pieces vary. Exception against a
//      real perpetual chaser: the chaser changes if its chase started before the
//      alternation, or if more than one piece alternates (18 moves vs 6).
//   2. Both sides alternate check/chase: the side that started first changes;
//      otherwise one piece is limited to 12 moves, more than one piece to 18
//      moves, the side with the tighter limit changes, equal limits are a draw.
//   3. One side keeps a common victim, the other does not: the chaser changes.
//   4. Both sides only chase (长捉 vs 长捉), each keeping a common victim: when the
//      chases meet (a side chases a piece the other side chases with) the side
//      that started first changes; independent chases are a draw (天天象棋 /
//      棋者象棋：6 回合，双方连续长捉，判和).
// QiZheRule (棋者象棋) uses it with 杀 (一步杀) stored as a chase of the king, on the
// same level as 捉 (长杀、一将一杀、一捉一杀 are judged like 长捉、一将一捉).
// Pure perpetual check is handled by rule_judge() before this function is called:
// on one side "一方长将，一方长捉，长将方禁招", on both sides a draw (双方连续长将，判和).
Value Position::detect_sky_cycle(int d, int ply) {

    if (d < 4 || !st)
        return VALUE_DRAW;

    const Color currentSide = sideToMove;

    const int maxHist   = std::min(histDepth, MAX_HIST - 1);
    int       n         = 0;
    bool      allCached = true;
    for (; n < d && n < maxHist; ++n)
    {
        if (state_at(n)->capturedPiece != NO_PIECE)
            break;
        allCached &= sky_cached(sky_state_at(n));
    }
    if (n < d)
        return VALUE_DRAW;

    // Roll the cycle back on a scratch copy only for the states not yet computed.
    if (!allCached)
    {
        thread_local std::unique_ptr<Position> scratchPtr;
        if (!scratchPtr)
            scratchPtr = std::make_unique<Position>();
        Position& scratch = *scratchPtr;
        std::memcpy((void*) &scratch, (const void*) this, offsetof(Position, scratchDirties));
        scratch.set_sky_info(*this, d);
    }

    auto loss_for = [&](Color offender) {
        return offender == currentSide ? mated_in(ply) : mate_in(ply);
    };

    auto checked = [&](int i) { return bool(state_at(i)->checkersBB); };
    // A check that also creates a chase in the same move (将捉同时出现; for checking
    // moves skyChasers holds the victims chased by that move) is a check inside the
    // cycle, but does not mark the start of a check/chase streak (棋例9 / 19).
    auto pure_check = [&](int i) { return state_at(i)->checkersBB && !sky_state_at(i)->skyChasers; };
    auto offends    = [&](int i) { return state_at(i)->checkersBB || sky_state_at(i)->skyVictims; };

    // A made moves 0,2,4,... and is the opponent of the side to move now.
    const Color AColor = ~currentSide;
    const Color BColor = currentSide;

    const u16 v0 = sky_state_at(0)->skyVictims;
    const u16 v1 = sky_state_at(1)->skyVictims;
    const u16 v2 = sky_state_at(2)->skyVictims;
    const u16 v3 = sky_state_at(3)->skyVictims;

    const bool splitA     = v0 && v2 && !(v0 & v2);
    const bool splitB     = v1 && v3 && !(v1 & v3);
    const bool checkIdleA = (checked(0) && v2 == 0) || (checked(2) && v0 == 0);
    const bool checkIdleB = (checked(1) && v3 == 0) || (checked(3) && v1 == 0);

    // Per side over the whole cycle: common victims (a check counts as attacking
    // everything), whether any move is a check, whether every move is offensive
    // (a check or a chase of anything), and the attacking identities.
    // QiZheRule kills (一步杀) are chases of the king with the marker skyCheckers != 0,
    // so 长杀 is a perpetual chase of the king, and 一将一杀 / 一捉一杀 alternate like
    // 一将一捉. SkyRule never sets the marker.
    u16  common[2]     = {0xFFFF, 0xFFFF};
    bool anyCheck[2]   = {false, false};
    bool anyKill[2]    = {false, false};
    bool anyChase[2]   = {false, false};
    bool allOffend[2]  = {true, true};
    u16  identities[2] = {0, 0};
    for (int i = 0; i < d; ++i)
    {
        const SkyStateInfo* xs   = sky_state_at(i);
        const int           side = i & 1;  // 0 = A, 1 = B
        common[side] &= xs->skyVictims;
        if (checked(i))
        {
            anyCheck[side] = true;
            identities[side] |= xs->skyCheckers | xs->skyAltCheckers;
        }
        else
        {
            allOffend[side] = allOffend[side] && xs->skyVictims;
            anyKill[side] |= bool(xs->skyCheckers);
            anyChase[side] |= xs->skyVictims && !xs->skyCheckers;
            identities[side] |= xs->skyChasers;
        }
    }
    const u16 A = common[0];
    const u16 B = common[1];

    // A side whose cycle is all checks is judged by rule_judge(), so a check here is
    // always mixed with another kind of offensive move.
    const bool mixedA = allOffend[0] && (anyCheck[0] || (anyKill[0] && anyChase[0]));
    const bool mixedB = allOffend[1] && (anyCheck[1] || (anyKill[1] && anyChase[1]));

    // 天天象棋 judges with per-side counters, so who started first matters. Only for
    // the verdicts below are the moves right before the cycle read as well (their Sky
    // info is cached in skyStates[] like the cycle's own). Index i is i plies back
    // from now; side i & 1 (0 = A, 1 = B).
    constexpr int MaxExtraPlies = 64;
    int           total         = 0;
    bool          capped        = false;  // the pre-cycle history was cut at MaxExtraPlies
    auto          load_ext      = [&]() {
        if (total)
            return;
        if (d > 256)
        {
            total  = 256;
            capped = true;
            return;  // very long cycle: no pre-cycle information
        }
        total       = d;
        int  m      = 0;
        bool cached = true;
        for (int idx = d; idx < maxHist && m < MaxExtraPlies; ++idx)
        {
            const StateInfo* p = state_at(idx);
            if (p->capturedPiece != NO_PIECE || p->pliesFromNull == 0)
                break;  // 吃子后清空所有将和捉次数 (or a null move in the search)
            ++total;
            cached &= sky_cached(sky_state_at(idx));
            ++m;
        }
        capped = m == MaxExtraPlies;
        if (!cached)
        {
            thread_local std::unique_ptr<Position> scratchPtr;
            if (!scratchPtr)
                scratchPtr = std::make_unique<Position>();
            Position& scratch = *scratchPtr;
            std::memcpy((void*) &scratch, (const void*) this, offsetof(Position, scratchDirties));
            scratch.set_sky_info(*this, d + m);
        }
    };

    // Oldest index of a side's streak of moves satisfying pred (-1 if none).
    auto streak_oldest = [&](int side, auto pred) {
        int oldest = -1;
        for (int i = side; i < total && sky_cached(sky_state_at(i)) && pred(i); i += 2)
            oldest = i;
        return oldest;
    };

    // QiZheRule 杀 is on the same level as 捉: a kill is a chase of the king, so 长杀 is
    // judged like 长捉, 一将一杀 like 一将一捉 and 一捉一杀 like the other check/chase
    // alternations, by the rules below.

    // 1. Check/chase alternation (一将一捉) on one side.
    if (mixedA != mixedB)
    {
        const int mixed  = mixedA ? 0 : 1;
        const int chaser = mixed ^ 1;
        const u16 victim = chaser ? B : A;

        // Against a real perpetual chaser (common victim, no check):
        //  - the chaser changes when it had already chased twice before the
        //    alternation's first (pure) check;
        //  - when more than one piece takes part in the alternation (18 moves
        //    instead of 12), the chaser changes unless the alternation began 6 or
        //    more moves before the chase;
        //  - otherwise the alternating side changes (棋例1: even if the chase began
        //    one move earlier).
        if (!anyCheck[chaser] && victim)
        {
            load_ext();
            auto chasing = [&](int i) {
                return !state_at(i)->checkersBB && (sky_state_at(i)->skyVictims & victim);
            };
            const int chaseOldest = streak_oldest(chaser, chasing);
            const int mixedOldest = streak_oldest(mixed, offends);

            // QiZheRule 一将一杀 / 一捉一杀 (limit 6) vs 长捉 / 长杀 (limit 6):
            // simulate both counters with evasion moves (应将产生的捉／杀) not
            // incrementing, matching SkyCounters::step().
            if (anyKill[mixed])
            {
                auto counts = [&](int i) {
                    return bool(state_at(i)->checkersBB) || !state_at(i + 1)->checkersBB;
                };
                int extra[2] = {0, 0}, cycleCnt[2] = {0, 0};
                for (int i = d + mixed; i <= mixedOldest; i += 2)
                    extra[mixed] += counts(i);
                for (int i = mixed; i < d; i += 2)
                    cycleCnt[mixed] += counts(i);
                for (int i = d + chaser; i <= chaseOldest; i += 2)
                    extra[chaser] += counts(i);
                for (int i = chaser; i < d; i += 2)
                    cycleCnt[chaser] += counts(i);

                int when[2];
                for (int side = 0; side < 2; ++side)
                {
                    if (cycleCnt[side] == 0)
                    {
                        when[side] = INT_MAX;
                        continue;
                    }
                    int need = 7 - extra[side], t = 0;
                    for (int rep = 0; need > 0 && rep < 10; ++rep)
                        for (int i = d - 2 + side; i >= 0 && need > 0; i -= 2)
                        {
                            ++t;
                            need -= counts(i);
                        }
                    when[side] = need > 0 ? INT_MAX : side ? 2 * t - 1 : 2 * t;
                }
                if (when[0] == when[1])
                    return VALUE_DRAW;
                return loss_for(when[0] < when[1] ? AColor : BColor);
            }

            // The alternation starts with its first pure check.
            int firstCheck = -1;
            u16 ids        = 0;
            for (int i = mixed; i <= mixedOldest; i += 2)
            {
                const SkyStateInfo* xs = sky_state_at(i);
                if (pure_check(i))
                    firstCheck = i;
                ids |= checked(i) ? (xs->skyCheckers | xs->skyAltCheckers) : xs->skyChasers;
            }

            int chasesBefore = 0, mixedBefore = 0;
            for (int i = chaser; i <= chaseOldest; i += 2)
                chasesBefore += i > firstCheck;
            for (int i = mixed; i <= mixedOldest; i += 2)
                mixedBefore += i > chaseOldest;

            if (chasesBefore >= 2)
                return loss_for(chaser ? BColor : AColor);
            // More than one piece alternating may go on for 18 moves instead of 12,
            // so it only exhausts its count first when it began 6 or more moves
            // before the chase (棋例21: 3 moves, the chaser changes; 例29: 6 moves).
            if (ids & u16(ids - 1))
                return loss_for(mixedBefore >= 6 ? (mixed ? BColor : AColor)
                                                 : (chaser ? BColor : AColor));
        }
        return loss_for(mixed ? BColor : AColor);
    }

    // 2. Check/chase alternation on both sides: replay each side's alternation
    //    counter (checks and non-evasion chases count +1; evasion chases keep the
    //    streak alive without incrementing the counter, 棋例9). 1 piece -> 12
    //    moves, more -> 18 moves; the side that exhausts its counter first changes,
    //    equal timing is a draw.
    if (mixedA)
    {
        load_ext();
        auto alt_counts = [&](int i) {
            return bool(state_at(i)->checkersBB) || !state_at(i + 1)->checkersBB;
        };
        int extra[2] = {0, 0}, cycleCnt[2] = {0, 0}, limit[2] = {12, 12};
        for (int side = 0; side < 2; ++side)
        {
            int oldest = streak_oldest(side, offends);
            while (oldest >= d && checked(oldest) && !pure_check(oldest))
                oldest -= 2;
            u16 ids = identities[side];
            for (int i = d + side; i <= oldest; i += 2)
            {
                const SkyStateInfo* xs = sky_state_at(i);
                extra[side] += alt_counts(i);
                ids |= checked(i) ? (xs->skyCheckers | xs->skyAltCheckers) : xs->skyChasers;
            }
            for (int i = side; i < d; i += 2)
                cycleCnt[side] += alt_counts(i);
            limit[side] = anyKill[side] ? 6 : (ids & u16(ids - 1)) ? 18 : 12;
        }
        if (extra[0] == extra[1] && cycleCnt[0] == cycleCnt[1] && limit[0] == limit[1])
            return VALUE_DRAW;

        int when[2];
        for (int side = 0; side < 2; ++side)
        {
            if (cycleCnt[side] == 0)
            {
                when[side] = INT_MAX;
                continue;
            }
            int need = limit[side] + 1 - extra[side], t = 0;
            for (int rep = 0; need > 0 && rep < 20; ++rep)
                for (int i = d - 2 + side; i >= 0 && need > 0; i -= 2)
                {
                    ++t;
                    need -= alt_counts(i);
                }
            when[side] = need > 0 ? INT_MAX : side ? 2 * t - 1 : 2 * t;
        }
        if (when[0] == when[1])
            return VALUE_DRAW;
        return loss_for(when[0] < when[1] ? AColor : BColor);
    }

    // No common victim on either side. The target has one Sky-only exception for a split
    // chase against check/idle alternation; a king move is explicitly exempt.
    if (!A && !B)
    {
        auto current_piece_type = [&](int idx) {
            Move m = state_at(idx)->move;
            if (!m.is_ok())
                return NO_PIECE_TYPE;
            Piece pc = piece_on(m.to_sq());
            return pc == NO_PIECE ? NO_PIECE_TYPE : type_of(pc);
        };

        if (splitA && checkIdleB && current_piece_type(0) != KING)
            return loss_for(AColor);
        if (splitB && checkIdleA && current_piece_type(1) != KING)
            return loss_for(BColor);
        return VALUE_DRAW;
    }

    // 3. Exactly one side keeps a common victim throughout the cycle: that side changes.
    if (A && !B)
        return loss_for(AColor);
    if (!A && B)
        return loss_for(BColor);

    // 4. Pure chase against pure chase (长捉 vs 长捉).
    if (!anyCheck[0] && !anyCheck[1])
    {
        u16 victims[2] = {0, 0};
        for (int i = 0; i < d; ++i)
            victims[i & 1] |= sky_state_at(i)->skyVictims;
        const bool meet = (victims[0] & identities[1]) || (victims[1] & identities[0]);

        load_ext();
        // Each chased piece has its own count, so a streak goes back while the
        // same piece (a common victim of the cycle) is chased.
        auto chain_oldest = [&](int side, u16 victim) {
            int oldest = -1;
            for (int i = side; i < total && sky_cached(sky_state_at(i)) && !state_at(i)->checkersBB
                               && (sky_state_at(i)->skyVictims & victim);
                 i += 2)
                oldest = i;
            return oldest;
        };
        const int oldA = chain_oldest(0, A), oldB = chain_oldest(1, B);
        if (oldA < d - 2 || oldB < d - 1)
            return VALUE_DRAW;  // Sky info missing
        if (meet)
        {
            if (capped && oldA >= total - 2 && oldB >= total - 2)
                return VALUE_DRAW;
            return loss_for(oldA > oldB ? AColor : BColor);
        }
        if (capped && (oldA >= total - 2 || oldB >= total - 2))
            return VALUE_DRAW;  // a streak may be longer than known
        const int r = sky_mutual_run(oldA / 2 + 1, 6, oldB / 2 + 1, 6);
        return r < 0 ? loss_for(AColor) : r > 0 ? loss_for(BColor) : VALUE_DRAW;
    }
    return VALUE_DRAW;
}


// Detects chases from state st - d to state st (SkyRule and QiZheRule use
// detect_sky_cycle() instead).
Value Position::detect_chases(const Position& owner, int d, int ply, const TranspositionTable* tt) {

    using RR = RuleConfig::RepetitionRule;

    // AllowChase only forbids perpetual check; this function is called for a non-checking cycle.
    // NoJudgement does not assign blame for a cycle.
    if (RuleConfig::repetitionRule == RR::ALLOW_CHASE
        || RuleConfig::repetitionRule == RR::NO_JUDGEMENT)
        return VALUE_DRAW;

    // Piece identities are persistent (assigned in set(), moved by do_move()).
    Color us = sideToMove, them = ~us;

    // ComputerRule keeps the current strict detector.
    if (RuleConfig::repetitionRule == RR::COMPUTER)
    {
        u16 chase[COLOR_NB] = {0xFFFF, 0xFFFF};
        for (int i = 0; i < d; ++i)
        {
            const StateInfo* cur  = owner.state_at(i);
            const StateInfo* prev = owner.state_at(i + 1);
            load_scratch_state(cur);
            if (cur->checkersBB)
                return VALUE_DRAW;
            else if (!chase[~sideToMove])
            {
                if (!chase[sideToMove])
                    break;
                undo_move(cur->move, cur->capturedPiece);
                load_scratch_state(prev);
            }
            else
            {
                u16 after = u16(chased(~sideToMove));
                undo_move(cur->move, cur->capturedPiece);
                load_scratch_state(prev);
                chase[sideToMove] &= after & ~u16(chased(sideToMove));
            }
        }

        return bool(chase[us]) ^ bool(chase[them]) ? chase[us] ? mated_in(ply) : mate_in(ply)
                                                   : VALUE_DRAW;
    }

    // Asian/Chinese/Sky/Yitian use the 2-fold chase classifier. The chase diff is
    // computed with ChaseMap (victim, attacker) pairs so that a victim chased by
    // a different attacker is not confused with a continued chase by the original
    // attacker (the "带根长捉" fix shared across rules). The accumulated victim
    // mask is then consumed by each rule's own scoring below.
    const bool chineseRule = RuleConfig::repetitionRule == RR::CHINESE;

    // ChineseRule: 中国象棋协会《象棋竞赛规则》2020 版第 25~26 条的裁决框架，
    // 但"捉"统一采用天天象棋棋规（见 chased()）：
    //   24.13  长将、长杀、长捉、一将一杀、一将一捉、一杀一捉为禁止着法；
    //          一方只要有一着闲着即为允许着法。
    //   25.1   单方长将任何情况须变着（rule_judge() 已先行裁定）。
    //   25.2   双方允许 → 和。  25.3  一方禁止一方允许 → 禁止方变着。
    //   25.4   双方均禁止 → 26.9。因为天天规则下成立的捉只有捉车、捉无根(假根)子，
    //          26.9.1 列举的"重"禁着覆盖所有可能的禁着，双方对等 → 26.9.4 和。
    //   26.1.2 走动帅应将而产生的捉、杀按闲处理。
    //   26.9.1 分捉多子（如一捉车一捉无根子、连捉不同无根子）在中规中同样属于禁止着法，
    //          故只要本着有新产生的捉（freshVictims 非空）即计为捉，不要求交集为同一子。
    if (chineseRule)
    {
        bool hasIdle[COLOR_NB]   = {false, false};
        bool checkKill[COLOR_NB] = {false, false};  // a check or kill in the cycle

        for (int i = 0; i < d; ++i)
        {
            const StateInfo* cur   = owner.state_at(i);
            const StateInfo* prev  = owner.state_at(i + 1);
            load_scratch_state(cur);
            const Color      mover = ~sideToMove;

            if (hasIdle[WHITE] && hasIdle[BLACK])
                break;

            auto step_back = [&]() {
                undo_move(cur->move, cur->capturedPiece);
                load_scratch_state(prev);
            };

            // A check is a forbidden move by itself; a side already known to have
            // played an idle move is an allowed side, nothing more to learn about it.
            if (cur->checkersBB || hasIdle[mover])
            {
                checkKill[mover] |= bool(cur->checkersBB);
                step_back();
                continue;
            }

            // 26.1.2: the king stepping out of check -> idle whatever it uncovers.
            if (prev->checkersBB && type_of(piece_on(cur->move.to_sq())) == KING)
            {
                hasIdle[mover] = true;
                step_back();
                continue;
            }

            ChaseMap after       = chased(mover);
            bool     kill        = RuleConfig::mateThreatDepth > 0
                                && has_mate_threat(-1, RuleConfig::mateThreatDepth, tt);
            u16      afterSkewer = !kill ? chinese_check_skewer_victims(mover) : 0;

            step_back();

            if (kill)
            {
                checkKill[mover] = true;
                continue;  // 杀（含杀兼捉）: forbidden, nothing more to record
            }

            ChaseMap before = chased(mover);
            ChaseMap fresh  = after;
            (void) (fresh & before);  // fresh = after - before: newly created chases

            u16 freshVictims = 0;
            for (int v = 0; v < 16; ++v)
                if (fresh.victims[v])
                    freshVictims |= u16(1) << v;

            if (!freshVictims && afterSkewer)
            {
                u16 beforeSkewer = chinese_check_skewer_victims(mover);
                freshVictims |= (afterSkewer & ~beforeSkewer);
            }

            if (!freshVictims)
                hasIdle[mover] = true;  // 闲着
        }

        const bool forbUs = !hasIdle[us], forbThem = !hasIdle[them];
        if (forbUs != forbThem)
            return forbUs ? mated_in(ply) : mate_in(ply);  // 25.3
        return VALUE_DRAW;  // 25.2 / 26.9.4
    }

    u16      rooks[COLOR_NB] = {0xFFFF, 0xFFFF};
    u16      chase[COLOR_NB] = {0xFFFF, 0xFFFF};  // u16 victim-mask intersection accumulation
    ChaseMap newChase[COLOR_NB];                  // ChaseMap (victim, attacker) per side
    newChase[us] = chased(us);

    // AsianRule / YiTianRule: 一将一捉 (check/chase alternation) is an allowed
    // sequence, so a check simply ends that side's perpetual chase (chase mask
    // cleared) and the side counts as allowed; the usual scoring below then gives
    // a draw against an idle or alternating opponent and a loss for a perpetual
    // chaser. Only SkyRule forbids the alternation, in detect_sky_cycle().
    // 亚象联棋例总纲 2 / 细则 12：一照一捉作和；细则 18（图三十七）、23（图五十）：
    // 对方一照一捉而己方长捉，长捉方不变作负。弈天规则 19、24 相同。
    for (int i = 0; i < d; ++i)
    {
        const StateInfo* cur   = owner.state_at(i);
        const StateInfo* prev  = owner.state_at(i + 1);
        load_scratch_state(cur);
        const Color      mover = ~sideToMove;

        if (!chase[mover])
        {
            if (!chase[sideToMove])
                break;
            undo_move(cur->move, cur->capturedPiece);
            load_scratch_state(prev);
        }
        else if (cur->checkersBB)
        {
            chase[mover] = 0;
            rooks[mover] = 0;
            undo_move(cur->move, cur->capturedPiece);
            load_scratch_state(prev);
        }
        else
        {
            ChaseMap oldChase = chased(mover);
            u16      flag     = 0;

            // Asian-style special case (棋例 19): a rook pinned by a knight may itself
            // be the chased piece.
            if (rooks[~sideToMove]
                && (blockers_for_king(sideToMove) & pieces(sideToMove, ROOK)))
            {
                Bitboard knights = pinners(~sideToMove) & pieces(KNIGHT);
                while (knights)
                {
                    Square   s = pop_lsb(knights);
                    Bitboard b = between_bb(king_square(sideToMove), s) ^ s;
                    s          = pop_lsb(b);
                    if (piece_on(s) == make_piece(sideToMove, ROOK))
                        flag |= 1 << idBoard[s];
                }
            }

            undo_move(cur->move, cur->capturedPiece);
            load_scratch_state(prev);

            // ChaseMap diff (victim, attacker): newly created chase pairs for this move.
            // operator& is an in-place set difference; the (void) cast keeps the side effect
            // (chases becomes oldChase - newChase) and discards the returned reference.
            ChaseMap chases = oldChase;
            (void) (chases & newChase[sideToMove]);
            newChase[sideToMove] = chased(sideToMove);

            // AsianRule / YiTianRule: a chase pair must also be created by this move
            // (absent before it), not only end on the opponent's reply.
            // 弈天规则 13：走子前不存在“捉”的状态，而走子后才造成“捉”的状态；
            // 亚象联“长捉”：甲方连走捉着而乙方被捉之子每着逃避。
            // An attack the opponent walked into (献着) is therefore not a chase.
            (void) (chases & newChase[sideToMove]);
            u16 chasesU16 = u16(chases);

            rooks[sideToMove] &= chasesU16 & flag;
            chase[sideToMove] &= chasesU16;
        }
    }

    if ((!chase[us] && !chase[them]) || (rooks[us] && rooks[them]))
        return VALUE_DRAW;
    if (rooks[us])
        return mated_in(ply);
    if (rooks[them])
        return mate_in(ply);

    return !chase[us] ? mate_in(ply) : !chase[them] ? mated_in(ply) : VALUE_DRAW;
}


// Tests whether the position may end the game by rule 60, insufficient material, draw repetition,
// perpetual check repetition or perpetual chase repetition that allows a player to claim a game result.
// Avoid_Repetition: true when the current position repeats an earlier one and
// no position of that cycle has a side in check (no 将 / 应将 in the cycle).
// Only called at the root children after rule_judge() returned a draw, so it
// costs nothing on the normal search path.
bool Position::idle_repetition() const {
    const int end = st->repWindow;
    if (end < 4)
        return false;

    bool idle = !st->checkersBB;
    for (int i = 1; i <= end; ++i)
    {
        const StateInfo* stp = state_at(i);
        idle &= !stp->checkersBB;
        if (!idle)
            return false;
        if (i >= 4 && !(i & 1) && stp->key == st->key)
            return true;
    }
    return false;
}

bool Position::rule_judge_slow(Value& result, int ply, const TranspositionTable* tt) {

    using RR = RuleConfig::RepetitionRule;
    using DR = RuleConfig::DrawRule;

    auto apply_draw_rule = [&](bool repetition) {
        if (result != VALUE_DRAW)
            return;

        Color winner = COLOR_NB;
        if (RuleConfig::drawRule == DR::BLACK_WIN
            || (repetition && RuleConfig::drawRule == DR::REP_BLACK_WIN))
            winner = BLACK;
        else if (RuleConfig::drawRule == DR::RED_WIN
                 || (repetition && RuleConfig::drawRule == DR::REP_RED_WIN))
            winner = WHITE;  // WHITE is Red in Pikafish's Xiangqi representation.

        if (winner != COLOR_NB)
            result = winner == sideToMove ? mate_in(ply) : mated_in(ply);
    };

    // SkyRule / QiZheRule counters inside the search: 6 回合双方连续长将，判和; else the
    // move just made exceeds the 连将 limit (一子 6、两子轮流 12、多子轮流 18) or
    // continues a chase streak past its counter, so the mover had to change: it loses.
    // Root moves are already filtered with the full counters, see
    // Search::ThreadPool::start_thinking().
    if ((RuleConfig::repetitionRule == RR::SKY || RuleConfig::repetitionRule == RR::QIZHE)
        && ((sky_state()->skyCheckRun >= 6 && sky_check_verdict())
            || (RuleConfig::skySearchChase && sky_chase_exceeded())))
    {
        if (sky_state()->skyCheckRun >= 6 && histDepth >= 1 && sky_state_at(1)->skyCheckRun >= 6)
        {
            result = VALUE_DRAW;
            apply_draw_rule(true);
        }
        else
            result = mate_in(ply);
        return true;
    }

    // Cached repetition window: plies since last capture or null move (5723786e).
    const int end = st->repWindow;

    if (st->repetition)
    {
        int  cnt       = 0;
        bool checkThem = st->checkersBB && state_at(2)->checkersBB;
        bool checkUs   = state_at(1)->checkersBB && state_at(3)->checkersBB;

        for (int i = 4; i <= end; i += 2)
        {
            const StateInfo* stp = state_at(i);
            checkThem &= bool(stp->checkersBB);

            if (stp->key == st->key)
            {
                ++cnt;

                const bool computerReady =
                  RuleConfig::repetitionRule == RR::COMPUTER && (cnt == 2 || ply > i);
                const bool legacyReady =
                  RuleConfig::repetitionRule != RR::COMPUTER && cnt >= 1;

                if (computerReady || legacyReady)
                {
                    if (RuleConfig::repetitionRule == RR::NO_JUDGEMENT)
                        result = VALUE_DRAW;
                    else if (!checkThem && !checkUs)
                    {
                        if (RuleConfig::repetitionRule == RR::SKY
                            || RuleConfig::repetitionRule == RR::QIZHE)
                            result = detect_sky_cycle(i, ply);
                        else
                        {
                            thread_local std::unique_ptr<Position> rollbackPtr;
                            if (!rollbackPtr)
                                rollbackPtr = std::make_unique<Position>();
                            Position& rollback = *rollbackPtr;
                            std::memcpy((void*) &rollback, (const void*) this, offsetof(Position, idBoard));
                            rollback.init_id_board();
                            result = rollback.detect_chases(*this, i, ply, tt);
                        }
                    }
                    else if (checkUs && checkThem
                             && (RuleConfig::repetitionRule == RR::SKY
                                 || RuleConfig::repetitionRule == RR::QIZHE))
                    {
                        // 长将 vs 长将: the moves are played on with the 连将 limits;
                        // 6 回合双方连续长将，判和.
                        result = sky_mutual_check(ply);
                    }
                    else
                        result = !checkUs ? mate_in(ply)
                               : !checkThem ? mated_in(ply)
                                            : VALUE_DRAW;

                    const bool judgedDraw = result == VALUE_DRAW;
                    apply_draw_rule(true);

                    // Legacy modes are 2-fold rules. ComputerRule preserves the stricter
                    // current Pikafish 3-fold/further-investigation behavior.
                    if (RuleConfig::repetitionRule != RR::COMPUTER)
                        return true;

                    // 3 folds and 2-fold draws (including DrawRule-transformed draws)
                    // can be judged immediately.
                    if (judgedDraw || cnt == 2)
                        return true;

                    // Preserve the current ComputerRule false-mate safeguard.
                    if (st->repetition > 0)
                    {
                        const int maxHist = std::min(histDepth, MAX_HIST - 1);
                        if (st->rule60 < RuleConfig::rule60Limit && i < maxHist
                            && state_at(1)->key == state_at(i + 1)->key
                            && !(state_at(1)->repetition
                                 && std::abs(state_at(1)->repetition) < i)
                            && stp->capturedPiece == NO_PIECE && stp->move == st->move)
                        {
                            int j = 2;
                            while (j < i)
                            {
                                if (state_at(j)->repetition)
                                    break;
                                ++j;
                            }
                            if (j == i)
                                return true;
                        }
                        break;
                    }
                }
            }

            if (i + 1 <= end)
                checkUs &= bool(state_at(i + 1)->checkersBB);
        }
    }

    // Configurable natural-move rule (rule60Limit is RULE60_UNLIMITED when the
    // Sixty Move Rule is switched off, so this is a single compare per node).
    if (st->rule60 >= RuleConfig::rule60Limit)
    {
        result = MoveList<ALL>(*this).size() ? VALUE_DRAW : mated_in(ply);
        apply_draw_rule(false);
        return true;
    }

    // YiTianRule 27：总步数（双方着法总数）达到 400 步判和；33：若一方被绝杀或困毙则不判和。
    // QiZheRule：棋局到 400 步自动判和；SkyRule（4）：总步数达到 400 步（200 回合）
    // 自动判和，若一方最后一步绝杀或困毙局面，不判和。
    // 若开搜时根局面已达/超过 400 步（gamePly - ply >= 400），代表界面未判和而强行续弈，
    // 暂停本次 400 步判和截断，避免所有非绝杀着法均在 ply==1 判 0 分导致乱送子。
    if (gamePly >= 400 && (gamePly - ply) < 400
        && (RuleConfig::repetitionRule == RuleConfig::RepetitionRule::YITIAN
            || RuleConfig::repetitionRule == RuleConfig::RepetitionRule::QIZHE
            || RuleConfig::repetitionRule == RuleConfig::RepetitionRule::SKY))
    {
        result = MoveList<ALL>(*this).size() ? VALUE_DRAW : mated_in(ply);
        apply_draw_rule(false);
        return true;
    }

    // Draw by insufficient material.
    if (count<PAWN>() == 0)
    {
        enum DrawLevel : int {
            NO_DRAW,
            DIRECT_DRAW,
            MATE_DRAW
        };

        int level = [&]() {
            if (!major_material())
                return DIRECT_DRAW;

            if (major_material() == CannonValue)
            {
                Color cannonSide = major_material(WHITE) == CannonValue ? WHITE : BLACK;
                if (count<ADVISOR>(cannonSide) == 0)
                {
                    if (count<ADVISOR>(~cannonSide) == 0)
                        return DIRECT_DRAW;

                    if (count<ADVISOR>(~cannonSide) == 1)
                        return count<BISHOP>(cannonSide) == 0 ? DIRECT_DRAW : MATE_DRAW;

                    if (count<BISHOP>(cannonSide) == 0)
                        return MATE_DRAW;
                }
            }

            if (major_material(WHITE) == CannonValue && major_material(BLACK) == CannonValue
                && count<ADVISOR>() == 0)
                return count<BISHOP>() == 0 ? DIRECT_DRAW : MATE_DRAW;

            return NO_DRAW;
        }();

        if (level != NO_DRAW)
        {
            if (level == MATE_DRAW)
            {
                MoveList<ALL> moves(*this);
                if (moves.size() == 0)
                {
                    result = mated_in(ply);
                    return true;
                }
                for (const auto& move : moves)
                {
                    do_move(move);
                    bool mate = MoveList<ALL>(*this).size() == 0;
                    undo_move(move);
                    if (mate)
                        return false;
                }
            }
            result = VALUE_DRAW;
            apply_draw_rule(false);
            return true;
        }
    }

    return false;
}


// Flips position with the white and black sides reversed. This
// is only useful for debugging e.g. for finding evaluation symmetry bugs.
std::optional<PositionSetError> Position::flip() {

    string            f, token;
    std::stringstream ss(fen());

    for (Rank r = RANK_9;; --r)  // Piece placement
    {
        std::getline(ss, token, r > RANK_0 ? '/' : ' ');
        f.insert(0, token + (f.empty() ? " " : "/"));

        if (r == RANK_0)
            break;
    }

    ss >> token;                        // Active color
    f += (token == "w" ? "B " : "W ");  // Will be lowercased later

    ss >> token;
    f += token + " ";

    std::transform(f.begin(), f.end(), f.begin(),
                   [](unsigned char c) { return char(islower(c) ? toupper(c) : tolower(c)); });

    ss >> token;
    f += token;

    std::getline(ss, token);  // Half and full moves
    f += token;

    return set(f);
}


// Performs some consistency checks for the position object
// and raise an assert if something wrong is detected.
// This is meant to be helpful when debugging.
bool Position::pos_is_ok() const {

    if ((sideToMove != WHITE && sideToMove != BLACK) || piece_on(king_square(WHITE)) != W_KING
        || piece_on(king_square(BLACK)) != B_KING)
        assert(0 && "pos_is_ok: Default");

    if (count<KING>(WHITE) != 1 || count<KING>(BLACK) != 1
        || checkers_to(sideToMove, king_square(~sideToMove)))
        assert(0 && "pos_is_ok: Kings");

    if ((pieces(WHITE, PAWN) & ~PawnBB[WHITE]) || (pieces(BLACK, PAWN) & ~PawnBB[BLACK])
        || count<PAWN>(WHITE) > 5 || count<PAWN>(BLACK) > 5)
        assert(0 && "pos_is_ok: Pawns");

    if ((pieces(WHITE) & pieces(BLACK)) || (pieces(WHITE) | pieces(BLACK)) != pieces()
        || popcount(pieces(WHITE)) > 16 || popcount(pieces(BLACK)) > 16)
        assert(0 && "pos_is_ok: Bitboards");

    for (PieceType p1 = PAWN; p1 <= KING; ++p1)
        for (PieceType p2 = PAWN; p2 <= KING; ++p2)
            if (p1 != p2 && (pieces(p1) & pieces(p2)))
                assert(0 && "pos_is_ok: Bitboards");

    for (Piece pc : Pieces)
        if (pieceCount[pc] != popcount(pieces(color_of(pc), type_of(pc)))
            || pieceCount[pc] != std::count(board.begin(), board.begin() + SQUARE_NB, pc))
            assert(0 && "pos_is_ok: Pieces");

    return true;
}


namespace FortressConfig {

static Bitboard ortho_adj(Bitboard b) {
    return shift(b, NORTH) | shift(b, SOUTH) | shift(b, WEST) | shift(b, EAST);
}

static Bitboard quiet_dests(PieceType pt, Square s, Bitboard occ) {
    Bitboard empty = ~occ;
    if (pt == ROOK || pt == CANNON)
        return attacks_bb(ROOK, s, occ) & empty;
    if (pt == KNIGHT)
        return attacks_bb(KNIGHT, s, occ) & empty;
    if (pt == BISHOP)
        return attacks_bb(BISHOP, s, occ) & empty;
    return 0;
}

static Bitboard capture_dests(PieceType pt, Square s, Bitboard occ, Bitboard oppBB) {
    if (pt == ROOK)
        return attacks_bb(ROOK, s, occ) & oppBB;
    if (pt == CANNON)
        return attacks_bb(CANNON, s, occ) & oppBB;
    if (pt == KNIGHT)
        return attacks_bb(KNIGHT, s, occ) & oppBB;
    if (pt == BISHOP)
        return attacks_bb(BISHOP, s, occ) & oppBB;
    return 0;
}

static int max_pocket_squares(PieceType pt) {
    // A Xiangqi bishop only has 7 legal squares on the entire board, so reaching
    // 3+ squares means it is roaming freely across its half-board.
    return pt == BISHOP ? 2 : 5;
}

// Bounded BFS reachability for a single piece: returns its reachable pocket if it
// stays within `maxSquares` and cannot capture any opponent piece; returns 0 if escaped.
static Bitboard bounded_pocket(
  PieceType pt, Square start, Bitboard occ, Bitboard oppBB, int maxSquares) {
    const Bitboard baseOcc  = occ ^ square_bb(start);
    Bitboard       visited  = square_bb(start);
    Bitboard       frontier = square_bb(start);

    while (frontier)
    {
        Square   s    = pop_lsb(frontier);
        Bitboard curO = baseOcc | square_bb(s);

        if (capture_dests(pt, s, curO, oppBB))
            return 0;

        Bitboard next = quiet_dests(pt, s, curO) & ~visited;
        if (next)
        {
            visited |= next;
            if (popcount(visited) > maxSquares)
                return 0;
            frontier |= next;
        }
    }
    return visited;
}

struct CageInfo {
    Bitboard trapped      = 0;
    Bitboard cage         = 0;
    Bitboard trappedPawns = 0;
    Bitboard barrierPawns = 0;
    Bitboard sealMask     = 0;
    Bitboard seal         = 0;
    int      rCnt         = 0;
    int      nCnt         = 0;
    int      cCnt         = 0;
    int      bCnt         = 0;
    int      pCnt         = 0;
};

static bool compute_cage(const Position& pos, Color c, CageInfo& out) {
    const Color    opp   = ~c;
    const Bitboard occ   = pos.pieces();
    const Bitboard oppBB = pos.pieces(opp);

    // Pass 1: per-piece bounded reachability on actual board occupancy.
    Bitboard cand    = pos.pieces(c, ROOK, KNIGHT, CANNON, BISHOP);
    Bitboard trapped = 0;
    Bitboard pockets[SQUARE_NB]{};

    Bitboard b = cand;
    while (b)
    {
        Square    s  = pop_lsb(b);
        PieceType pt = type_of(pos.piece_on(s));
        Bitboard  pk = bounded_pocket(pt, s, occ, oppBB, max_pocket_squares(pt));
        if (pk)
        {
            trapped |= square_bb(s);
            pockets[s] = pk;
        }
    }

    // Pass 2: fixed-point mutual-blocking check. Any trapped piece that has at
    // least one internal empty square can vacate its square; verify no other
    // trapped piece can escape or capture through those vacatable squares.
    bool changed = true;
    while (changed && trapped)
    {
        changed            = false;
        Bitboard vacatable = 0;
        Bitboard t         = trapped;
        while (t)
        {
            Square s = pop_lsb(t);
            if (popcount(pockets[s]) >= 2)
                vacatable |= square_bb(s);
        }

        if (!vacatable)
            break;

        Bitboard relaxedOcc = occ & ~vacatable;
        t                   = trapped;
        while (t)
        {
            Square    s  = pop_lsb(t);
            PieceType pt = type_of(pos.piece_on(s));
            Bitboard  pk =
              bounded_pocket(pt, s, relaxedOcc | square_bb(s), oppBB, max_pocket_squares(pt));
            if (!pk)
            {
                trapped ^= square_bb(s);
                pockets[s] = 0;
                changed    = true;
            }
            else
                pockets[s] = pk;
        }
    }

    Bitboard cage = 0;
    {
        Bitboard t = trapped;
        while (t)
            cage |= pockets[pop_lsb(t)];
    }

    // Also include completely immobile own pawns adjacent to the trapped cage
    // (cannot advance/step to an empty square and cannot capture any opponent piece).
    Bitboard ownPawns     = pos.pieces(c, PAWN);
    Bitboard trappedPawns = 0;
    while (ownPawns)
    {
        Square   s   = pop_lsb(ownPawns);
        Bitboard atk = attacks_bb(PAWN, s, c);
        if ((square_bb(s) & ortho_adj(cage)) && !(atk & ~occ) && !(atk & oppBB))
            trappedPawns |= square_bb(s);
    }
    trapped |= trappedPawns;
    cage    |= trappedPawns;

    int rCnt    = popcount(trapped & pos.pieces(c, ROOK));
    int nCnt    = popcount(trapped & pos.pieces(c, KNIGHT));
    int cCnt    = popcount(trapped & pos.pieces(c, CANNON));
    int bCnt    = popcount(trapped & pos.pieces(c, BISHOP));
    int pCnt    = popcount(trappedPawns);
    int tot     = rCnt + nCnt + cCnt + bCnt + pCnt;
    int maj     = rCnt + nCnt + cCnt;
    int trapVal = rCnt * RookValue + nCnt * KnightValue + cCnt * CannonValue;

    if (tot < 3 || maj < 2 || rCnt < 1 || trapVal < RookValue + CannonValue)
        return false;

    Bitboard bp = pos.pieces(opp, PAWN) & ortho_adj(cage);

    // Opponent pieces that directly seal the perimeter of the trapped cage
    // or legal forward/sideways steps of trapped own pawns.
    Bitboard sealMask = ortho_adj(cage);
    Bitboard tp       = trappedPawns;
    while (tp)
        sealMask |= attacks_bb(PAWN, pop_lsb(tp), c);
    Bitboard seal = oppBB & sealMask;

    if (!bp && !seal)
        return false;

    out.trapped      = trapped;
    out.cage         = cage;
    out.trappedPawns = trappedPawns;
    out.barrierPawns = bp;
    out.sealMask     = sealMask;
    out.seal         = seal;
    out.rCnt         = rCnt;
    out.nCnt         = nCnt;
    out.cCnt         = cCnt;
    out.bCnt         = bCnt;
    out.pCnt         = pCnt;
    return true;
}

void detect(const Position& pos, bool analysisMode) {
    active       = false;
    cageBB       = 0;
    barrierPawns = 0;
    barrierOpp   = 0;
    trappedR = trappedN = trappedC = trappedB = trappedP = 0;

    if (!analysisMode)
        return;

    for (Color c : {WHITE, BLACK})
    {
        const Color opp = ~c;
        if (pos.major_material(c) - pos.major_material(opp) < RookValue + CannonValue)
            continue;

        CageInfo info;
        if (!compute_cage(pos, c, info))
            continue;

        active       = true;
        trappedColor = c;
        cageBB       = info.cage;
        barrierPawns = info.barrierPawns;
        barrierOpp   = info.barrierPawns ? Bitboard(0) : info.seal;
        trappedR     = info.rCnt;
        trappedN     = info.nCnt;
        trappedC     = info.cCnt;
        trappedB     = info.bCnt;
        trappedP     = info.pCnt;
        return;
    }
}

Bitboard active_strip_mask(const Position& pos, Color c) {
    CageInfo info;
    if (!compute_cage(pos, c, info))
        return 0;

    const Color    opp      = ~c;
    const Bitboard occ      = pos.pieces();
    const Bitboard oppBB    = pos.pieces(opp);
    Bitboard       trueSeal = 0;

    // Verify each opponent piece on the cage perimeter: include it as a pinned
    // guardian only if removing it allows at least one trapped piece to escape
    // or capture. Free pieces merely passing by the cage are preserved.
    Bitboard cand = info.seal & ~pos.pieces(opp, KING);
    while (cand)
    {
        Square   sq         = pop_lsb(cand);
        Bitboard occWithout = occ ^ square_bb(sq);
        Bitboard oppWithout = oppBB ^ square_bb(sq);
        bool     essential  = false;

        Bitboard t = info.trapped & ~info.trappedPawns;
        while (t)
        {
            Square    ts = pop_lsb(t);
            PieceType pt = type_of(pos.piece_on(ts));
            if (!bounded_pocket(pt, ts, occWithout, oppWithout, max_pocket_squares(pt)))
            {
                essential = true;
                break;
            }
        }
        if (!essential)
        {
            Bitboard tp = info.trappedPawns;
            while (tp)
            {
                Square   ts  = pop_lsb(tp);
                Bitboard atk = attacks_bb(PAWN, ts, c);
                if ((atk & ~occWithout) || (atk & oppWithout))
                {
                    essential = true;
                    break;
                }
            }
        }

        if (essential)
            trueSeal |= square_bb(sq);
    }

    // Keep defensive bishops on the board when stripping: even an immobilized
    // bishop still prevents bare-king mating patterns (e.g. lone knight vs king).
    return (info.trapped & ~pos.pieces(c, BISHOP)) | trueSeal;
}

}  // namespace FortressConfig

void Position::make_stripped_copy(Bitboard mask, Position& out) const {
    std::memcpy(static_cast<void*>(&out), static_cast<const void*>(this), offsetof(Position, stateInfos));
    out.stateInfos[0] = *st;
    out.stateIdx      = 0;
    out.histDepth     = 0;
    out.st            = &out.stateInfos[0];
    while (mask)
    {
        Square s  = pop_lsb(mask);
        Piece  pc = out.piece_on(s);
        if (pc != NO_PIECE)
        {
            PieceType pt = type_of(pc);
            if (pt == ROOK || pt == KNIGHT || pt == CANNON)
                out.st->majorMaterial[color_of(pc)] -= PieceValue[pt];
            out.remove_piece(s);
        }
    }
}

}  // namespace Stockfish
