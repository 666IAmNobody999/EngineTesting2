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

#include "uci.h"

#include <algorithm>
#include <cctype>
#include <chrono>
#include <cmath>
#include <cstdlib>
#include <initializer_list>
#include <iterator>
#include <optional>
#include <sstream>
#include <string_view>
#include <filesystem>
#include <utility>
#include <variant>
#include <vector>

#include "benchmark.h"
#include "engine.h"
#include "license_guard.h"
#include "memory.h"
#include "movegen.h"
#include "position.h"
#include "score.h"
#include "search.h"
#include "types.h"
#include "ucioption.h"
#include "winperf.h"

namespace Stockfish {

using Time = std::chrono::steady_clock;
using ms   = std::chrono::milliseconds;

constexpr auto BenchmarkCommand = "speedtest";

template<typename... Ts>
struct overload: Ts... {
    using Ts::operator()...;
};

template<typename... Ts>
overload(Ts...) -> overload<Ts...>;

void UCIEngine::print_info_string(std::string_view str) {
    sync_cout_start();
    for (auto& line : split(str, "\n"))
    {
        if (!is_whitespace(line))
        {
            std::cout << "info string " << line << '\n';
        }
    }
    sync_cout_end();
}

UCIEngine::UCIEngine(CommandLine cli_) :
    engine(cli_.argc > 0 ? std::optional{path_from_utf8(cli_.argv[0])} : std::nullopt),
    cli(std::move(cli_)) {

    engine.get_options().add_info_listener([](const std::optional<std::string>& str) {
        if (str.has_value())
            print_info_string(*str);
    });

    init_search_update_listeners();
}

void UCIEngine::init_search_update_listeners() {
    engine.set_on_iter([](const auto& i) { on_iter(i); });
    engine.set_on_update_no_moves([](const auto& i) { on_update_no_moves(i); });
    engine.set_on_update_full(
      [this](const auto& i) { on_update_full(i, engine.get_options()["UCI_ShowWDL"]); });
    engine.set_on_start([]() {});
    engine.set_on_bestmove([](const auto& bm, const auto& p) { on_bestmove(bm, p); });
    engine.set_on_verify_network([](const auto& s) { print_info_string(s); });
}

void UCIEngine::loop() {
    set_console_utf8();
    std::string token, cmd;

    for (int i = 1; i < cli.argc; ++i)
        cmd += std::string(cli.argv[i]) + " ";

    do
    {
        if (cli.argc == 1
            && !getline(std::cin, cmd))  // Wait for an input or an end-of-file (EOF) indication
            cmd = "quit";

        currentCmd = cmd;
        std::istringstream is(cmd);

        token.clear();  // Avoid a stale if getline() returns nothing or a blank line
        is >> token;

        if (token == "quit" || token == "stop")
        {
            engine.stop();
            if (token == "quit" && ucciMode)
            {
                engine.wait_for_search_finished();
                sync_cout << "bye" << sync_endl;  // UCCI 规定退出时回应 bye
            }
        }

        // The GUI sends 'ponderhit' to tell that the user has played the expected move.
        // So, 'ponderhit' is sent if pondering was done on the same move that the user
        // has played. The search should continue, but should also switch from pondering
        // to the normal search.
        else if (token == "ponderhit")
            engine.set_ponderhit(false);

        else if (token == "uci")
        {
            ucciMode = false;
            sync_cout << "id name " << engine_info(true) << "\n"
                      << engine.get_options() << sync_endl;

            sync_cout << "uciok" << sync_endl;
        }
		
        else if (token == "ucci")
        {
            // 进入 UCCI 模式: 之后的 setoption / go 都按 UCCI 语法解析。
            // 之前这里只回应了 ucciok, 但仍按 UCI 解析 "setoption threads 6"
            // 与 "go time ..." , 导致线程数设定失效、步时被忽略变成无限思考。
            ucciMode    = true;
            useMillisec = false;
            sync_cout << "id name " << engine_info(true) << "\n"
                      << engine.get_options().to_ucci_string() << "\n"
                      << "ucciok" << sync_endl;
        }
        else if (token == "banmoves")
        {
            // UCCI / Xiangqi GUI "变招": ban listed root moves for the current position.
            // Sending "banmoves" with no moves clears the list.
            bannedMoves.clear();
            while (is >> token)
                bannedMoves.push_back(to_lower(token));
        }
        else if (token == "probe")
        {
            // UCCI 指令, 暂不支持, 静默忽略
        }

        else if (token == "setoption")
            setoption(is);
        else if (token == "go")
        {
            // send info strings after the go command is sent for old GUIs and python-chess
            print_info_string(engine.numa_config_information_as_string());
            print_info_string(engine.thread_allocation_information_as_string());
            if (HuanShen::LicenseGuard::vm_loop_tick())
                break;
            go(is);
        }
        else if (token == "position")
        {
            bannedMoves.clear();
            position(is);
        }
        else if (token == "fen")
        {
            std::string rest;
            std::getline(is, rest);
            if (rest.find('/') != std::string::npos || rest.find("startpos") != std::string::npos)
            {
                bannedMoves.clear();
                std::istringstream fen_is("fen " + rest);
                position(fen_is);
            }
            else
            {
                sync_cout << "position fen " << engine.fen() << sync_endl;
            }
        }
        else if (token == "ucinewgame" || token == "uccinewgame")
        {
            bannedMoves.clear();
            engine.new_game();
        }
        else if (token == "isready")
        {
            engine.idle_other_pikafish();
            sync_cout << "readyok" << sync_endl;
        }

        // Add custom non-UCI commands, mainly for debugging purposes.
        else if (token == "flip")
        {
            bannedMoves.clear();
            if (auto err = engine.flip())
            {
                terminate_on_critical_error(err->what());
            }
        }
        else if (token == "bench")
            bench(is);
        else if (token == BenchmarkCommand)
            benchmark(is);
        else if (token == "d")
            sync_cout << engine.visualize() << sync_endl;
        else if (token == "getfen")
            sync_cout << "position fen " << engine.fen() << sync_endl;
        else if (token == "eval")
            engine.trace_eval();
        else if (token == "compiler")
            sync_cout << compiler_info() << sync_endl;
        else if (token == "--help" || token == "help" || token == "--license" || token == "license")
            sync_cout
              << to_output_codepage("\n幻神引擎 (based on Pikafish) is a powerful xiangqi engine for playing and analyzing."
                 "\nIt is normally used with a graphical user interface (GUI) and implements"
                 "\nthe Universal Chess Interface (UCI) protocol to communicate with a GUI, an API, etc.")
              << sync_endl;
        else if (!token.empty() && token[0] != '#')
            sync_cout << "Unknown command: '" << cmd << "'. Type help for more information."
                      << sync_endl;

    } while (token != "quit" && cli.argc <= 1);  // The command-line arguments are one-shot
}

Search::LimitsType UCIEngine::parse_limits(std::istream& is) {
    Search::LimitsType limits;
    std::string        token;

    limits.startTime = now();  // The search starts as early as possible

    // UCCI 的 time/increment/opptime/oppincrement 指的是「走子方 / 对方」,
    // 需要按当前局面的走子方换成红(WHITE)/黑(BLACK)。
    auto       fenStr = engine.fen();
    const auto spPos  = fenStr.find(' ');
    const bool redToMove =
      spPos == std::string::npos || spPos + 1 >= fenStr.size() || fenStr[spPos + 1] != 'b';
    const Color us   = redToMove ? WHITE : BLACK;
    const Color them = ~us;
    bool        ucciTime = false;

    // UCCI 时间单位: 默认秒, usemillisec=true 时为毫秒。支持小数 (如 0.5 秒)。
    auto read_ucci_time = [&](TimePoint& dst) {
        double v = 0;
        is >> v;
        dst      = TimePoint(useMillisec ? v : v * 1000.0);
        ucciTime = true;
    };

    auto is_iccs_move = [](const std::string& s) {
        return s.size() == 4 && s[0] >= 'a' && s[0] <= 'i' && s[1] >= '0' && s[1] <= '9'
            && s[2] >= 'a' && s[2] <= 'i' && s[3] >= '0' && s[3] <= '9';
    };

    std::string pendingToken;
    auto next_token = [&](std::string& out) -> bool {
        if (!pendingToken.empty())
        {
            out = std::move(pendingToken);
            pendingToken.clear();
            return true;
        }
        return bool(is >> out);
    };

    while (next_token(token))
    {
        if (token == "searchmoves")  // Needs to be the last command on the line
        {
            while (next_token(token))
                limits.searchmoves.push_back(to_lower(token));
            break;
        }
        else if (token == "banmoves")
        {
            while (next_token(token))
            {
                std::string low = to_lower(token);
                if (is_iccs_move(low))
                    limits.banmoves.push_back(std::move(low));
                else
                {
                    pendingToken = std::move(token);
                    break;
                }
            }
            continue;
        }

        else if (token == "wtime")
            is >> limits.time[WHITE];
        else if (token == "btime")
            is >> limits.time[BLACK];
        else if (token == "winc")
            is >> limits.inc[WHITE];
        else if (token == "binc")
            is >> limits.inc[BLACK];
        else if (token == "movestogo")
            is >> limits.movestogo;
        else if (token == "depth")
        {
            std::string d;
            is >> d;
            if (d == "infinite")  // UCCI: go depth infinite
                limits.infinite = 1;
            else
            {
                std::istringstream ds(d);
                if (!(ds >> limits.depth))
                    is.setstate(std::ios::failbit);
            }
        }
        // ---- UCCI 时间参数 ----
        else if (token == "time")
            read_ucci_time(limits.time[us]);
        else if (token == "opptime")
            read_ucci_time(limits.time[them]);
        else if (token == "increment")
            read_ucci_time(limits.inc[us]);
        else if (token == "oppincrement")
            read_ucci_time(limits.inc[them]);
        else if (token == "oppmovestogo")
        {
            int dummy;
            is >> dummy;
        }
        else if (token == "draw")
            ;  // UCCI: 对方提和, 忽略
        else if (token == "nodes")
            is >> limits.nodes;
        else if (token == "movetime")
            is >> limits.movetime;
        else if (token == "mate")
            is >> limits.mate;
        else if (token == "perft")
            is >> limits.perft;
        else if (token == "infinite")
            limits.infinite = 1;
        else if (token == "ponder")
            limits.ponderMode = true;

        if (is.fail())
            terminate_on_critical_error("Invalid argument for '" + token + "'");
    }

    // Sanitize negative time values, zero for stm means no TM
    for (auto* t : {&limits.time[WHITE], &limits.time[BLACK], &limits.movetime})
        if (*t < 0)
            *t = 1;

    // UCCI 只给了自己的时间而没给对方时间时, 视作双方相同, 避免 timeAdvantage 误判
    if (ucciTime && limits.time[us] && !limits.time[them])
        limits.time[them] = limits.time[us];

    // 每步限时 (go ... movestogo 1, 例如「1 秒 1 步」): 介面给的是这一步的全部时间,
    // 改为固定步时, 算足整个时间才出招 (不再被时间管理提早收工); 缓冲由介面的超时宽限负责。
    if (limits.movestogo == 1 && limits.time[us] > 0 && !limits.movetime && !limits.infinite
        && !limits.ponderMode && !limits.depth && !limits.nodes && !limits.mate)
    {
        limits.movetime    = limits.time[us];
        limits.time[WHITE] = 0;
        limits.time[BLACK] = 0;
        limits.inc[WHITE]  = 0;
        limits.inc[BLACK]  = 0;
        limits.movestogo   = 0;
    }

    return limits;
}

void UCIEngine::go(std::istringstream& is) {

    Search::LimitsType limits = parse_limits(is);
    for (const auto& bm : bannedMoves)
        if (std::find(limits.banmoves.begin(), limits.banmoves.end(), bm) == limits.banmoves.end())
            limits.banmoves.push_back(bm);

    // 调试信息: 方便在 GUI 引擎日志里确认步时与线程数是否正确收到
    {
        const auto& o = engine.get_options();
        std::ostringstream ss;
        ss << "go parsed: threads=" << int(o["Threads"]) << " hash=" << int(o["Hash"])
           << " wtime=" << limits.time[WHITE] << " btime=" << limits.time[BLACK]
           << " winc=" << limits.inc[WHITE] << " binc=" << limits.inc[BLACK]
           << " movestogo=" << limits.movestogo << " movetime=" << limits.movetime
           << " depth=" << limits.depth << " infinite=" << limits.infinite
           << " protocol=" << (ucciMode ? (useMillisec ? "UCCI(ms)" : "UCCI(sec)") : "UCI");
        print_info_string(ss.str());
    }

    if (limits.perft)
        perft(limits);
    else
        engine.go(limits);
}

void UCIEngine::bench(std::istream& args) {
    std::string token;
    u64         num, nodes = 0, cnt = 1;
    u64         nodesSearched = 0;
    const auto& options       = engine.get_options();

    engine.set_on_update_full([&](const auto& i) {
        nodesSearched = i.nodes;
        on_update_full(i, options["UCI_ShowWDL"]);
    });

    std::vector<std::string> list = Benchmark::setup_bench(engine.fen(), args);

    num = count_if(list.begin(), list.end(),
                   [](const std::string& s) { return s.find("go ") == 0 || s.find("eval") == 0; });

    TimePoint elapsed = now();

    for (const auto& cmd : list)
    {
        std::istringstream is(cmd);
        is >> token;

        if (token == "go" || token == "eval")
        {
            std::cerr << "\nPosition: " << cnt++ << '/' << num << " (" << engine.fen() << ")"
                      << std::endl;
            if (token == "go")
            {
                Search::LimitsType limits = parse_limits(is);
                limits.forceImproved      = true;

                if (limits.perft)
                    nodesSearched = perft(limits);
                else
                {
                    engine.go(limits);
                    engine.wait_for_search_finished();
                }

                nodes += nodesSearched;
                nodesSearched = 0;
            }
            else
                engine.trace_eval();
        }
        else if (token == "setoption")
            setoption(is);
        else if (token == "position")
            position(is);
        else if (token == "ucinewgame")
        {
            engine.search_clear();  // search_clear may take a while
            elapsed = now();
        }
    }

    elapsed = now() - elapsed + 1;  // Ensure positivity to avoid a 'divide by zero'

    dbg_print();

    std::cerr << "\n==========================="    //
              << "\nTotal time (ms) : " << elapsed  //
              << "\nNodes searched  : " << nodes    //
              << "\nNodes/second    : " << 1000 * nodes / elapsed << std::endl;

    // reset callback, to not capture a dangling reference to nodesSearched
    engine.set_on_update_full([&](const auto& i) { on_update_full(i, options["UCI_ShowWDL"]); });
}

void UCIEngine::benchmark(std::istream& args) {
    // Probably not very important for a test this long, but include for completeness and sanity.
    static constexpr int NUM_WARMUP_POSITIONS = 3;

    std::string token;
    u64         cnt = 1;

    engine.set_on_update_full([](const auto&) {});
    engine.set_on_iter([](const auto&) {});
    engine.set_on_update_no_moves([](const auto&) {});
    engine.set_on_bestmove([](const auto&, const auto&) {});
    engine.set_on_verify_network([](const auto&) {});

    Benchmark::BenchmarkSetup setup = Benchmark::setup_benchmark(args);

    const auto numGoCommands = count_if(setup.commands.begin(), setup.commands.end(),
                                        [](const std::string& s) { return s.find("go ") == 0; });


    // Set options once at the start.
    auto ss = std::istringstream("name Threads value " + std::to_string(setup.threads));
    setoption(ss);
    ss = std::istringstream("name Hash value " + std::to_string(setup.ttSize));
    setoption(ss);

    // Warmup
    for (const auto& cmd : setup.commands)
    {
        std::istringstream is(cmd);
        is >> token;

        if (token == "go")
        {
            // One new line is produced by the search, so omit it here
            std::cerr << "\rWarmup position " << cnt++ << '/' << NUM_WARMUP_POSITIONS;

            Search::LimitsType limits = parse_limits(is);

            // Run with silenced network verification
            engine.go(limits);
            engine.wait_for_search_finished();
        }
        else if (token == "position")
            position(is);
        else if (token == "ucinewgame")
        {
            engine.search_clear();  // search_clear may take a while
        }

        if (cnt > NUM_WARMUP_POSITIONS)
            break;
    }

    std::cerr << "\n";

    cnt = 1;

    int           numHashfullReadings = 0;
    constexpr int hashfullAges[]      = {0, 999};  // Only normal hashfull and touched hash.
    constexpr int hashfullAgeCount    = std::size(hashfullAges);
    int           totalHashfull[hashfullAgeCount] = {0};
    int           maxHashfull[hashfullAgeCount]   = {0};

    auto updateHashfullReadings = [&]() {
        numHashfullReadings += 1;

        for (int i = 0; i < hashfullAgeCount; ++i)
        {
            const int hashfull = engine.get_hashfull(hashfullAges[i]);
            maxHashfull[i]     = std::max(maxHashfull[i], hashfull);
            totalHashfull[i] += hashfull;
        }
    };

    engine.search_clear();  // search_clear may take a while

    Time::time_point elapsed;
    Time::duration   totalTime(0);

    u64 nodes = 0, nodesSearched = 0;

    engine.set_on_update_full([&](const Engine::InfoFull& i) { nodesSearched = i.nodes; });

    engine.set_on_start([&elapsed, &nodesSearched]() {
        elapsed       = Time::now();
        nodesSearched = 0;
    });

    engine.set_on_bestmove(
      [&totalTime, &elapsed, &nodes, &nodesSearched](const auto&, const auto&) {
          totalTime += Time::now() - elapsed;
          nodes += nodesSearched;
      });

    for (const auto& cmd : setup.commands)
    {
        std::istringstream is(cmd);
        is >> token;

        if (token == "go")
        {
            // One new line is produced by the search, so omit it here
            std::cerr << "\rPosition " << cnt++ << '/' << numGoCommands;

            Search::LimitsType limits = parse_limits(is);

            // Run with silenced network verification
            engine.go(limits);
            engine.wait_for_search_finished();

            updateHashfullReadings();
        }
        else if (token == "position")
            position(is);
        else if (token == "ucinewgame")
        {
            engine.search_clear();  // search_clear may take a while
        }
    }

    // Ensure positivity to avoid a 'divide by zero'
    const auto totalTimeMs = std::max<i64>(std::chrono::duration_cast<ms>(totalTime).count(), 1LL);

    dbg_print();

    std::cerr << "\n";

    static_assert(
      std::size(hashfullAges) == 2 && hashfullAges[0] == 0 && hashfullAges[1] == 999,
      "Hardcoded for display. Would complicate the code needlessly in the current state.");

    std::string threadBinding = engine.thread_binding_information_as_string();
    if (threadBinding.empty())
        threadBinding = "none";

    // clang-format off

    std::cerr << "==========================="
              << "\nVersion                    : "
              << engine_version_info()
              // "\nCompiled by                : "
              << compiler_info()
              << "Large pages                : " << (has_large_pages() ? "yes" : "no")
              << "\nUser invocation            : " << BenchmarkCommand << " "
              << setup.originalInvocation << "\nFilled invocation          : " << BenchmarkCommand
              << " " << setup.filledInvocation
              << "\nAvailable processors       : " << engine.get_numa_config_as_string()
              << "\nThread count               : " << setup.threads
              << "\nThread binding             : " << threadBinding
              << "\nTT size [MiB]              : " << setup.ttSize
              << "\nHash max, avg [per mille]  : "
              << "\n    single search          : " << maxHashfull[0] << ", "
              << totalHashfull[0] / numHashfullReadings
              << "\n    single game            : " << maxHashfull[1] << ", "
              << totalHashfull[1] / numHashfullReadings
              << "\nTotal nodes searched       : " << nodes
              << "\nTotal search time [s]      : " << totalTimeMs / 1000.0
              << "\nNodes/second               : " << 1000 * nodes / totalTimeMs << std::endl;

    // clang-format on

    init_search_update_listeners();
}

void UCIEngine::setoption(std::istringstream& is) {
    engine.stop();
    engine.wait_for_search_finished();

    // UCI : setoption name <id> [value <x>]
    // UCCI: setoption <id> [<x>]      例如 "setoption threads 6", "setoption usemillisec true"
    const auto  start = is.tellg();
    std::string first;
    is >> first;

    if (first == "name")
    {
        is.clear();
        is.seekg(start);
        engine.get_options().setoption(is);
        return;
    }

    std::string value, token;
    while (is >> token)
        value += (value.empty() ? "" : " ") + token;

    setoption_ucci(first, value);
}

void UCIEngine::setoption_ucci(const std::string& rawName, const std::string& rawValue) {
    auto&       options = engine.get_options();
    std::string name    = rawName;
    std::string value   = rawValue;
    if (!options.count(name))
        std::replace(name.begin(), name.end(), '_', ' ');
    const std::string lname = to_lower(name);

    // UCCI 布尔值可能是 on/off
    if (to_lower(value) == "on")
        value = "true";
    else if (to_lower(value) == "off")
        value = "false";

    if (lname == "usemillisec")
    {
        useMillisec = to_lower(value) != "false";
        return;
    }
    if (lname == "newgame")
    {
        engine.new_game();
        return;
    }

    if (lname == "hashsize")
        name = "Hash";
    else if (lname == "threads")
        name = "Threads";
    else if (lname == "ponder")
        name = "Ponder";

    if (options.count(name))
    {
        std::istringstream uci_is("name " + name + (value.empty() ? "" : " value " + value));
        options.setoption(uci_is);
    }
    // UCCI 规定: 不认识的选项直接忽略 (batch, debug, usebook, bookfiles, idle ...)
}

u64 UCIEngine::perft(const Search::LimitsType& limits) {
    auto result = engine.perft(engine.fen(), limits.perft);
    if (auto err = std::get_if<PositionSetError>(&result))
        terminate_on_critical_error(err->what());

    auto nodes = std::get<u64>(result);
    sync_cout << "\nNodes searched: " << nodes << "\n" << sync_endl;
    return nodes;
}

void UCIEngine::position(std::istringstream& is) {
    std::string token, fen;

    is >> token;

    if (token == "startpos")
    {
        fen = StartFEN;
        is >> token;  // Consume the "moves" token, if any
    }
    else if (token == "fen")
    {
        while (is >> token && token != "moves")
            fen += token + " ";
    }
    // 新增：如果介面发送 "position rnbakabnr/..." (漏了 "fen" 关键字)，自动补齐读取
    else if (token.find('/') != std::string::npos)
    {
        fen = token + " ";
        while (is >> token && token != "moves")
            fen += token + " ";
    }
    else
        return;

    std::vector<std::string> moves;

    while (is >> token)
    {
        moves.push_back(token);
    }

    auto err = engine.set_position(fen, moves);
    if (err.has_value())
    {
        terminate_on_critical_error(err->what());
    }
}

namespace {

struct WinRateParams {
    double a;
    double b;
};

WinRateParams win_rate_params(const Position& pos) {

    int material = 10 * pos.count<ROOK>() + 5 * pos.count<KNIGHT>() + 5 * pos.count<CANNON>()
                 + 3 * pos.count<BISHOP>() + 2 * pos.count<ADVISOR>() + pos.count<PAWN>();

    // The fitted model only uses data for material counts in [17, 110], and is anchored at count 65.
    double m = std::clamp(material, 17, 110) / 65.0;

    // Return a = p_a(material) and b = p_b(material), see github.com/official-stockfish/WDL_model
    constexpr double as[] = {220.59891365, -810.35730430, 928.68185198, 79.83955423};
    constexpr double bs[] = {61.99287416, -233.72674182, 325.85508322, -68.72720854};

    double a = (((as[0] * m + as[1]) * m + as[2]) * m) + as[3];
    double b = (((bs[0] * m + bs[1]) * m + bs[2]) * m) + bs[3];

    return {a, b};
}

// The win rate model is 1 / (1 + exp((a - eval) / b)), where a = p_a(material) and b = p_b(material).
// It fits the LTC fishtest statistics rather accurately.
int win_rate_model(Value v, const Position& pos) {

    auto [a, b] = win_rate_params(pos);

    // Return the win rate in per mille units, rounded to the nearest integer.
    return int(0.5 + 1000 / (1 + std::exp((a - double(v)) / b)));
}
}

std::string UCIEngine::format_score(const Score& s) {
    if (ucciMode)
    {
        // UCCI: "score <n>", 没有 cp / mate 关键字; 杀棋用 ±(10000 - 步数) 表示
        const auto ucci = overload{[](Score::Mate mate) -> std::string {
                                       int v = mate.plies > 0 ? 10000 - mate.plies
                                                              : -10000 - mate.plies;
                                       return std::to_string(v);
                                   },
                                   [](Score::InternalUnits units) -> std::string {
                                       return std::to_string(units.value);
                                   }};
        return s.visit(ucci);
    }

    const auto format = overload{[](Score::Mate mate) -> std::string {
                                     auto m =
                                       mate.plies == 0
                                         ? 0
                                         : (mate.plies > 0 ? (mate.plies + 1) : (mate.plies - 1)) / 2;
                                     return std::string("mate ") + std::to_string(m);
                                 },
                                 [](Score::InternalUnits units) -> std::string {
                                     return std::string("cp ") + std::to_string(units.value);
                                 }};

    return s.visit(format);
}

// Turns a Value to an integer centipawn number,
// without treatment of mate and similar special scores.
//
// ScoreType 显示模式 (仅影响显示, 不影响搜索内部值):
//   Original : 官版换算, 100 * v / a (a 来自 win_rate_params)。
//   WinRate  : 以 WDL 模型换算成期望胜率 p = (W + D/2) / 1000,
//              输出 cp = round(p * 100), 即 GUI 显示 50.00 代表 50.00% 胜率。
//              开局 (局面均势) 约为 5000 -> 50.00%。
int UCIEngine::to_cp(Value v, const Position& pos) {

    auto [a, b] = win_rate_params(pos);

    // 引擎联赛 / 对战时自动按 Elo 输出 cp 分数 (即使 ScoreType 设为 WinRate),
    // 其他情况仍按用户的 ScoreType 设定输出。
    if (scoreTypeMode == ScoreTypeMode::WinRate && !WinPerf::is_engine_match())
    {
        double e1 = std::clamp((a - double(v)) / b, -500.0, 500.0);
        double e2 = std::clamp((a + double(v)) / b, -500.0, 500.0);
        double w  = 1000.0 / (1.0 + std::exp(e1));
        double l  = 1000.0 / (1.0 + std::exp(e2));
        double p  = (w + (1000.0 - w - l) / 2.0) / 1000.0;  // 0.0 ~ 1.0

        int pct = std::clamp(static_cast<int>(std::round(p * 100.0)), 0, 100);
		
        // 大多数 GUI 在黑方走子时会把 cp 取负, 以便一律按红方视角显示。
        // 这里对黑方预先取负, GUI 再取负之后, 显示出来的仍然是走子方胜率
        // 及上面的正负约定。(假设 GUI 以红方在下方、按走子方取负。)
        // return pos.side_to_move() == WHITE ? pct : -pct;
		return pct;
    }

    // Original
    return int(std::round(100.0 * int(v) / a));
}

int UCIEngine::to_cp_normalized(Value v, const Position& pos) {
    auto [a, b] = win_rate_params(pos);
    return int(std::round(100.0 * int(v) / a));
}

std::string UCIEngine::wdl(Value v, const Position& pos) {
    std::stringstream ss;

    int wdl_w = win_rate_model(v, pos);
    int wdl_l = win_rate_model(-v, pos);
    int wdl_d = 1000 - wdl_w - wdl_l;
    ss << wdl_w << " " << wdl_d << " " << wdl_l;

    return ss.str();
}

std::string UCIEngine::square(Square s) {
    return std::string{char('a' + file_of(s)), char('0' + rank_of(s))};
}

std::string UCIEngine::move(Move m) {
    if (m == Move::none())
        return "(none)";

    if (m == Move::null())
        return "0000";

    Square from = m.from_sq();
    Square to   = m.to_sq();

    std::string move = square(from) + square(to);

    return move;
}


std::string UCIEngine::to_lower(std::string str) {
    std::transform(str.begin(), str.end(), str.begin(),
                   [](unsigned char c) { return std::tolower(c); });

    return str;
}

Move UCIEngine::to_move(const Position& pos, std::string str) {
    for (const auto& m : MoveList<ALL>(pos))
        if (str == move(m))
            return m;

    return Move::none();
}

void UCIEngine::on_update_no_moves(const Engine::InfoShort& info) {
    sync_cout << "info depth " << info.depth << " score " << format_score(info.score) << sync_endl;
}

void UCIEngine::on_update_full(const Engine::InfoFull& info, bool showWDL) {
    std::stringstream ss;

    ss << "info";
    ss << " depth " << info.depth                 //
       << " seldepth " << info.selDepth           //
       << " multipv " << info.multiPV             //
       << " score " << format_score(info.score);  //

    if (!info.bound.empty())
        ss << " " << info.bound;

    if (showWDL)
        ss << " wdl " << info.wdl;

    ss << " nodes " << info.nodes        //
       << " nps " << info.nps            //
       << " hashfull " << info.hashfull  //
       << " tbhits " << info.tbHits      //
       << " time " << info.timeMs        //
       << " pv " << info.pv;             //

    sync_cout << ss.str() << sync_endl;
}

void UCIEngine::on_iter(const Engine::InfoIter& info) {
    std::stringstream ss;

    ss << "info";
    ss << " depth " << info.depth                     //
       << " currmove " << info.currmove               //
       << " currmovenumber " << info.currmovenumber;  //

    sync_cout << ss.str() << sync_endl;
}

void UCIEngine::on_bestmove(std::string_view bestmove, std::string_view ponder) {
    sync_cout << "bestmove " << bestmove;
    if (!ponder.empty())
        std::cout << " ponder " << ponder;
    std::cout << sync_endl;
}

void UCIEngine::terminate_on_critical_error(const std::string& message) {
    sync_cout << "info string CRITICAL ERROR: Command `" << currentCmd
              << "` failed. Reason: " << message << '\n'
              << sync_endl;
    std::exit(1);
}

}  // namespace Stockfish
