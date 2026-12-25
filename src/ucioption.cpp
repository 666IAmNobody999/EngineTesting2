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

#include "ucioption.h"

#include <algorithm>
#include <cassert>
#include <cctype>
#include <cerrno>
#include <cstdlib>
#include <iostream>
#include <sstream>
#include <utility>

#include "misc.h"

namespace Stockfish {

bool CaseInsensitiveLess::operator()(const std::string& s1, const std::string& s2) const {

    return std::lexicographical_compare(
      s1.begin(), s1.end(), s2.begin(), s2.end(),
      [](unsigned char c1, unsigned char c2) { return std::tolower(c1) < std::tolower(c2); });
}

void OptionsMap::add_info_listener(InfoListener&& message_func) { info = std::move(message_func); }

void OptionsMap::setoption(std::istringstream& is) {
    std::string token, name, value;

    is >> token;  // Consume the "name" token

    // Read the option name (can contain spaces)
    while (is >> token && token != "value")
        name += (name.empty() ? "" : " ") + token;

    // Read the option value (can contain spaces, which are significant in paths)
    std::getline(is >> std::ws, value);
    value.erase(value.find_last_not_of(" \t\r") + 1);

    if (options_map.count(name))
        options_map[name] = value;
    else
        sync_cout << "No such option: " << name << sync_endl;
}

const Option& OptionsMap::operator[](const std::string& name) const {
    auto it = options_map.find(name);
    assert(it != options_map.end());
    return it->second;
}

// Inits options and assigns idx in the correct printing order
void OptionsMap::add(const std::string& name, const Option& option) {
    if (!options_map.count(name))
    {
        static usize insert_order = 0;

        options_map[name] = option;

        options_map[name].parent = this;
        options_map[name].idx    = insert_order++;
    }
    else
    {
        std::cerr << "Option \"" << name << "\" was already added!" << std::endl;
        std::exit(EXIT_FAILURE);
    }
}


usize OptionsMap::count(const std::string& name) const { return options_map.count(name); }

Option::Option(const char* v, OnChange f) :
    type("string"),
    on_change(std::move(f)) {
    defaultValue = currentValue = v;
}

Option::Option(bool v, OnChange f) :
    type("check"),
    on_change(std::move(f)) {
    defaultValue = currentValue = (v ? "true" : "false");
}

Option::Option(OnChange f) :
    type("button"),
    on_change(std::move(f)) {}

Option::Option(int v, int minv, int maxv, OnChange f) :
    type("spin"),
    min(minv),
    max(maxv),
    on_change(std::move(f)) {
    defaultValue = currentValue = std::to_string(v);
}

Option::Option(const char* v, const char* cur, OnChange f) :
    type("combo"),
    on_change(std::move(f)) {
    defaultValue = v;
    currentValue = cur;
}

Option::operator int() const {
    assert(type == "check" || type == "spin");
    return (type == "spin" ? std::stoi(currentValue) : currentValue == "true");
}

Option::operator std::string() const {
    assert(type == "string");
    return currentValue;
}

bool Option::operator==(const char* s) const {
    assert(type == "combo");
    return !CaseInsensitiveLess()(currentValue, s) && !CaseInsensitiveLess()(s, currentValue);
}

bool Option::operator!=(const char* s) const { return !(*this == s); }

static bool value_in_range(const std::string& v, int min, int max) {
    if (v.empty())
        return false;
    errno                  = 0;
    char*           end    = nullptr;
    const long long result = std::strtoll(v.c_str(), &end, 10);
    if (errno == ERANGE || *end != '\0')
        return false;
    return result >= min && result <= max;
}

// Updates currentValue and triggers on_change() action. It's up to
// the GUI to check for option's limits, but we could receive the new value
// from the user by console window, so let's check the bounds anyway.
Option& Option::operator=(const std::string& v) {

    assert(!type.empty());

    // check: accept true/false (any case), 1/0, on/off, yes/no from various UCI/UCCI GUIs
    if (type == "check")
    {
        std::string lower = v;
        for (char& c : lower)
            c = char(std::tolower(static_cast<unsigned char>(c)));
        if (lower == "1" || lower == "on" || lower == "yes")
            return *this = std::string("true");
        if (lower == "0" || lower == "off" || lower == "no")
            return *this = std::string("false");
        if (lower != v && (lower == "true" || lower == "false"))
            return *this = lower;
    }

    if ((type != "button" && type != "string" && v.empty())
        || (type == "check" && v != "true" && v != "false")
        || (type == "spin" && !value_in_range(v, min, max)))
        return *this;

    if (type == "combo")
    {
        // [防重复token] 过滤掉 defaultValue 中重复的 token 再加入 comboMap,
        // 防止 "ScoreType" 的 defaultValue 如 "Elo var Elo var PawnValueNormalized var Raw"
        // 或 "Repetition Rule"/"Draw Rule" 的第一个默认token与后文枚举重复时,
        // 在 OptionsMap::add 中触发重复断言而 std::exit(EXIT_FAILURE)。
        OptionsMap         comboMap;  // To have case insensitive compare
        std::string        token;
        std::istringstream ss(defaultValue);
        while (ss >> token)
            if (token != "var" && !comboMap.count(token))
                comboMap.add(token, Option());
        if (!comboMap.count(v) || v == "var")
            return *this;
    }

    if (type == "string")
        currentValue = v == "<empty>" ? "" : v;
    else if (type != "button")
        currentValue = v;

    if (on_change)
    {
        const auto ret = on_change(*this);

        if (ret && parent != nullptr && parent->info != nullptr)
            parent->info(ret);
    }

    return *this;
}

// UCCI 选项格式: option <name> type <type> [min <x>] [max <y>] [var <v>...] [default <d>]
// UCCI 选项名不能含空格, 这里用 '_' 代替; setoption 时会自动换回空格。
// 常用选项改用 UCCI 标准名: Hash -> hashsize, Threads -> threads, Ponder -> ponder。
std::string OptionsMap::to_ucci_string() const {
    std::ostringstream os;
    os << "option usemillisec type check default false";
    os << "\noption newgame type button";

    for (usize idx = 0; idx < options_map.size(); ++idx)
        for (const auto& it : options_map)
            if (it.second.idx == idx)
            {
                const Option& o    = it.second;
                std::string   name = it.first;
                if (name == "Hash")
                    name = "hashsize";
                else if (name == "Threads")
                    name = "threads";
                else if (name == "Ponder")
                    name = "ponder";
                std::replace(name.begin(), name.end(), ' ', '_');

                os << "\noption " << name << " type " << o.type;

                if (o.type == "spin")
                    os << " min " << o.min << " max " << o.max << " default "
                       << stoi(o.defaultValue);
                else if (o.type == "check")
                    os << " default " << o.defaultValue;
                else if (o.type == "string")
                    os << " default " << (o.defaultValue.empty() ? "<empty>" : o.defaultValue);
                else if (o.type == "combo")
                {
                    std::istringstream ss(o.defaultValue);
                    std::string        token, first;
                    ss >> first;  // first token is the default value
                    while (ss >> token)
                        if (token != "var")
                            os << " var " << token;
                    os << " default " << o.currentValue;
                }
                break;
            }

    return os.str();
}

std::ostream& operator<<(std::ostream& os, const OptionsMap& om) {
    for (usize idx = 0; idx < om.options_map.size(); ++idx)
        for (const auto& it : om.options_map)
            if (it.second.idx == idx)
            {
                const Option& o = it.second;
                os << "\noption name " << it.first << " type " << o.type;

                if (o.type == "check" || o.type == "combo")
                    os << " default " << o.defaultValue;

                else if (o.type == "string")
                {
                    std::string defaultValue = o.defaultValue.empty() ? "<empty>" : o.defaultValue;
                    os << " default " << defaultValue;
                }

                else if (o.type == "spin")
                    os << " default " << stoi(o.defaultValue) << " min " << o.min << " max "
                       << o.max;

                break;
            }

    return os;
}
}
