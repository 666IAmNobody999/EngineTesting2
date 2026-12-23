/*
  One-Machine-One-Code (一机一码) Hardware Fingerprint Authorization System
  For 幻神引擎 (v5 全内联 + 零明文字串隐形防逆向版)
*/

#ifndef HWID_LOCK_H_INCLUDED
#define HWID_LOCK_H_INCLUDED

#include <algorithm>
#include <array>
#include <atomic>
#include <cctype>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <sstream>
#include <string>

#include "license_format.h"
#include "license_guard.h"
#include "license_pubkey.h"

#if defined(_WIN32)
    #if !defined(NOMINMAX)
        #define NOMINMAX
    #endif
    #if !defined(WIN32_LEAN_AND_MEAN)
        #define WIN32_LEAN_AND_MEAN
    #endif
    #include <windows.h>
#else
    #include <limits.h>
    #include <sys/stat.h>
    #include <unistd.h>
#endif

namespace Stockfish {
namespace HWIDLock {

constexpr uint64_t HWID_SALT = 0x8F4A7C159E3779B9ULL;

constexpr bool pubkey_is_placeholder() {
    for (int i = 0; i < 32; ++i)
        if ((HuanShen::License::PUBKEY_PART_A[i] ^ HuanShen::License::PUBKEY_PART_B[i]) != 0)
            return false;
    return true;
}
static_assert(!pubkey_is_placeholder(),
              "license_pubkey.h is still the placeholder: run `hs_keygen genkey` first and "
              "copy the generated license_pubkey.h into src/");

HS_ALWAYS_INLINE void load_public_key(uint8_t pk[32]) {
    volatile const uint8_t* a = HuanShen::License::PUBKEY_PART_A;
    volatile const uint8_t* b = HuanShen::License::PUBKEY_PART_B;
    for (int i = 0; i < 32; ++i)
        pk[i] = uint8_t(a[i] ^ b[i]);
}

HS_ALWAYS_INLINE uint64_t mix64(uint64_t z) {
    z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ULL;
    z = (z ^ (z >> 27)) * 0x94D049BB133111EBULL;
    return z ^ (z >> 31);
}

inline std::string to_hex64(uint64_t val) {
    std::ostringstream oss;
    oss << std::uppercase << std::hex << std::setfill('0') << std::setw(16) << val;
    return oss.str();
}

inline std::string to_hex32(uint32_t val) {
    std::ostringstream oss;
    oss << std::uppercase << std::hex << std::setfill('0') << std::setw(8) << val;
    return oss.str();
}

inline std::string format_machine_code(uint64_t hwid) {
    std::string h = to_hex64(hwid);
    return h.substr(0, 4) + "-" + h.substr(4, 4) + "-" + h.substr(8, 4) + "-" + h.substr(12, 4);
}

inline std::string clean_hex_string(const std::string& input) {
    std::string out;
    out.reserve(input.size());
    for (unsigned char c : input)
    {
        if (std::isxdigit(c))
            out.push_back(static_cast<char>(std::toupper(c)));
    }
    return out;
}

HS_ALWAYS_INLINE uint64_t hash_string(const std::string& str) {
    uint64_t hash = 14695981039346656037ULL;
    for (unsigned char c : str)
    {
        hash ^= static_cast<uint64_t>(c);
        hash *= 1099511628211ULL;
    }
    return mix64(hash ^ HWID_SALT);
}

#if defined(_WIN32)
template<typename F>
inline F load_win_fn(const wchar_t* dll, const char* name) {
    HMODULE mod = GetModuleHandleW(dll);
    if (!mod)
        mod = LoadLibraryW(dll);
    F       fn   = nullptr;
    FARPROC proc = mod ? GetProcAddress(mod, name) : nullptr;
    if (proc)
        std::memcpy(&fn, &proc, sizeof(fn));
    return fn;
}

inline LSTATUS hs_reg_open_ex_a(HKEY hKey, LPCSTR lpSubKey, DWORD ulOptions, REGSAM samDesired, PHKEY phkResult) {
    using Fn = LSTATUS(WINAPI*)(HKEY, LPCSTR, DWORD, REGSAM, PHKEY);
    const std::wstring dll = HS_WSTR(L"advapi32.dll");
    auto               fn  = load_win_fn<Fn>(dll.c_str(), HS_STR("RegOpenKeyExA").c_str());
    return fn ? fn(hKey, lpSubKey, ulOptions, samDesired, phkResult) : ERROR_PROC_NOT_FOUND;
}

inline LSTATUS hs_reg_query_val_ex_a(HKEY hKey, LPCSTR lpValueName, LPDWORD lpReserved, LPDWORD lpType, LPBYTE lpData, LPDWORD lpcbData) {
    using Fn = LSTATUS(WINAPI*)(HKEY, LPCSTR, LPDWORD, LPDWORD, LPBYTE, LPDWORD);
    const std::wstring dll = HS_WSTR(L"advapi32.dll");
    auto               fn  = load_win_fn<Fn>(dll.c_str(), HS_STR("RegQueryValueExA").c_str());
    return fn ? fn(hKey, lpValueName, lpReserved, lpType, lpData, lpcbData) : ERROR_PROC_NOT_FOUND;
}

inline LSTATUS hs_reg_create_ex_a(HKEY hKey, LPCSTR lpSubKey, DWORD Reserved, LPSTR lpClass, DWORD dwOptions, REGSAM samDesired, LPSECURITY_ATTRIBUTES lpSecAttr, PHKEY phkResult, LPDWORD lpdwDisp) {
    using Fn = LSTATUS(WINAPI*)(HKEY, LPCSTR, DWORD, LPSTR, DWORD, REGSAM, LPSECURITY_ATTRIBUTES, PHKEY, LPDWORD);
    const std::wstring dll = HS_WSTR(L"advapi32.dll");
    auto               fn  = load_win_fn<Fn>(dll.c_str(), HS_STR("RegCreateKeyExA").c_str());
    return fn ? fn(hKey, lpSubKey, Reserved, lpClass, dwOptions, samDesired, lpSecAttr, phkResult, lpdwDisp)
              : ERROR_PROC_NOT_FOUND;
}

inline LSTATUS hs_reg_set_val_ex_a(HKEY hKey, LPCSTR lpValueName, DWORD Reserved, DWORD dwType, const BYTE* lpData, DWORD cbData) {
    using Fn = LSTATUS(WINAPI*)(HKEY, LPCSTR, DWORD, DWORD, const BYTE*, DWORD);
    const std::wstring dll = HS_WSTR(L"advapi32.dll");
    auto               fn  = load_win_fn<Fn>(dll.c_str(), HS_STR("RegSetValueExA").c_str());
    return fn ? fn(hKey, lpValueName, Reserved, dwType, lpData, cbData) : ERROR_PROC_NOT_FOUND;
}

inline LSTATUS hs_reg_close_key(HKEY hKey) {
    using Fn = LSTATUS(WINAPI*)(HKEY);
    const std::wstring dll = HS_WSTR(L"advapi32.dll");
    auto               fn  = load_win_fn<Fn>(dll.c_str(), HS_STR("RegCloseKey").c_str());
    return fn ? fn(hKey) : ERROR_PROC_NOT_FOUND;
}

inline BOOL hs_get_vol_info_a(LPCSTR lpRoot, LPSTR lpVolName, DWORD nVolNameSize, LPDWORD lpSerial, LPDWORD lpMaxComp, LPDWORD lpFlags, LPSTR lpFsName, DWORD nFsNameSize) {
    using Fn = BOOL(WINAPI*)(LPCSTR, LPSTR, DWORD, LPDWORD, LPDWORD, LPDWORD, LPSTR, DWORD);
    const std::wstring dll = HS_WSTR(L"kernel32.dll");
    auto               fn  = load_win_fn<Fn>(dll.c_str(), HS_STR("GetVolumeInformationA").c_str());
    return fn ? fn(lpRoot, lpVolName, nVolNameSize, lpSerial, lpMaxComp, lpFlags, lpFsName, nFsNameSize) : FALSE;
}
#endif

HS_ALWAYS_INLINE uint64_t get_machine_hwid() {
    std::string raw_info = HS_STR("HUANSHEN_HWID_V2_");

#if defined(_WIN32)
    HKEY hKey;
    if (hs_reg_open_ex_a(HKEY_LOCAL_MACHINE, HS_STR("SOFTWARE\\Microsoft\\Cryptography").c_str(), 0,
                         KEY_READ | KEY_WOW64_64KEY, &hKey)
        == ERROR_SUCCESS)
    {
        char  buf[256] = {0};
        DWORD bufSize  = sizeof(buf);
        if (hs_reg_query_val_ex_a(hKey, HS_STR("MachineGuid").c_str(), nullptr, nullptr,
                                  reinterpret_cast<LPBYTE>(buf), &bufSize)
            == ERROR_SUCCESS)
        {
            raw_info += buf;
        }
        hs_reg_close_key(hKey);
    }

    DWORD serialNum = 0;
    if (hs_get_vol_info_a(HS_STR("C:\\").c_str(), nullptr, 0, &serialNum, nullptr, nullptr,
                          nullptr, 0))
    {
        raw_info += "_" + std::to_string(serialNum);
    }

    SYSTEM_INFO sysInfo;
    GetSystemInfo(&sysInfo);
    raw_info += "_" + std::to_string(sysInfo.dwProcessorType) + "_"
              + std::to_string(sysInfo.wProcessorLevel) + "_"
              + std::to_string(sysInfo.wProcessorRevision);
#else
    std::ifstream mid(HS_STR("/etc/machine-id"));
    std::string   id;
    if (mid >> id && !id.empty())
        raw_info += id;
    else
    {
        std::ifstream cpuinfo(HS_STR("/proc/cpuinfo"));
        std::string   line;
        while (std::getline(cpuinfo, line))
        {
            if (line.find(HS_STR("Serial")) != std::string::npos
                || line.find(HS_STR("Hardware")) != std::string::npos
                || line.find(HS_STR("model name")) != std::string::npos)
            {
                raw_info += line;
            }
        }
        char hostname[256] = {0};
        if (gethostname(hostname, sizeof(hostname)) == 0)
            raw_info += hostname;
    }
#endif

    return hash_string(raw_info);
}

inline std::string get_machine_code_str() {
    return format_machine_code(get_machine_hwid());
}

HS_ALWAYS_INLINE uint32_t get_current_yyyymmdd() {
    std::time_t t = std::time(nullptr);
    std::tm     tm_buf{};
#if defined(_WIN32)
    localtime_s(&tm_buf, &t);
#else
    localtime_r(&t, &tm_buf);
#endif
    uint32_t year  = static_cast<uint32_t>(tm_buf.tm_year + 1900);
    uint32_t month = static_cast<uint32_t>(tm_buf.tm_mon + 1);
    uint32_t day   = static_cast<uint32_t>(tm_buf.tm_mday);
    return year * 10000U + month * 100U + day;
}

inline std::filesystem::path get_exe_dir() {
#if defined(_WIN32)
    wchar_t path[MAX_PATH] = {0};
    DWORD   len            = GetModuleFileNameW(nullptr, path, MAX_PATH);
    if (len > 0)
        return std::filesystem::path(path).parent_path();
#else
    char    path[PATH_MAX] = {0};
    ssize_t count          = readlink("/proc/self/exe", path, PATH_MAX);
    if (count > 0)
        return std::filesystem::path(std::string(path, static_cast<size_t>(count))).parent_path();
#endif
    return std::filesystem::current_path();
}

inline std::string load_saved_license() {
    const std::string     lic_filename = HS_STR("license.key");
    std::filesystem::path key_file     = get_exe_dir() / lic_filename;
    {
        std::ifstream in(key_file);
        if (in.is_open())
        {
            std::string line;
            if (std::getline(in, line) && !clean_hex_string(line).empty())
            {
                while (!line.empty() && (line.back() == '\r' || line.back() == ' '))
                    line.pop_back();
                return line;
            }
        }
    }

    {
        std::ifstream in(lic_filename);
        if (in.is_open())
        {
            std::string line;
            if (std::getline(in, line) && !clean_hex_string(line).empty())
            {
                while (!line.empty() && (line.back() == '\r' || line.back() == ' '))
                    line.pop_back();
                return line;
            }
        }
    }

#if defined(_WIN32)
    HKEY              hKey;
    const std::string subkey = HS_STR("Software\\HuanShenEngine\\Auth");
    if (hs_reg_open_ex_a(HKEY_CURRENT_USER, subkey.c_str(), 0, KEY_READ, &hKey) == ERROR_SUCCESS)
    {
        char  buf[512] = {0};
        DWORD size     = sizeof(buf) - 1;
        if (hs_reg_query_val_ex_a(hKey, HS_STR("LicenseKey").c_str(), nullptr, nullptr,
                                  reinterpret_cast<LPBYTE>(buf), &size)
            == ERROR_SUCCESS)
        {
            hs_reg_close_key(hKey);
            return std::string(buf);
        }
        hs_reg_close_key(hKey);
    }
#endif

    return "";
}

inline void save_license_key(const std::string& key_str) {
    if (key_str.empty())
        return;

    std::filesystem::path key_file = get_exe_dir() / HS_STR("license.key");
    std::ofstream         out(key_file, std::ios::trunc);
    if (out.is_open())
    {
        out << key_str << "\n";
        out.close();
    }

#if defined(_WIN32)
    HKEY              hKey;
    const std::string subkey = HS_STR("Software\\HuanShenEngine\\Auth");
    if (hs_reg_create_ex_a(HKEY_CURRENT_USER, subkey.c_str(), 0, nullptr, 0, KEY_WRITE, nullptr, &hKey,
                           nullptr)
        == ERROR_SUCCESS)
    {
        hs_reg_set_val_ex_a(hKey, HS_STR("LicenseKey").c_str(), 0, REG_SZ,
                            reinterpret_cast<const BYTE*>(key_str.c_str()),
                            static_cast<DWORD>(key_str.size() + 1));
        hs_reg_close_key(hKey);
    }
#endif
}

inline void write_machine_code_file() {
    std::string           mcode    = get_machine_code_str();
    std::filesystem::path txt_file = get_exe_dir() / HS_STR("machine_code.txt");
    std::ofstream         out(txt_file, std::ios::binary | std::ios::trunc);
    if (out.is_open())
    {
        const unsigned char bom[] = {0xEF, 0xBB, 0xBF};
        out.write(reinterpret_cast<const char*>(bom), sizeof(bom));
        out << HS_STR("========================================\r\n")
            << HS_STR("  幻神引擎 (一机一码授权系统)\r\n")
            << HS_STR("========================================\r\n")
            << HS_STR("您的专属机器码 (Machine Code):\r\n\r\n    ") << mcode << "\r\n\r\n"
            << HS_STR("请将上方机器码複製发给作者以获取授权码 (License Key)。\r\n")
            << HS_STR("获取授权码后，您可以：\r\n")
            << HS_STR("1. 在象棋介面 (GUI) 引擎参数的 [License Key] 栏位填入授权码；或\r\n")
            << HS_STR("2. 将授权码存入与引擎同目录下的 license.key 档案中。\r\n");
        out.close();
    }
}

#if defined(_WIN32)
inline bool copy_to_windows_clipboard(const std::string& text) {
    using OpenClipboardFn    = BOOL(WINAPI*)(HWND);
    using EmptyClipboardFn   = BOOL(WINAPI*)();
    using SetClipboardDataFn = HANDLE(WINAPI*)(UINT, HANDLE);
    using CloseClipboardFn   = BOOL(WINAPI*)();

    const std::wstring u32 = HS_WSTR(L"user32.dll");
    auto pOpenClipboard    = load_win_fn<OpenClipboardFn>(u32.c_str(), HS_STR("OpenClipboard").c_str());
    auto pEmptyClipboard   = load_win_fn<EmptyClipboardFn>(u32.c_str(), HS_STR("EmptyClipboard").c_str());
    auto pSetClipboardData = load_win_fn<SetClipboardDataFn>(u32.c_str(), HS_STR("SetClipboardData").c_str());
    auto pCloseClipboard   = load_win_fn<CloseClipboardFn>(u32.c_str(), HS_STR("CloseClipboard").c_str());

    if (!pOpenClipboard || !pEmptyClipboard || !pSetClipboardData || !pCloseClipboard)
        return false;

    if (!pOpenClipboard(nullptr))
        return false;

    pEmptyClipboard();
    HGLOBAL hMem = GlobalAlloc(GMEM_MOVEABLE, text.size() + 1);
    if (!hMem)
    {
        pCloseClipboard();
        return false;
    }

    void* ptr = GlobalLock(hMem);
    if (ptr)
    {
        std::memcpy(ptr, text.c_str(), text.size() + 1);
        GlobalUnlock(hMem);
    }

    constexpr UINT kCF_TEXT = 1;
    if (!pSetClipboardData(kCF_TEXT, hMem))
    {
        GlobalFree(hMem);
        pCloseClipboard();
        return false;
    }

    pCloseClipboard();
    return true;
}

HS_NOINLINE inline void show_unauthorized_popup() {
    static bool popup_shown = false;
    if (popup_shown)
        return;
    popup_shown = true;

    std::string mcode  = get_machine_code_str();
    bool        copied = copy_to_windows_clipboard(mcode);

    using MessageBoxWFn    = int(WINAPI*)(HWND, LPCWSTR, LPCWSTR, UINT);
    const std::wstring u32 = HS_WSTR(L"user32.dll");
    auto pMessageBoxW      = load_win_fn<MessageBoxWFn>(u32.c_str(), HS_STR("MessageBoxW").c_str());
    if (!pMessageBoxW)
        return;

    std::wstring wcode(mcode.begin(), mcode.end());

    std::wstring title = HS_WSTR(L"幻神引擎 - 一机一码授权提示");
    std::wstring body  = HS_WSTR(L"【幻神引擎尚未授权，或授权码无效 / 已过期】\n\n")
                       + HS_WSTR(L"您的本机专属机器码 (Machine Code)：\n👉  ") + wcode + L"\n\n";

    if (copied)
    {
        body += HS_WSTR(L"✅ 系统已自动将您的机器码複製到剪贴簿！\n"
                        L"您现在可以直接在微信 / QQ 按 Ctrl+V 贴上并发送给作者。\n\n");
    }
    else
    {
        body += HS_WSTR(L"（点击「确定」后可再次複製机器码，或打开同目录下的 machine_code.txt 查看）\n\n");
    }

    body += HS_WSTR(L"【激活方式】\n"
                    L"1. 将作者提供的 license.key 放入引擎同资料夹；或\n"
                    L"2. 在象棋介面 (GUI) 引擎参数的 [License Key] 栏位贴上授权码。");

    constexpr UINT flags = 0x00000000U | 0x00000040U | 0x00010000U | 0x00040000U;
    pMessageBoxW(nullptr, body.c_str(), title.c_str(), flags);

    copy_to_windows_clipboard(mcode);
}
#else
inline void show_unauthorized_popup() {}
#endif

HS_ALWAYS_INLINE int64_t yyyymmdd_to_days(uint32_t d) {
    int64_t y  = int64_t(d / 10000);
    int64_t m  = int64_t((d / 100) % 100);
    int64_t dd = int64_t(d % 100);
    y -= (m <= 2) ? 1 : 0;
    const int64_t era = (y >= 0 ? y : y - 399) / 400;
    const int64_t yoe = y - era * 400;
    const int64_t doy = (153 * (m + (m > 2 ? -3 : 9)) + 2) / 5 + dd - 1;
    const int64_t doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    return era * 146097 + doe - 719468;
}

HS_ALWAYS_INLINE uint32_t seen_mask(uint64_t hwid) {
    return uint32_t(mix64(hwid ^ 0xC3A5C85C97CB3127ULL));
}

HS_ALWAYS_INLINE uint32_t load_last_seen_date(uint64_t hwid) {
    uint32_t stored[2] = {0, 0};
    bool     found     = false;
#if defined(_WIN32)
    HKEY hKey;
    if (hs_reg_open_ex_a(HKEY_CURRENT_USER, HS_STR("Software\\HuanShenEngine\\Auth").c_str(), 0,
                         KEY_READ, &hKey)
        == ERROR_SUCCESS)
    {
        DWORD size = sizeof(stored);
        found      = hs_reg_query_val_ex_a(hKey, HS_STR("Seen").c_str(), nullptr, nullptr,
                                           reinterpret_cast<LPBYTE>(stored), &size)
                    == ERROR_SUCCESS
                && size == sizeof(stored);
        hs_reg_close_key(hKey);
    }
#else
    std::ifstream in(get_exe_dir() / HS_STR(".hs_seen"), std::ios::binary);
    found = bool(in.read(reinterpret_cast<char*>(stored), sizeof(stored)));
#endif
    if (!found)
        return 0;
    const uint32_t date = stored[0] ^ seen_mask(hwid);
    if (stored[1] != uint32_t(mix64(uint64_t(date) ^ hwid)))
        return 0;
    return date;
}

HS_ALWAYS_INLINE void store_last_seen_date(uint64_t hwid, uint32_t date) {
    uint32_t stored[2] = {date ^ seen_mask(hwid), uint32_t(mix64(uint64_t(date) ^ hwid))};
#if defined(_WIN32)
    HKEY hKey;
    if (hs_reg_create_ex_a(HKEY_CURRENT_USER, HS_STR("Software\\HuanShenEngine\\Auth").c_str(), 0,
                           nullptr, 0, KEY_WRITE, nullptr, &hKey, nullptr)
        == ERROR_SUCCESS)
    {
        hs_reg_set_val_ex_a(hKey, HS_STR("Seen").c_str(), 0, REG_BINARY,
                            reinterpret_cast<const BYTE*>(stored), sizeof(stored));
        hs_reg_close_key(hKey);
    }
#else
    std::ofstream out(get_exe_dir() / HS_STR(".hs_seen"), std::ios::binary | std::ios::trunc);
    out.write(reinterpret_cast<const char*>(stored), sizeof(stored));
#endif
}

// v15: 每进程随机遮罩会话票据槽 (由 LicenseGuard::grant() 签发, 不传入 vm_challenge() 参数;
// 彻底消灭调用端仅依赖 (nonce, ch) 的静态期望公式泄露)
struct TicketHolder {
    std::atomic<std::uint64_t> mask{0};
    std::atomic<std::uint64_t> enc{0};
};

inline TicketHolder& ticket_holder() {
    static TicketHolder h;
    return h;
}

HS_ALWAYS_INLINE void set_session_ticket(std::uint64_t t) {
    const std::uint64_t m =
      mix64(reinterpret_cast<std::uintptr_t>(&ticket_holder()) ^ 0xA3C5'9AC3'B1E4'7D29ULL ^ t)
      | 1ULL;
    auto& h = ticket_holder();
    h.mask.store(m, std::memory_order_relaxed);
    h.enc.store(t ^ m, std::memory_order_release);
}

HS_ALWAYS_INLINE std::uint64_t session_ticket() {
    auto&               h = ticket_holder();
    const std::uint64_t e = h.enc.load(std::memory_order_acquire);
    const std::uint64_t m = h.mask.load(std::memory_order_relaxed);
    return (m == 0) ? 0ULL : (e ^ m);
}

// 强制内联 + 花指令 + 全字串混淆: 二进制中不再存在独立的 verify_license_key 函数入口与明文错误提示
HS_ALWAYS_INLINE bool verify_license_key(const std::string& raw_key,
                                         std::string*       status_msg = nullptr) {
    using namespace HuanShen;
    HS_ANTI_DISASM();

    auto fail = [&](const std::string& why) {
        if (status_msg)
            *status_msg = why + HS_STR(" 本机机器码: ") + get_machine_code_str();
        return false;
    };

    std::array<uint8_t, License::BLOB_BYTES> blob{};
    if (!License::decode_key(raw_key, blob))
    {
        if (clean_hex_string(raw_key).size() == 24)
            return fail(HS_STR("旧版授权码已停用, 请向作者索取新版授权码, 机器码不变!"));
        return fail(HS_STR("授权码格式错误!"));
    }

    // v15: 反调试/反 Frida/反 Inline Hook/反 .text 篡改已全数强内联至 LicenseGuard::grant 混淆核心
    uint8_t pk[32];
    load_public_key(pk);

    HS_ANTI_DISASM();
    License::Info info;
    std::uint64_t crypto_proof = 0x93A7'1C5D'4E82'6B0FULL;
    if (!License::verify_blob(blob, pk, info, &crypto_proof))
        return fail(HS_STR("授权码无效 (签名验证失败)!"));

    const uint64_t    hwid      = get_machine_hwid();
    volatile uint64_t hwid_diff = (info.hwid ^ hwid);
    if (hwid_diff != 0)
        return fail(HS_STR("此授权码不是本机专用!"));

    volatile uint64_t time_proof = 0;
    if (info.expire != License::PERMANENT)
    {
        const uint32_t today     = get_current_yyyymmdd();
        const int64_t  todayDays = yyyymmdd_to_days(today);

        if (todayDays + 2 < yyyymmdd_to_days(info.issue))
        {
            time_proof = time_proof | (uint64_t(today ^ info.issue) | 1ULL);
            return fail(HS_STR("系统日期早于授权签发日期, 请校正系统时间!"));
        }

        const uint32_t seen = load_last_seen_date(hwid);
        if (seen && todayDays + 2 < yyyymmdd_to_days(seen))
        {
            time_proof = time_proof | (uint64_t(today ^ seen) | 2ULL);
            return fail(HS_STR("检测到系统时间被回调, 请校正系统时间!"));
        }
        if (today > seen)
            store_last_seen_date(hwid, today);

        if (today > info.expire)
        {
            time_proof = time_proof | (uint64_t(today ^ info.expire) | 4ULL);
            return fail(HS_STR("授权已过期 (到期日: ") + std::to_string(info.expire) + ")!");
        }

        // 即使日期分支被强行跳过, 仍将到期/回拨差值直接混入虚拟机零证明
        if (today > info.expire)
            time_proof = time_proof | (uint64_t(today ^ info.expire) | 8ULL);
        if (seen && todayDays + 2 < yyyymmdd_to_days(seen))
            time_proof = time_proof | (uint64_t(today ^ seen) | 16ULL);

        if (status_msg)
            *status_msg = HS_STR("已授权 (有效至: ") + std::to_string(info.expire)
                        + HS_STR(", 序号: ") + std::to_string(info.serial) + ")";
    }
    else if (status_msg)
        *status_msg = HS_STR("已授权 (永久绑定本机, 序号: ") + std::to_string(info.serial) + ")";

    // 将 Ed25519 差值、日期/回拨差值与 HWID 差值一并传入暗桩守卫并领取每进程随机票据
    volatile uint64_t   sig_part = License::get_u64(blob.data() + License::PAYLOAD_BYTES);
    const std::uint64_t tk =
      LicenseGuard::grant(mix64(hwid ^ sig_part), crypto_proof ^ time_proof, hwid_diff);
    set_session_ticket(tk);
    return tk != 0;
}

#if defined(HS_PGO_PROFILE_MAKE)
inline bool& pgo_bench_active() {
    static bool active = false;
    return active;
}
#endif

HS_ALWAYS_INLINE uint64_t hash_license_key_str(const std::string& key) {
    uint64_t h = 0xCBF29CE484222325ULL ^ uint64_t(key.size());
    for (unsigned char c : key)
    {
        h ^= uint64_t(c);
        h *= 0x100000001B3ULL;
    }
    return mix64(h);
}

HS_ALWAYS_INLINE bool verify_cached(const std::string& key, std::string* msg) {
    const uint32_t today = get_current_yyyymmdd();
    const uint64_t kh    = hash_license_key_str(key);

    // v15: 动态挑战 + 会话票据双通道校验 (调用端不再暴露静态期望公式):
    // 票据仅由 grant() 在真实通过 Ed25519/HWID/.text 自检后随机签发, 且不传入 vm_challenge()
    const uint64_t stack_salt = reinterpret_cast<std::uintptr_t>(&today);
    const uint64_t dyn_cache  = HuanShen::LicenseGuard::vm_runtime_nonce(
      0x4E81'C3B9'2A75'6D0FULL, kh ^ stack_salt, std::uint64_t(today));
    const uint64_t dyn_gate = HuanShen::LicenseGuard::vm_runtime_nonce(
      0xA63F'19D4'8C52'E07BULL, dyn_cache ^ kh, stack_salt);
    const uint64_t cur_tk = session_ticket();
    if (cur_tk != 0
        && HuanShen::LicenseGuard::vm_verify_cache(dyn_cache, kh, today, msg)
             == HuanShen::LicenseGuard::vm_bind_expected(cur_tk, dyn_cache, 4)
        && HuanShen::LicenseGuard::vm_challenge(dyn_gate, 1)
             == HuanShen::LicenseGuard::vm_bind_expected(cur_tk, dyn_gate, 1))
    {
        return true;
    }

    std::string    m;
    const bool     ok     = verify_license_key(key, &m);
    const uint64_t new_tk = session_ticket();
    const uint64_t c1     = HuanShen::LicenseGuard::vm_runtime_nonce(
      0x91B4'2E73'F05A'8C1DULL, kh, std::uint64_t(today) ^ stack_salt);
    const uint64_t c2 = HuanShen::LicenseGuard::vm_runtime_nonce(
      0x3D6F'82C1'A94E'57B3ULL, c1 ^ stack_salt, kh);
    const uint64_t c3 = HuanShen::LicenseGuard::vm_runtime_nonce(
      0xE728'5B94'1C63'D0A9ULL, c2 ^ kh, std::uint64_t(today));
    const uint64_t r1   = HuanShen::LicenseGuard::vm_challenge(c1, 1);
    const uint64_t r2   = HuanShen::LicenseGuard::vm_challenge(c2, 2);
    const uint64_t r3   = HuanShen::LicenseGuard::vm_challenge(c3, 3);
    const uint64_t diff =
      (r1 ^ HuanShen::LicenseGuard::vm_bind_expected(new_tk, c1, 1))
      | (r2 ^ HuanShen::LicenseGuard::vm_bind_expected(new_tk, c2, 2))
      | (r3 ^ HuanShen::LicenseGuard::vm_bind_expected(new_tk, c3, 3));
    if (ok && new_tk != 0 && diff == 0)
    {
        HuanShen::LicenseGuard::vm_store_cache(kh, today, m);
        if (msg)
            *msg = m;
        return true;
    }
    if (msg)
        *msg = m;
    return false;
}

HS_ALWAYS_INLINE bool is_authorized(const std::string& option_key  = "",
                                    std::string*       msg         = nullptr,
                                    bool               allow_popup = false) {
#if defined(HS_PGO_PROFILE_MAKE)
    if (pgo_bench_active())
    {
        set_session_ticket(HuanShen::LicenseGuard::grant(0x5047'4F42'454E'4348ULL, 0, 0));
        return true;
    }
#endif

    if (!option_key.empty() && option_key != HS_STR("<empty>"))
    {
        if (verify_cached(option_key, msg))
        {
            if (option_key != load_saved_license())
                save_license_key(option_key);
            return true;
        }
    }

    std::string saved = load_saved_license();
    if (!saved.empty() && saved != option_key)
    {
        std::string saved_msg;
        if (verify_cached(saved, &saved_msg))
        {
            if (msg)
                *msg = saved_msg;
            return true;
        }
        if (msg && msg->empty())
            *msg = saved_msg;
    }

    set_session_ticket(0);
    HuanShen::LicenseGuard::revoke();
    write_machine_code_file();
    if (msg)
    {
        std::string reason = msg->empty() ? HS_STR("未授权!") : *msg;
        *msg = reason + HS_STR(" (机器码已自动複製到剪贴簿，并已生成 machine_code.txt)");
    }

    if (allow_popup)
        show_unauthorized_popup();

    return false;
}

}  // namespace HWIDLock
}  // namespace Stockfish

#endif  // HWID_LOCK_H_INCLUDED
