/*
  幻神引擎 执行期 .text 自完整性校验 + 字节码虚拟机 (LicenseVM) + 反 Frida / 反 Hook + 内嵌 NNUE 解密

  独立编译单元, 避免 <windows.h> 污染搜索引擎核心头文件。
*/

#include "license_guard.h"

#include <algorithm>
#include <atomic>
#include <cctype>
#include <chrono>
#include <cstring>
#include <mutex>
#include <random>

#if defined(_WIN32)
    #ifndef WIN32_LEAN_AND_MEAN
        #define WIN32_LEAN_AND_MEAN
    #endif
    #ifndef NOMINMAX
        #define NOMINMAX
    #endif
    #include <windows.h>
    #include <tlhelp32.h>
#elif defined(__linux__)
    #include <elf.h>
    #include <fstream>
    #include <link.h>
#endif

namespace HuanShen::LicenseGuard {

namespace {

constexpr std::uint64_t SEAL_MAGIC_0   = 0x4853'5345'414C'5637ULL;
constexpr std::uint64_t SEAL_MAGIC_1   = 0x9F1C'3E7A'5B2D'8041ULL;
constexpr std::uint64_t HS_SEALED_FLAG = 0x5345'414C'4F4B'2121ULL;
constexpr std::uint64_t SEAL_HASH_OBF  = 0xA5C3'91E7'4B28'D60FULL;

// 位于 .data 段的二进制封印块 (由 tools/hs_seal.cpp 在链接后填充)
// volatile + used 防止 LTO 常量折叠或裁剪
#if defined(__GNUC__) || defined(__clang__)
__attribute__((used))
#endif
volatile SealBlock g_seal_block = {
  SEAL_MAGIC_0,
  SEAL_MAGIC_1,
  0ULL,  // sealed_flag (0 = 未封印 / PGO 训练态)
  0ULL,  // expected_text_hash
  0ULL,  // text_size
  {0ULL, 0ULL, 0ULL, 0ULL},
  0ULL,  // net_encrypted
  0ULL,  // net_size
  0ULL   // net_plain_hash
};

HS_ALWAYS_INLINE std::uint64_t read_seal_u64(const volatile std::uint64_t* p) {
#if defined(__GNUC__) || defined(__clang__)
    __asm__ __volatile__("" : "+r"(p) : : "memory");
#endif
    return *p;
}

HS_ALWAYS_INLINE std::uint64_t splitmix64(std::uint64_t z) {
    z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ULL;
    z = (z ^ (z >> 27)) * 0x94D049BB133111EBULL;
    return z ^ (z >> 31);
}

HS_ALWAYS_INLINE std::uint64_t seal_key_mask(std::uint64_t h_text, std::size_t idx) {
    constexpr std::uint64_t SALT[4] = {
      0xC3A5C85C97CB3127ULL, 0xB492B66FBE98F273ULL,
      0x9AE16A3B2F90404FULL, 0xD6E8FEB86659FD93ULL
    };
    return splitmix64(h_text ^ SALT[idx & 3] ^ (std::uint64_t(idx + 1) * 0x9E3779B97F4A7C15ULL));
}

inline std::uint64_t hs_hash_chunk(std::uint64_t h, const std::uint8_t* data, std::size_t len) {
    constexpr std::uint64_t K1 = 0x9E3779B97F4A7C15ULL;
    constexpr std::uint64_t K2 = 0xBF58476D1CE4E5B9ULL;
    std::size_t i = 0;
    while (i + 8 <= len)
    {
        std::uint64_t w;
        std::memcpy(&w, data + i, 8);
        h ^= w * K1;
        h  = (h << 27) | (h >> 37);
        h  = h * K2 + 0x94D049BB133111EBULL;
        i += 8;
    }
    while (i < len)
    {
        h ^= std::uint64_t(data[i++]) * K1;
        h  = (h << 13) | (h >> 51);
        h  = h * K2 + 0x517CC1B727220A95ULL;
    }
    return h;
}

inline void hs_stream_xor(std::uint8_t* data, std::size_t len, const std::uint64_t key[4]) {
    std::size_t   i   = 0;
    std::uint64_t ctr = 0;
    while (i < len)
    {
        std::uint64_t ks = key[ctr & 3] ^ (ctr * 0x9E3779B97F4A7C15ULL);
        ks = (ks ^ (ks >> 30)) * 0xBF58476D1CE4E5B9ULL;
        ks ^= key[(ctr + 1) & 3];
        ks = (ks ^ (ks >> 27)) * 0x94D049BB133111EBULL;
        ks ^= (ks >> 31) ^ key[(ctr + 2) & 3];

        if (i + 8 <= len)
        {
            std::uint64_t block;
            std::memcpy(&block, data + i, 8);
            block ^= ks;
            std::memcpy(data + i, &block, 8);
            i += 8;
        }
        else
        {
            std::uint8_t ks_bytes[8];
            std::memcpy(ks_bytes, &ks, 8);
            for (std::size_t b = 0; i < len; ++b, ++i)
                data[i] ^= ks_bytes[b];
        }
        ++ctr;
    }
}

// ---------- 每进程随机 Nonce 与指针遮罩 (防止静态代码洞硬编码常量) ----------
struct ProcEntropy {
    std::uint64_t  nonce;
    std::uintptr_t ptr_mask;

    ProcEntropy() {
        std::random_device rd;
        const auto         now =
          std::uint64_t(std::chrono::high_resolution_clock::now().time_since_epoch().count());
        const auto stack_addr = reinterpret_cast<std::uintptr_t>(this);
        std::uint64_t r1      = (std::uint64_t(rd()) << 32) ^ std::uint64_t(rd());
        std::uint64_t r2      = (std::uint64_t(rd()) << 32) ^ std::uint64_t(rd());
        nonce    = splitmix64(r1 ^ now ^ std::uint64_t(stack_addr)) | 1ULL;
        ptr_mask = static_cast<std::uintptr_t>(
          splitmix64(r2 ^ (now * 0x9E3779B97F4A7C15ULL) ^ nonce));
    }
};

inline const ProcEntropy& proc_entropy() {
    static const ProcEntropy e;
    return e;
}

// ---------- 注册自身关键函式入口供反 Inline Hook / 反断点巡检 ----------
constexpr std::size_t MAX_PROBES = 16;
std::atomic<const void*> g_probes[MAX_PROBES]{};
std::atomic<std::size_t> g_probe_count{0};

HS_ALWAYS_INLINE std::uint64_t check_prologue_hook(const void* fn) {
    if (!fn)
        return 0;
    const auto* b = reinterpret_cast<const std::uint8_t*>(fn);
    // 正常编译出的非尾调用函式入口绝不会以 INT3 (0xCC), rel32 JMP (0xE9),
    // 或 Frida Interceptor x64 间接 JMP 跳板 (0xFF 0x25) 开头
    if (b[0] == 0xCCu)
        return 0x61C8'8646'0000'0001ULL;
    if (b[0] == 0xE9u)
        return 0x61C8'8646'0000'0002ULL;
    if (b[0] == 0xFFu && b[1] == 0x25u)
        return 0x61C8'8646'0000'0004ULL;
    return 0;
}

// ---------- 执行期 .text 杂凑计算 (与 tools/hs_seal.cpp 逐位一致) ----------
struct TextInfo {
    bool          ok   = false;
    std::uint64_t hash = 0;
};

TextInfo compute_live_text_hash() {
    TextInfo res;
#if defined(_WIN32)
    const auto* base = reinterpret_cast<const std::uint8_t*>(GetModuleHandleW(nullptr));
    if (!base)
        return res;

    const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(base);
    if (dos->e_magic != IMAGE_DOS_SIGNATURE)
        return res;

    const auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS64*>(base + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE || nt->OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC)
        return res;

    const auto* secs   = IMAGE_FIRST_SECTION(nt);
    const WORD  numSec = nt->FileHeader.NumberOfSections;

    const IMAGE_SECTION_HEADER* txt = nullptr;
    for (WORD i = 0; i < numSec; ++i)
    {
        char name[9]{};
        std::memcpy(name, secs[i].Name, 8);
        if (std::strcmp(name, ".text") == 0)
        {
            txt = &secs[i];
            break;
        }
    }
    if (!txt)
        return res;

    const std::size_t hashLen = std::min<std::size_t>(txt->Misc.VirtualSize, txt->SizeOfRawData);
    if (hashLen == 0)
        return res;

    const std::uint8_t* txtPtr = base + txt->VirtualAddress;

    // 检查 PE Base Relocation 表是否有落在 .text 内的项目 (x86-64 通常为 0 项)
    std::vector<std::uint32_t> relocOffs;
    const auto& relocDir = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC];
    if (relocDir.VirtualAddress && relocDir.Size)
    {
        const std::uint8_t* rbase = base + relocDir.VirtualAddress;
        std::size_t         pos   = 0;
        while (pos + 8 <= relocDir.Size)
        {
            std::uint32_t pageRva = 0, blockSize = 0;
            std::memcpy(&pageRva, rbase + pos, 4);
            std::memcpy(&blockSize, rbase + pos + 4, 4);
            if (blockSize < 8 || pos + blockSize > relocDir.Size)
                break;
            const std::size_t count = (blockSize - 8) / 2;
            for (std::size_t k = 0; k < count; ++k)
            {
                std::uint16_t entry = 0;
                std::memcpy(&entry, rbase + pos + 8 + k * 2, 2);
                const std::uint16_t type = entry >> 12;
                const std::uint32_t rva  = pageRva + (entry & 0x0FFFu);
                if ((type == 3 || type == 10) && rva >= txt->VirtualAddress
                    && rva < txt->VirtualAddress + hashLen)
                {
                    const std::uint32_t sz = (type == 10) ? 8u : 4u;
                    for (std::uint32_t b = 0; b < sz && (rva - txt->VirtualAddress + b) < hashLen; ++b)
                        relocOffs.push_back(rva - txt->VirtualAddress + b);
                }
            }
            pos += blockSize;
        }
    }

    std::uint64_t h = 0x14650FB0739D0383ULL ^ std::uint64_t(hashLen);
    if (relocOffs.empty())
    {
        h = hs_hash_chunk(h, txtPtr, hashLen);
    }
    else
    {
        std::vector<std::uint8_t> tmp(txtPtr, txtPtr + hashLen);
        for (std::uint32_t off : relocOffs)
            tmp[off] = 0;
        h = hs_hash_chunk(h, tmp.data(), tmp.size());
    }

    // 侦测 .text 尾部对齐空白区是否被塞入代码洞 (Code Cave)
    if (txt->SizeOfRawData > txt->Misc.VirtualSize)
    {
        const std::size_t slackEnd = txt->SizeOfRawData;
        for (std::size_t k = txt->Misc.VirtualSize; k < slackEnd; ++k)
        {
            const std::uint8_t b = txtPtr[k];
            if (b != 0x00 && b != 0xCC && b != 0x90)
            {
                h ^= 0xCAFE'BACE'DEAD'0001ULL;
                break;
            }
        }
    }

    res.ok   = true;
    res.hash = splitmix64(h);
#elif defined(__linux__)
    struct Ctx {
        bool          ok   = false;
        std::uint64_t hash = 0;
    } ctx;

    dl_iterate_phdr(
      [](struct dl_phdr_info* info, std::size_t, void* data) -> int {
          auto* c = reinterpret_cast<Ctx*>(data);
          // 主执行档的 dlpi_name 为空字串
          if (info->dlpi_name && info->dlpi_name[0] != '\0')
              return 0;
          for (int i = 0; i < info->dlpi_phnum; ++i)
          {
              const auto& ph = info->dlpi_phdr[i];
              if (ph.p_type == PT_LOAD && (ph.p_flags & PF_X) != 0 && (ph.p_flags & PF_W) == 0
                  && ph.p_filesz > 0)
              {
                  const auto* p = reinterpret_cast<const std::uint8_t*>(info->dlpi_addr + ph.p_vaddr);
                  std::uint64_t h = 0x14650FB0739D0383ULL ^ std::uint64_t(ph.p_filesz);
                  h               = hs_hash_chunk(h, p, std::size_t(ph.p_filesz));
                  c->ok           = true;
                  c->hash         = splitmix64(h);
                  return 1;
              }
          }
          return 0;
      },
      &ctx);

    res.ok   = ctx.ok;
    res.hash = ctx.hash;
#endif
    return res;
}

// ---------- 内置寄存器式字节码虚拟机 (LicenseVM) ----------
// 指令集:
//   0x11 dst src   : r[dst] ^= r[src]
//   0x22 dst src   : r[dst] += r[src]
//   0x33 dst src   : r[dst] *= (r[src] | 1)
//   0x44 dst imm8  : r[dst] = rotl64(r[dst], imm8 & 63)
//   0x55 dst imm8  : r[dst] ^= (r[dst] >> (imm8 & 63))
//   0x66 dst       : r[dst] = splitmix64(r[dst])
//   0x77 dst imm8  : r[dst] ^= K_TABLE[imm8 & 7]
//   0x88 dst src   : r[dst] = (r[dst] ^ r[src]) + K_TABLE[(dst + src) & 7]
//   0xFF           : HALT, return r[0]
constexpr std::uint64_t VM_KTABLE[8] = {
  0x9E3779B97F4A7C15ULL, 0xBF58476D1CE4E5B9ULL, 0x94D049BB133111EBULL, 0xD6E8FEB86659FD93ULL,
  0xA5CB9243F5E1C1EBULL, 0x517CC1B727220A95ULL, 0xC3A5C85C97CB3127ULL, 0xB492B66FBE98F273ULL
};

template<std::size_t N, std::uint8_t Key>
struct EncBytecode {
    std::array<std::uint8_t, N> code{};

    constexpr EncBytecode(const std::uint8_t (&raw)[N]) {
        for (std::size_t i = 0; i < N; ++i)
            code[i] = std::uint8_t(raw[i] ^ std::uint8_t(Key + i * 53u));
    }
};

HS_NOINLINE std::uint64_t vm_execute(const std::uint8_t* enc_code,
                                     std::size_t         len,
                                     std::uint8_t        key,
                                     const std::uint64_t init_regs[8]) {
    HS_ANTI_DISASM();
    std::uint64_t r[8];
    for (int i = 0; i < 8; ++i)
        r[i] = init_regs[i];

    volatile std::size_t pc = 0;
    auto                 rd = [&]() -> std::uint8_t {
        const std::size_t idx = pc;
        pc                    = idx + 1;
        return std::uint8_t(enc_code[idx] ^ std::uint8_t(key + idx * 53u));
    };

    while (pc < len)
    {
        const std::uint8_t op = rd();
        switch (op)
        {
            case 0x11 : {
                const std::uint8_t d = rd() & 7u, s = rd() & 7u;
                r[d] ^= r[s];
                break;
            }
            case 0x22 : {
                const std::uint8_t d = rd() & 7u, s = rd() & 7u;
                r[d] += r[s];
                break;
            }
            case 0x33 : {
                const std::uint8_t d = rd() & 7u, s = rd() & 7u;
                r[d] *= (r[s] | 1ULL);
                break;
            }
            case 0x44 : {
                const std::uint8_t d = rd() & 7u, sh = rd() & 63u;
                r[d] = (sh == 0) ? r[d] : ((r[d] << sh) | (r[d] >> (64u - sh)));
                break;
            }
            case 0x55 : {
                const std::uint8_t d = rd() & 7u, sh = rd() & 63u;
                r[d] ^= (r[d] >> sh);
                break;
            }
            case 0x66 : {
                const std::uint8_t d = rd() & 7u;
                r[d]                 = splitmix64(r[d]);
                break;
            }
            case 0x77 : {
                const std::uint8_t d = rd() & 7u, k = rd() & 7u;
                r[d] ^= VM_KTABLE[k];
                break;
            }
            case 0x88 : {
                const std::uint8_t d = rd() & 7u, s = rd() & 7u;
                r[d] = (r[d] ^ r[s]) + VM_KTABLE[(d + s) & 7u];
                break;
            }
            case 0xFF :
                return r[0];
            default :
                r[0] ^= 0xDEAD'BEEF'1337'C0DEULL;
                return r[0];
        }
    }
    return r[0];
}

// 通道 1 加密字节码程序
constexpr std::uint8_t RAW_CH1[] = {
  0x77, 0, 0,        // r0 ^= K0
  0x88, 0, 1,        // r0 = (r0 ^ r1) + K1
  0x66, 0,           // r0 = mix(r0)
  0x11, 0, 2,        // r0 ^= r2 (text_delta)
  0x44, 0, 19,       // rotl 19
  0x22, 0, 3,        // r0 += r3 (env_anomaly)
  0x33, 0, 4,        // r0 *= (r4 | 1)
  0x66, 0,           // r0 = mix(r0)
  0x55, 0, 29,       // r0 ^= r0 >> 29
  0xFF
};
constexpr EncBytecode<sizeof(RAW_CH1), 0x3Au> PROG_CH1(RAW_CH1);

// 通道 2 加密字节码程序
constexpr std::uint8_t RAW_CH2[] = {
  0x77, 0, 3,        // r0 ^= K3
  0x44, 0, 23,       // rotl 23
  0x22, 0, 1,        // r0 += r1
  0x66, 0,           // mix
  0x88, 0, 2,        // fold text_delta
  0x11, 0, 3,        // fold env_anomaly
  0x77, 0, 6,        // r0 ^= K6
  0x66, 0,           // mix
  0xFF
};
constexpr EncBytecode<sizeof(RAW_CH2), 0x91u> PROG_CH2(RAW_CH2);

// 通道 3 加密字节码程序
constexpr std::uint8_t RAW_CH3[] = {
  0x88, 0, 4,        // r0 = (r0 ^ r4) + K4
  0x66, 0,           // mix
  0x11, 0, 1,        // r0 ^= r1
  0x44, 0, 37,       // rotl 37
  0x22, 0, 2,        // fold text_delta
  0x88, 0, 3,        // fold env_anomaly
  0x77, 0, 5,        // r0 ^= K5
  0x66, 0,           // mix
  0xFF
};
constexpr EncBytecode<sizeof(RAW_CH3), 0xC7u> PROG_CH3(RAW_CH3);

// ---------- 受随机指针遮罩保护的堆会话 Vault (绝不在 .data 留明文全局对) ----------
struct SessionVault {
    std::atomic<std::uint64_t> active_seed{0};
    std::atomic<std::uint64_t> tag1{0};
    std::atomic<std::uint64_t> tag2{0};
    std::atomic<std::uint64_t> tag3{0};
    std::atomic<std::uint64_t> cached_text_hash{0};
    std::atomic<std::uint64_t> cached_text_delta{0xDEAD'0001ULL};
    std::atomic<std::uint32_t> check_counter{0};
};

std::atomic<std::uintptr_t> g_vault_enc{0};
std::once_flag              g_vault_once;

SessionVault* get_vault() {
    std::call_once(g_vault_once, []() {
        auto* v = new SessionVault();
        // 初始化自身关键函式探针
        register_probe_fn(reinterpret_cast<const void*>(&vm_execute));
        register_probe_fn(reinterpret_cast<const void*>(&grant));
        register_probe_fn(reinterpret_cast<const void*>(&ok));
        register_probe_fn(reinterpret_cast<const void*>(&decrypt_embedded_nnue));
        const auto masked = reinterpret_cast<std::uintptr_t>(v) ^ proc_entropy().ptr_mask;
        g_vault_enc.store(masked, std::memory_order_release);
    });
    const auto masked = g_vault_enc.load(std::memory_order_acquire);
    return reinterpret_cast<SessionVault*>(masked ^ proc_entropy().ptr_mask);
}

std::uint64_t eval_channel(int ch,
                           std::uint64_t seed,
                           std::uint64_t text_delta,
                           std::uint64_t env_anom) {
    const std::uint64_t nonce   = proc_entropy().nonce;
    const std::uint64_t regs[8] = {
      seed ^ nonce,
      splitmix64(nonce ^ (std::uint64_t(ch) * 0x9E3779B97F4A7C15ULL)),
      text_delta,
      env_anom,
      seed + 0xA5A5'5A5A'1357'2468ULL,
      0ULL,
      0ULL,
      0ULL
    };
    if (ch == 1)
        return vm_execute(PROG_CH1.code.data(), PROG_CH1.code.size(), 0x3Au, regs);
    if (ch == 2)
        return vm_execute(PROG_CH2.code.data(), PROG_CH2.code.size(), 0x91u, regs);
    return vm_execute(PROG_CH3.code.data(), PROG_CH3.code.size(), 0xC7u, regs);
}

}  // namespace

void register_probe_fn(const void* fn_ptr) {
    if (!fn_ptr)
        return;
    const std::size_t idx = g_probe_count.fetch_add(1, std::memory_order_relaxed);
    if (idx < MAX_PROBES)
        g_probes[idx].store(fn_ptr, std::memory_order_release);
}

bool is_binary_sealed() {
    return read_seal_u64(&g_seal_block.sealed_flag) == HS_SEALED_FLAG;
}

bool is_embedded_net_encrypted() {
    return is_binary_sealed() && read_seal_u64(&g_seal_block.net_encrypted) == 1ULL;
}

std::uint64_t runtime_text_delta(bool force_full_rehash) {
    if (!is_binary_sealed())
        return 0;  // 未封印的本机开发 / PGO 训练版本不误杀

    SessionVault* v = get_vault();
    std::uint64_t cached = v->cached_text_hash.load(std::memory_order_relaxed);
    if (cached == 0 || force_full_rehash)
    {
        const TextInfo ti = compute_live_text_hash();
        if (!ti.ok)
            return 0xBAD0'7E57'0000'0001ULL;
        const std::uint64_t expected =
          read_seal_u64(&g_seal_block.expected_text_hash) ^ SEAL_HASH_OBF;
        const std::uint64_t delta = ti.hash ^ expected;
        v->cached_text_hash.store(ti.hash, std::memory_order_relaxed);
        v->cached_text_delta.store(delta, std::memory_order_relaxed);
        return delta;
    }
    return v->cached_text_delta.load(std::memory_order_relaxed);
}

HS_NOINLINE std::uint64_t runtime_env_anomaly(bool full_scan) {
    HS_ANTI_DISASM();
    std::uint64_t anomaly = 0;

    // 1. 极速自身函式入口反 Inline Hook / 反 INT3 断点巡检 (Windows + Linux, < 1 微秒)
    const std::size_t n = std::min(g_probe_count.load(std::memory_order_acquire), MAX_PROBES);
    for (std::size_t i = 0; i < n; ++i)
        anomaly |= check_prologue_hook(g_probes[i].load(std::memory_order_acquire));

#if defined(_WIN32) && !defined(HS_NO_ANTIDEBUG)
    #if defined(__x86_64__) && (defined(__GNUC__) || defined(__clang__))
    // 2. 直接读取 PEB BeingDebugged (+0x02) 与 NtGlobalFlag (+0xBC)
    const std::uint8_t* peb = nullptr;
    __asm__ __volatile__("movq %%gs:0x60, %0" : "=r"(peb));
    if (peb)
    {
        if (peb[2] != 0)
            anomaly |= 0x71A3'9C01ULL;
        std::uint32_t ntGlobalFlag = 0;
        std::memcpy(&ntGlobalFlag, peb + 0xBC, sizeof(ntGlobalFlag));
        if ((ntGlobalFlag & 0x70u) != 0)
            anomaly |= 0x84B2'E502ULL;
    }
    #endif

    if (full_scan)
    {
        // 3. 硬件断点 (DR0-DR3) 与远端调试器检查
        CONTEXT ctx{};
        ctx.ContextFlags = CONTEXT_DEBUG_REGISTERS;
        if (GetThreadContext(GetCurrentThread(), &ctx))
        {
            if (ctx.Dr0 || ctx.Dr1 || ctx.Dr2 || ctx.Dr3)
                anomaly |= (ctx.Dr0 ^ ctx.Dr1 ^ ctx.Dr2 ^ ctx.Dr3 ^ 0xDEAD'7788ULL);
        }

        BOOL remote = FALSE;
        if (CheckRemoteDebuggerPresent(GetCurrentProcess(), &remote) && remote)
            anomaly |= 0x55AA'CC33ULL;

        // 4. 反 Frida 环境变量与常见注入模组检查 (全字串编译期加密)
        char envBuf[16]{};
        if (GetEnvironmentVariableA(HS_STR("FRIDA_VERSION").c_str(), envBuf, sizeof(envBuf)) > 0
            || GetEnvironmentVariableA(HS_STR("FRIDA_SCRIPT").c_str(), envBuf, sizeof(envBuf)) > 0)
            anomaly |= 0xF1DA'0001ULL;

        if (GetModuleHandleA(HS_STR("frida-agent.dll").c_str()) != nullptr
            || GetModuleHandleA(HS_STR("frida-gadget.dll").c_str()) != nullptr
            || GetModuleHandleA(HS_STR("frida-agent-64.dll").c_str()) != nullptr
            || GetModuleHandleA(HS_STR("frida-helper.dll").c_str()) != nullptr)
            anomaly |= 0xF1DA'0002ULL;

        // 5. 枚举已加载模组名侦测任意更名/版本号的 frida / gum-js 动态库
        HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE, GetCurrentProcessId());
        if (snap != INVALID_HANDLE_VALUE)
        {
            const std::string pat1 = HS_STR("frida");
            const std::string pat2 = HS_STR("gum-js");
            MODULEENTRY32     me{};
            me.dwSize = sizeof(me);
            if (Module32First(snap, &me))
            {
                do
                {
                    std::string modName(me.szModule);
                    for (char& ch : modName)
                        ch = static_cast<char>(std::tolower(static_cast<unsigned char>(ch)));
                    if (modName.find(pat1) != std::string::npos
                        || modName.find(pat2) != std::string::npos)
                    {
                        anomaly |= 0xF1DA'0004ULL;
                        break;
                    }
                } while (Module32Next(snap, &me));
            }
            CloseHandle(snap);
        }
    }
#elif defined(__linux__) && !defined(HS_NO_ANTIDEBUG)
    if (full_scan)
    {
        // 检查 TracerPid (gdb / lldb / ptrace)
        {
            std::ifstream st(HS_STR("/proc/self/status"));
            std::string   line;
            const std::string key = HS_STR("TracerPid:");
            while (std::getline(st, line))
            {
                if (line.rfind(key, 0) == 0)
                {
                    const char* p = line.c_str() + key.size();
                    while (*p == ' ' || *p == '\t')
                        ++p;
                    if (*p != '\0' && *p != '0')
                        anomaly |= 0x71A3'9C01ULL;
                    break;
                }
            }
        }
        // 检查 /proc/self/maps 是否含 frida-agent / frida-gadget / gum-js
        {
            std::ifstream maps(HS_STR("/proc/self/maps"));
            std::string   line;
            const std::string p1 = HS_STR("frida-agent");
            const std::string p2 = HS_STR("frida-gadget");
            const std::string p3 = HS_STR("gum-js");
            while (std::getline(maps, line))
            {
                if (line.find(p1) != std::string::npos || line.find(p2) != std::string::npos
                    || line.find(p3) != std::string::npos)
                {
                    anomaly |= 0xF1DA'0008ULL;
                    break;
                }
            }
        }
    }
#endif
    return anomaly;
}

HS_NOINLINE void grant(std::uint64_t seed,
                       std::uint64_t crypto_zero_proof,
                       std::uint64_t hwid_zero_proof) {
    HS_ANTI_DISASM();
    SessionVault*       v          = get_vault();
    const std::uint64_t text_delta = runtime_text_delta(true);
    const std::uint64_t env_anom   = runtime_env_anomaly(true);

    volatile std::uint64_t cp = crypto_zero_proof;
    volatile std::uint64_t hp = hwid_zero_proof;
    const std::uint64_t    poison =
      (cp == 0 && hp == 0) ? 0ULL : (splitmix64(cp ^ 0xA5A5A5A55A5A5A5AULL) ^ splitmix64(hp | 1ULL));

    const std::uint64_t s = splitmix64(seed | 1ULL);
    v->active_seed.store(s, std::memory_order_relaxed);
    // 只有当 crypto_zero_proof == 0、hwid_zero_proof == 0、text_delta == 0 且 env_anom == 0 时,
    // tag1/2/3 才会与无毒化预期值一致!
    v->tag1.store(eval_channel(1, s, text_delta ^ poison, env_anom), std::memory_order_relaxed);
    v->tag2.store(eval_channel(2, s, text_delta, env_anom ^ poison), std::memory_order_relaxed);
    v->tag3.store(eval_channel(3, s, text_delta ^ poison, env_anom ^ poison),
                  std::memory_order_relaxed);
}

HS_NOINLINE void revoke() {
    HS_ANTI_DISASM();
    SessionVault* v = get_vault();
    v->active_seed.store(0, std::memory_order_relaxed);
    v->tag1.store(0x5BD1E9955BD1E995ULL, std::memory_order_relaxed);
    v->tag2.store(0x1F83D9ABFB41BD6BULL, std::memory_order_relaxed);
    v->tag3.store(0xBEEFDEADCAFEBABEULL, std::memory_order_relaxed);
}

HS_NOINLINE bool ok() {
    HS_ANTI_DISASM();
    SessionVault*       v = get_vault();
    const std::uint64_t s = v->active_seed.load(std::memory_order_relaxed);
    if (s == 0)
        return false;
    // 每 32 次检查重新完整杂凑一次 .text, 其余走极速快取 + 入口反 Hook 巡检
    const bool          rehash = ((v->check_counter.fetch_add(1, std::memory_order_relaxed) & 31u) == 0u);
    const std::uint64_t td     = runtime_text_delta(rehash);
    const std::uint64_t ea     = runtime_env_anomaly(false);
    return v->tag1.load(std::memory_order_relaxed) == eval_channel(1, s, td, ea) && td == 0
        && ea == 0;
}

HS_NOINLINE bool ok_secondary() {
    HS_ANTI_DISASM();
    SessionVault*       v = get_vault();
    const std::uint64_t s = v->active_seed.load(std::memory_order_relaxed);
    if (s == 0)
        return false;
    const std::uint64_t td = runtime_text_delta(false);
    const std::uint64_t ea = runtime_env_anomaly(false);
    return v->tag2.load(std::memory_order_relaxed) == eval_channel(2, s, td, ea) && td == 0
        && ea == 0;
}

HS_NOINLINE bool ok_tertiary() {
    HS_ANTI_DISASM();
    SessionVault*       v = get_vault();
    const std::uint64_t s = v->active_seed.load(std::memory_order_relaxed);
    if (s == 0)
        return false;
    const std::uint64_t td = runtime_text_delta(false);
    const std::uint64_t ea = runtime_env_anomaly(false);
    return v->tag3.load(std::memory_order_relaxed) == eval_channel(3, s, td, ea) && td == 0
        && ea == 0;
}

double stealth_time_factor(std::uint64_t pos_key) {
    if (ok_secondary())
        return 1.0;
    // 隐蔽暗桩: 绝不用明显的 0.02 秒秒出步, 而是在 0.28 ~ 0.54 间随局面平滑波动
    const std::uint64_t h = splitmix64(pos_key ^ proc_entropy().nonce);
    return 0.28 + double(h % 27ULL) * 0.01;
}

std::size_t stealth_move_index(std::size_t total_moves, int completed_depth, std::uint64_t pos_key) {
    if (total_moves <= 1 || ok_tertiary())
        return 0;
    // 隐蔽暗桩: 浅层或部分局面仍正常出步 (令简单 go depth 测试难以发觉),
    // 深层实盘中静默退化至第 2~4 步次优着, 实战棋力大幅崩跌但输出日志完全正常
    if (completed_depth < 8)
        return 0;
    const std::uint64_t h = splitmix64(pos_key ^ std::uint64_t(completed_depth) * 0x9E3779B97F4A7C15ULL);
    if ((h % 5ULL) >= 3ULL)
        return 0;  // 40% 局面仍出最佳着, 60% 局面静默出次优着
    const std::size_t max_pick = std::min<std::size_t>(total_moves - 1, 3);
    return 1 + std::size_t(h % max_pick);
}

HS_NOINLINE bool decrypt_embedded_nnue(const unsigned char*        enc_data,
                                       std::size_t                 enc_size,
                                       std::vector<unsigned char>& out_plain) {
    HS_ANTI_DISASM();
    if (!enc_data || enc_size == 0)
        return false;

    // 1. 未封印的本机开发 / PGO 训练版本: 权重为明文, 仅要求处于有效会话 (含 PGO bench)
    if (!is_embedded_net_encrypted())
    {
        if (!ok())
            return false;
        out_plain.assign(enc_data, enc_data + enc_size);
        return true;
    }

    // 2. 已封印的正式发行版: 必须同时通过虚拟机三通道校验 + .text 全量自检 + 反 Frida 全量扫描
    if (!ok() || !ok_secondary() || !ok_tertiary())
        return false;

    const std::uint64_t text_delta = runtime_text_delta(true);
    const std::uint64_t env_anom   = runtime_env_anomaly(true);
    if (text_delta != 0 || env_anom != 0)
        return false;

    SessionVault*       v         = get_vault();
    const std::uint64_t live_hash = v->cached_text_hash.load(std::memory_order_relaxed);
    if (live_hash == 0)
        return false;

    // 利用执行期真实计算出的 live_hash 解开封印中的 256-bit 金钥;
    // 若 .text 被改动 1 bit, live_hash 会不同, 解出的金钥将是纯乱码!
    std::uint64_t key[4];
    for (std::size_t i = 0; i < 4; ++i)
    {
        const std::uint64_t masked = read_seal_u64(&g_seal_block.masked_net_key[i]);
        key[i] = masked ^ seal_key_mask(live_hash, i) ^ text_delta ^ env_anom;
    }

    out_plain.assign(enc_data, enc_data + enc_size);
    hs_stream_xor(out_plain.data(), out_plain.size(), key);

    // 立即抹除栈上金钥
    volatile std::uint64_t* kp = key;
    for (std::size_t i = 0; i < 4; ++i)
        kp[i] = 0;

    // 核对解密后前 64KB 杂凑是否与封印时明文一致
    const std::uint64_t expected_plain_hash = read_seal_u64(&g_seal_block.net_plain_hash);
    const std::uint64_t actual_plain_hash   = splitmix64(
      hs_hash_chunk(0x9E3779B97F4A7C15ULL, out_plain.data(),
                    std::min<std::size_t>(out_plain.size(), 65536)));
    if (expected_plain_hash != 0 && actual_plain_hash != expected_plain_hash)
    {
        volatile std::uint8_t* p = out_plain.data();
        for (std::size_t i = 0; i < out_plain.size(); ++i)
            p[i] = 0;
        out_plain.clear();
        return false;
    }
    return true;
}

}  // namespace HuanShen::LicenseGuard
