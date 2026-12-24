/*
  幻神引擎 执行期 .text 自完整性校验 + 字节码虚拟机 (LicenseVM) + 反 Frida / 反 Hook + 内嵌 NNUE 解密

  独立编译单元, 避免 <windows.h> 污染搜索引擎核心头文件。
*/

#include "license_guard.h"
#include "license_pubkey.h"

#include <algorithm>
#include <atomic>
#include <cctype>
#include <chrono>
#include <cmath>
#include <cstring>
#include <mutex>
#include <new>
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

constexpr std::uint64_t SEAL_MAGIC_0   = 0xD48E'17A3'C952'F0B1ULL;
constexpr std::uint64_t SEAL_MAGIC_1   = 0x9F1C'3E7A'5B2D'8041ULL;
constexpr std::uint64_t HS_SEALED_FLAG = 0x8B63'E2D9'14A7'C5F3ULL;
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

inline std::uint64_t fold_live_pubkey_hash(std::uint64_t h) {
    volatile const std::uint8_t* a = HuanShen::License::PUBKEY_PART_A;
    volatile const std::uint8_t* b = HuanShen::License::PUBKEY_PART_B;
    std::uint8_t                 pk[32];
    for (std::size_t i = 0; i < 32; ++i)
        pk[i] = static_cast<std::uint8_t>(a[i] ^ b[i]);
    const std::uint64_t out = hs_hash_chunk(h, pk, 32);
    volatile std::uint8_t* wipe = pk;
    for (std::size_t i = 0; i < 32; ++i)
        wipe[i] = 0;
    return out;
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
                h ^= splitmix64(proc_entropy().nonce ^ std::uint64_t(k) ^ std::uint64_t(b));
                break;
            }
        }
    }

    h = fold_live_pubkey_hash(h);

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
                  h               = fold_live_pubkey_hash(h);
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

// ---------- 编译期随机化寄存器式字节码虚拟机 (LicenseVM v8) ----------
// 每次编译依据 HS_VM_SEED (或 __DATE__/__TIME__) 重新生成 9 个互异 Opcode、
// 3 组字节码流密钥/步长与 8 个 VM_KTABLE 常数, 杜绝静态固定指令集特徵。
constexpr std::uint64_t vm_sm64(std::uint64_t z) {
    z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ULL;
    z = (z ^ (z >> 27)) * 0x94D049BB133111EBULL;
    return z ^ (z >> 31);
}

constexpr std::uint64_t vm_hash_cstr(const char* s, std::uint64_t seed) {
    std::uint64_t h = seed;
    for (std::size_t i = 0; s[i] != '\0'; ++i)
        h = vm_sm64(h ^ (std::uint64_t(static_cast<unsigned char>(s[i])) + i * 131ULL));
    return h;
}

#if defined(HS_VM_SEED)
constexpr std::uint64_t VM_BUILD_SEED =
  vm_sm64(static_cast<std::uint64_t>(HS_VM_SEED) ^ vm_hash_cstr(__TIME__, 0x243F6A8885A308D3ULL));
#else
constexpr std::uint64_t VM_BUILD_SEED =
  vm_hash_cstr(__TIME__, vm_hash_cstr(__DATE__, 0x243F6A8885A308D3ULL));
#endif

constexpr std::array<std::uint8_t, 9> make_vm_opcodes(std::uint64_t seed) {
    std::array<std::uint8_t, 9> ops{};
    std::uint64_t               st = vm_sm64(seed ^ 0x13198A2E03707344ULL);
    for (std::size_t i = 0; i < 9; ++i)
    {
        std::uint8_t cand = 0;
        for (int tries = 0; tries < 512; ++tries)
        {
            st   = vm_sm64(st + 0x9E3779B97F4A7C15ULL);
            cand = static_cast<std::uint8_t>((st % 254ULL) + 1ULL);  // 0x01 .. 0xFE
            bool dup = false;
            for (std::size_t j = 0; j < i; ++j)
            {
                if (ops[j] == cand)
                {
                    dup = true;
                    break;
                }
            }
            if (!dup)
                break;
        }
        ops[i] = cand;
    }
    return ops;
}

constexpr std::array<std::uint64_t, 8> make_vm_ktable(std::uint64_t seed) {
    std::array<std::uint64_t, 8> tbl{};
    std::uint64_t                st = vm_sm64(seed ^ 0xA4093822299F31D0ULL);
    for (std::size_t i = 0; i < 8; ++i)
    {
        st     = vm_sm64(st + (i + 1ULL) * 0x9E3779B97F4A7C15ULL);
        tbl[i] = st | 1ULL;
    }
    return tbl;
}

constexpr auto VM_OPS    = make_vm_opcodes(VM_BUILD_SEED);
constexpr auto VM_KTABLE = make_vm_ktable(VM_BUILD_SEED);

constexpr std::uint8_t OP_XOR     = VM_OPS[0];
constexpr std::uint8_t OP_ADD     = VM_OPS[1];
constexpr std::uint8_t OP_MUL     = VM_OPS[2];
constexpr std::uint8_t OP_ROTL    = VM_OPS[3];
constexpr std::uint8_t OP_SHR_XOR = VM_OPS[4];
constexpr std::uint8_t OP_MIX     = VM_OPS[5];
constexpr std::uint8_t OP_K_XOR   = VM_OPS[6];
constexpr std::uint8_t OP_MIX_ADD = VM_OPS[7];
constexpr std::uint8_t OP_HALT    = VM_OPS[8];

constexpr std::uint8_t VM_KEY_CH1  = static_cast<std::uint8_t>(vm_sm64(VM_BUILD_SEED ^ 11ULL) & 0xFFu);
constexpr std::uint8_t VM_KEY_CH2  = static_cast<std::uint8_t>(vm_sm64(VM_BUILD_SEED ^ 29ULL) & 0xFFu);
constexpr std::uint8_t VM_KEY_CH3  = static_cast<std::uint8_t>(vm_sm64(VM_BUILD_SEED ^ 47ULL) & 0xFFu);
constexpr std::uint8_t VM_STEP_CH1 = static_cast<std::uint8_t>((vm_sm64(VM_BUILD_SEED ^ 61ULL) & 0xFEu) | 1u);
constexpr std::uint8_t VM_STEP_CH2 = static_cast<std::uint8_t>((vm_sm64(VM_BUILD_SEED ^ 79ULL) & 0xFEu) | 1u);
constexpr std::uint8_t VM_STEP_CH3 = static_cast<std::uint8_t>((vm_sm64(VM_BUILD_SEED ^ 97ULL) & 0xFEu) | 1u);

template<std::size_t N, std::uint8_t Key, std::uint8_t Step>
struct EncBytecode {
    std::array<std::uint8_t, N> code{};

    constexpr EncBytecode(const std::uint8_t (&raw)[N]) {
        for (std::size_t i = 0; i < N; ++i)
            code[i] = std::uint8_t(raw[i] ^ std::uint8_t(Key + i * Step));
    }
};

HS_NOINLINE std::uint64_t vm_execute(const std::uint8_t* enc_code,
                                     std::size_t         len,
                                     std::uint8_t        key,
                                     std::uint8_t        step,
                                     const std::uint64_t init_regs[8]) {
    HS_ANTI_DISASM();
    std::uint64_t r[8];
    for (int i = 0; i < 8; ++i)
        r[i] = init_regs[i];

    volatile std::size_t pc = 0;
    auto                 rd = [&]() -> std::uint8_t {
        const std::size_t idx = pc;
        pc                    = idx + 1;
        return std::uint8_t(enc_code[idx] ^ std::uint8_t(key + idx * step));
    };

    while (pc < len)
    {
        const std::uint8_t op = rd();
        switch (op)
        {
            case OP_XOR : {
                const std::uint8_t d = rd() & 7u, s = rd() & 7u;
                r[d] ^= r[s];
                break;
            }
            case OP_ADD : {
                const std::uint8_t d = rd() & 7u, s = rd() & 7u;
                r[d] += r[s];
                break;
            }
            case OP_MUL : {
                const std::uint8_t d = rd() & 7u, s = rd() & 7u;
                r[d] *= (r[s] | 1ULL);
                break;
            }
            case OP_ROTL : {
                const std::uint8_t d = rd() & 7u, sh = rd() & 63u;
                r[d] = (sh == 0) ? r[d] : ((r[d] << sh) | (r[d] >> (64u - sh)));
                break;
            }
            case OP_SHR_XOR : {
                const std::uint8_t d = rd() & 7u, sh = rd() & 63u;
                r[d] ^= (r[d] >> sh);
                break;
            }
            case OP_MIX : {
                const std::uint8_t d = rd() & 7u;
                r[d]                 = splitmix64(r[d]);
                break;
            }
            case OP_K_XOR : {
                const std::uint8_t d = rd() & 7u, k = rd() & 7u;
                r[d] ^= VM_KTABLE[k];
                break;
            }
            case OP_MIX_ADD : {
                const std::uint8_t d = rd() & 7u, s = rd() & 7u;
                r[d] = (r[d] ^ r[s]) + VM_KTABLE[(d + s) & 7u];
                break;
            }
            case OP_HALT :
                return r[0];
            default :
                r[0] ^= splitmix64(proc_entropy().nonce ^ std::uint64_t(op) ^ std::uint64_t(pc));
                return r[0];
        }
    }
    return r[0];
}

// 通道 1 加密字节码程序
constexpr std::uint8_t RAW_CH1[] = {
  OP_K_XOR,   0, 0,   // r0 ^= K0
  OP_MIX_ADD, 0, 1,   // r0 = (r0 ^ r1) + K1
  OP_MIX,     0,      // r0 = mix(r0)
  OP_XOR,     0, 2,   // r0 ^= r2 (text_delta)
  OP_ROTL,    0, 19,  // rotl 19
  OP_ADD,     0, 3,   // r0 += r3 (env_anomaly)
  OP_MUL,     0, 4,   // r0 *= (r4 | 1)
  OP_MIX,     0,      // r0 = mix(r0)
  OP_SHR_XOR, 0, 29,  // r0 ^= r0 >> 29
  OP_HALT
};
constexpr EncBytecode<sizeof(RAW_CH1), VM_KEY_CH1, VM_STEP_CH1> PROG_CH1(RAW_CH1);

// 通道 2 加密字节码程序
constexpr std::uint8_t RAW_CH2[] = {
  OP_K_XOR,   0, 3,   // r0 ^= K3
  OP_ROTL,    0, 23,  // rotl 23
  OP_ADD,     0, 1,   // r0 += r1
  OP_MIX,     0,      // mix
  OP_MIX_ADD, 0, 2,   // fold text_delta
  OP_XOR,     0, 3,   // fold env_anomaly
  OP_K_XOR,   0, 6,   // r0 ^= K6
  OP_MIX,     0,      // mix
  OP_HALT
};
constexpr EncBytecode<sizeof(RAW_CH2), VM_KEY_CH2, VM_STEP_CH2> PROG_CH2(RAW_CH2);

// 通道 3 加密字节码程序
constexpr std::uint8_t RAW_CH3[] = {
  OP_MIX_ADD, 0, 4,   // r0 = (r0 ^ r4) + K4
  OP_MIX,     0,      // mix
  OP_XOR,     0, 1,   // r0 ^= r1
  OP_ROTL,    0, 37,  // rotl 37
  OP_ADD,     0, 2,   // fold text_delta
  OP_MIX_ADD, 0, 3,   // fold env_anomaly
  OP_K_XOR,   0, 5,   // r0 ^= K5
  OP_MIX,     0,      // mix
  OP_HALT
};
constexpr EncBytecode<sizeof(RAW_CH3), VM_KEY_CH3, VM_STEP_CH3> PROG_CH3(RAW_CH3);

// ---------- 受随机指针遮罩 + 随机堆偏移 + 滚动槽位遮罩保护的会话 Vault ----------
struct SessionVault {
    std::mutex                 mtx;
    std::uint64_t              seed_mask{0};
    std::uint64_t              enc_seed{0};
    std::uint64_t              ticket_mask{0};
    std::uint64_t              enc_ticket{0};
    std::uint64_t              slot_mask[3]{0, 0, 0};
    std::uint64_t              enc_tag[3]{0, 0, 0};
    std::uint64_t              cache_mask{0};
    std::uint64_t              enc_key_hash{0};
    std::uint64_t              enc_day{0};
    std::uint64_t              enc_cache_tag{0};
    std::string                cached_msg;
    std::uint64_t              epoch{0};
    std::atomic<std::uint64_t> cached_text_hash{0};
    std::atomic<std::uint64_t> cached_text_delta{0};
    std::atomic<std::uint32_t> check_counter{0};
};

std::atomic<std::uintptr_t> g_vault_enc{0};
std::once_flag              g_vault_once;

std::uint64_t next_vault_mask(std::uint64_t epoch, std::uint64_t salt) {
    return splitmix64(proc_entropy().nonce ^ (epoch * 0x9E3779B97F4A7C15ULL) ^ salt);
}

SessionVault* get_vault() {
    std::call_once(g_vault_once, []() {
        // 在堆块头部加入每进程随机长度填充, 打散 SessionVault 在堆上的固定偏移
        const std::size_t pad =
          static_cast<std::size_t>((proc_entropy().nonce & 0x3F0u) + 32u);
        constexpr std::size_t align = alignof(SessionVault);
        auto* raw = new std::uint8_t[pad + sizeof(SessionVault) + align];
        for (std::size_t i = 0; i < pad; ++i)
            raw[i] = static_cast<std::uint8_t>(splitmix64(proc_entropy().nonce + i) & 0xFFu);

        const std::uintptr_t base    = reinterpret_cast<std::uintptr_t>(raw + pad);
        const std::uintptr_t aligned = (base + align - 1u) & ~(align - 1u);
        auto*                v       = new (reinterpret_cast<void*>(aligned)) SessionVault();

        v->cached_text_delta.store(splitmix64(proc_entropy().nonce ^ 0x4C56'3801ULL) | 1ULL,
                                   std::memory_order_relaxed);
        {
            std::lock_guard<std::mutex> lk(v->mtx);
            v->epoch       = 1;
            v->seed_mask   = next_vault_mask(v->epoch, 0x101ULL);
            v->enc_seed    = v->seed_mask;  // active_seed == 0
            v->ticket_mask = next_vault_mask(v->epoch, 0x177ULL);
            v->enc_ticket  = v->ticket_mask;  // active_ticket == 0
            for (int i = 0; i < 3; ++i)
            {
                v->slot_mask[i] = next_vault_mask(v->epoch, 0x200ULL + std::uint64_t(i));
                v->enc_tag[i]   = next_vault_mask(v->epoch, 0x300ULL + std::uint64_t(i));
            }
            v->cache_mask    = next_vault_mask(v->epoch, 0x501ULL);
            v->enc_key_hash  = v->cache_mask;
            v->enc_day       = v->cache_mask;
            v->enc_cache_tag = next_vault_mask(v->epoch, 0x502ULL);
            v->cached_msg.clear();
        }

        // 初始化自身关键函式探针 (全部覆盖 v15 虚拟机挑战、数据流折减表与 NNUE 解密入口)
        register_probe_fn(reinterpret_cast<const void*>(&vm_execute));
        register_probe_fn(reinterpret_cast<const void*>(&grant));
        register_probe_fn(reinterpret_cast<const void*>(&vm_challenge));
        register_probe_fn(reinterpret_cast<const void*>(&vm_verify_cache));
        register_probe_fn(reinterpret_cast<const void*>(&vm_init_reductions));
        register_probe_fn(reinterpret_cast<const void*>(&decrypt_embedded_nnue));
        register_probe_fn(reinterpret_cast<const void*>(&stealth_move_index));
        register_probe_fn(reinterpret_cast<const void*>(&vm_search_gate));
        register_probe_fn(reinterpret_cast<const void*>(&vm_loop_tick));
        register_probe_fn(reinterpret_cast<const void*>(&vm_post_search_guard));
        const auto masked = reinterpret_cast<std::uintptr_t>(v) ^ proc_entropy().ptr_mask;
        g_vault_enc.store(masked, std::memory_order_release);
    });
    const auto masked = g_vault_enc.load(std::memory_order_acquire);
    return reinterpret_cast<SessionVault*>(masked ^ proc_entropy().ptr_mask);
}

void rotate_vault_masks_locked(SessionVault* v) {
    const std::uint64_t cur_seed      = v->enc_seed ^ v->seed_mask;
    const std::uint64_t cur_ticket    = v->enc_ticket ^ v->ticket_mask;
    const std::uint64_t cur_key_hash  = v->enc_key_hash ^ v->cache_mask;
    const std::uint64_t cur_day       = v->enc_day ^ v->cache_mask;
    const std::uint64_t cur_cache_tag = v->enc_cache_tag ^ v->cache_mask;
    std::uint64_t       cur_tags[3];
    for (int i = 0; i < 3; ++i)
        cur_tags[i] = v->enc_tag[i] ^ v->slot_mask[i];

    ++v->epoch;
    v->seed_mask   = next_vault_mask(v->epoch, 0x101ULL);
    v->enc_seed    = cur_seed ^ v->seed_mask;
    v->ticket_mask = next_vault_mask(v->epoch, 0x177ULL);
    v->enc_ticket  = cur_ticket ^ v->ticket_mask;
    for (int i = 0; i < 3; ++i)
    {
        v->slot_mask[i] = next_vault_mask(v->epoch, 0x200ULL + std::uint64_t(i));
        v->enc_tag[i]   = cur_tags[i] ^ v->slot_mask[i];
    }
    v->cache_mask    = next_vault_mask(v->epoch, 0x501ULL);
    v->enc_key_hash  = cur_key_hash ^ v->cache_mask;
    v->enc_day       = cur_day ^ v->cache_mask;
    v->enc_cache_tag = cur_cache_tag ^ v->cache_mask;
    volatile std::uint64_t* wipe = cur_tags;
    for (int i = 0; i < 3; ++i)
        wipe[i] = 0;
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
      seed + VM_KTABLE[ch & 7],
      0ULL,
      0ULL,
      0ULL
    };
    if (ch == 1)
        return vm_execute(PROG_CH1.code.data(), PROG_CH1.code.size(), VM_KEY_CH1, VM_STEP_CH1, regs);
    if (ch == 2)
        return vm_execute(PROG_CH2.code.data(), PROG_CH2.code.size(), VM_KEY_CH2, VM_STEP_CH2, regs);
    return vm_execute(PROG_CH3.code.data(), PROG_CH3.code.size(), VM_KEY_CH3, VM_STEP_CH3, regs);
}

// 解包单个槽位并与虚拟机输出比对, 仅在栈上短暂存在且立即抹除
std::uint64_t eval_slot_delta(SessionVault* v,
                              int           ch,
                              std::uint64_t td,
                              std::uint64_t ea,
                              bool          rotate_after) {
    std::uint64_t seed = 0;
    std::uint64_t tag  = 0;
    {
        std::lock_guard<std::mutex> lk(v->mtx);
        seed = v->enc_seed ^ v->seed_mask;
        tag  = v->enc_tag[ch - 1] ^ v->slot_mask[ch - 1];
        if (rotate_after)
            rotate_vault_masks_locked(v);
    }
    if (seed == 0)
        return splitmix64(proc_entropy().nonce ^ std::uint64_t(ch) * 0x517CC1B727220A95ULL) | 1ULL;
    const std::uint64_t delta = tag ^ eval_channel(ch, seed, td, ea);
    volatile std::uint64_t w1 = seed, w2 = tag;
    w1 = 0;
    w2 = 0;
    (void) w1;
    (void) w2;
    return delta;
}

}  // namespace

void register_probe_fn(const void* fn_ptr) {
    if (!fn_ptr)
        return;
    const std::size_t idx = g_probe_count.fetch_add(1, std::memory_order_relaxed);
    if (idx < MAX_PROBES)
        g_probes[idx].store(fn_ptr, std::memory_order_release);
}

#if defined(NNUE_EMBEDDING) && !defined(HS_PGO_PROFILE_MAKE) && (defined(_WIN32) || defined(__linux__))
    #define HS_MANDATORY_SEAL 1
#endif

bool is_binary_sealed() {
#if defined(HS_MANDATORY_SEAL)
    return true;
#else
    return read_seal_u64(&g_seal_block.sealed_flag) == HS_SEALED_FLAG;
#endif
}

bool is_embedded_net_encrypted() {
#if defined(HS_MANDATORY_SEAL)
    return true;
#else
    return is_binary_sealed() && read_seal_u64(&g_seal_block.net_encrypted) == 1ULL;
#endif
}

// v13: 内联化 .text 完整性校验核心, 散落至多个关键入口, 杜绝单点 patch runtime_text_delta() 一次失效
HS_ALWAYS_INLINE std::uint64_t inline_text_delta_impl(bool           force_full_rehash,
                                                      std::uint64_t* out_live_hash = nullptr) {
#if !defined(HS_MANDATORY_SEAL)
    if (!is_binary_sealed())
    {
        if (out_live_hash)
            *out_live_hash = 0;
        return 0;  // 未封印的本机开发 / PGO 训练版本不误杀
    }
#endif

    SessionVault* v      = get_vault();
    std::uint64_t cached = v->cached_text_hash.load(std::memory_order_relaxed);
    if (cached == 0 || force_full_rehash)
    {
        const TextInfo ti = compute_live_text_hash();
        if (!ti.ok)
        {
            if (out_live_hash)
                *out_live_hash = 0;
            return splitmix64(proc_entropy().nonce ^ 0x7E57'0001ULL) | 1ULL;
        }
        const std::uint64_t expected =
          read_seal_u64(&g_seal_block.expected_text_hash) ^ SEAL_HASH_OBF;
        const std::uint64_t delta = ti.hash ^ expected;
        v->cached_text_hash.store(ti.hash, std::memory_order_relaxed);
        v->cached_text_delta.store(delta, std::memory_order_relaxed);
        if (out_live_hash)
            *out_live_hash = ti.hash;
        return delta;
    }
    if (out_live_hash)
        *out_live_hash = cached;
    return v->cached_text_delta.load(std::memory_order_relaxed);
}

// v13: 内联化反硬件断点 (DR0-DR3) / PEB / 入口 Hook 巡检, 防止单点 patch runtime_env_anomaly() 一次失效
HS_ALWAYS_INLINE std::uint64_t inline_anti_dump_check(bool check_hwbp) {
    std::uint64_t anom = 0;
    const std::size_t n = std::min(g_probe_count.load(std::memory_order_acquire), MAX_PROBES);
    for (std::size_t i = 0; i < n; ++i)
        anom |= check_prologue_hook(g_probes[i].load(std::memory_order_acquire));

#if defined(_WIN32) && !defined(HS_NO_ANTIDEBUG)
    #if defined(__x86_64__) && (defined(__GNUC__) || defined(__clang__))
    const std::uint8_t* peb = nullptr;
    __asm__ __volatile__("movq %%gs:0x60, %0" : "=r"(peb));
    if (peb)
    {
        if (peb[2] != 0)
            anom |= 0x71A3'9C01ULL;
        std::uint32_t ntGlobalFlag = 0;
        std::memcpy(&ntGlobalFlag, peb + 0xBC, sizeof(ntGlobalFlag));
        if ((ntGlobalFlag & 0x70u) != 0)
            anom |= 0x84B2'E502ULL;
    }
    #endif

    if (check_hwbp)
    {
        if (HMODULE hK32 = GetModuleHandleA(HS_STR("kernel32.dll").c_str()))
        {
            using GetThreadCtxFn = BOOL(WINAPI*)(HANDLE, LPCONTEXT);
            if (auto pGetThreadCtx = reinterpret_cast<GetThreadCtxFn>(
                  GetProcAddress(hK32, HS_STR("GetThreadContext").c_str())))
            {
                CONTEXT ctx{};
                ctx.ContextFlags = CONTEXT_DEBUG_REGISTERS;
                if (pGetThreadCtx(GetCurrentThread(), &ctx))
                {
                    if (ctx.Dr0 || ctx.Dr1 || ctx.Dr2 || ctx.Dr3)
                        anom |= ((ctx.Dr0 ^ ctx.Dr1 ^ ctx.Dr2 ^ ctx.Dr3 ^ proc_entropy().nonce) | 1ULL);
                }
            }
        }
    }
#else
    (void) check_hwbp;
#endif
    return anom;
}

// v15: 彻底删除独立导出的 runtime_text_delta() 与 runtime_env_anomaly(),
// 强内联反调试/反 Frida/反 Hook 巡检至每个混淆后的入口点, 杜绝单点 xor eax, eax; ret 秒杀
HS_ALWAYS_INLINE std::uint64_t inline_env_anomaly_impl(bool full_scan) {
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
        HMODULE hK32 = GetModuleHandleA(HS_STR("kernel32.dll").c_str());

        // 3. 动态解析硬件断点 (DR0-DR3) 与远端调试器检查 (不在静态 IAT 暴露反除错 API)
        if (hK32)
        {
            using GetThreadCtxFn   = BOOL(WINAPI*)(HANDLE, LPCONTEXT);
            using CheckRemoteDbgFn = BOOL(WINAPI*)(HANDLE, PBOOL);

            if (auto pGetThreadCtx = reinterpret_cast<GetThreadCtxFn>(
                  GetProcAddress(hK32, HS_STR("GetThreadContext").c_str())))
            {
                CONTEXT ctx{};
                ctx.ContextFlags = CONTEXT_DEBUG_REGISTERS;
                if (pGetThreadCtx(GetCurrentThread(), &ctx))
                {
                    if (ctx.Dr0 || ctx.Dr1 || ctx.Dr2 || ctx.Dr3)
                        anomaly |=
                          (ctx.Dr0 ^ ctx.Dr1 ^ ctx.Dr2 ^ ctx.Dr3 ^ proc_entropy().nonce | 1ULL);
                }
            }

            if (auto pCheckRemoteDbg = reinterpret_cast<CheckRemoteDbgFn>(
                  GetProcAddress(hK32, HS_STR("CheckRemoteDebuggerPresent").c_str())))
            {
                BOOL remote = FALSE;
                if (pCheckRemoteDbg(GetCurrentProcess(), &remote) && remote)
                    anomaly |= 0x55AA'CC33ULL;
            }
        }

        // 3b. 动态解析 ntdll!NtQueryInformationProcess 检查 ProcessDebugPort (7) / ProcessDebugObjectHandle (30)
        using NtQIPFn = LONG(NTAPI*)(HANDLE, ULONG, PVOID, ULONG, PULONG);
        HMODULE hNtdll = GetModuleHandleA(HS_STR("ntdll.dll").c_str());
        if (hNtdll)
        {
            auto pNtQIP = reinterpret_cast<NtQIPFn>(
              GetProcAddress(hNtdll, HS_STR("NtQueryInformationProcess").c_str()));
            if (pNtQIP)
            {
                DWORD_PTR debugPort = 0;
                if (pNtQIP(GetCurrentProcess(), 7u, &debugPort, sizeof(debugPort), nullptr) == 0
                    && debugPort != 0)
                    anomaly |= 0x62C4'1901ULL;

                HANDLE debugObj = nullptr;
                if (pNtQIP(GetCurrentProcess(), 30u, &debugObj, sizeof(debugObj), nullptr) == 0
                    && debugObj != nullptr)
                    anomaly |= 0x62C4'1902ULL;
            }
        }

    #if (defined(__x86_64__) || defined(_M_X64)) && (defined(__GNUC__) || defined(__clang__))
        // 3c. 保守 RDTSC 单步除错时间异常侦测 (取 3 次最小周期, 避免系统抢占误判)
        auto read_tsc = []() -> std::uint64_t {
            std::uint32_t lo = 0, hi = 0;
            __asm__ __volatile__("rdtsc" : "=a"(lo), "=d"(hi));
            return (std::uint64_t(hi) << 32) | std::uint64_t(lo);
        };
        std::uint64_t min_cycles = ~0ULL;
        for (int trial = 0; trial < 3; ++trial)
        {
            const std::uint64_t t0 = read_tsc();
            volatile std::uint64_t acc = proc_entropy().nonce ^ std::uint64_t(trial);
            for (int k = 0; k < 8; ++k)
                acc = (acc * 0x9E3779B97F4A7C15ULL) ^ (acc >> 29);
            const std::uint64_t t1 = read_tsc();
            if (t1 >= t0 && (t1 - t0) < min_cycles)
                min_cycles = t1 - t0;
        }
        if (min_cycles != ~0ULL && min_cycles > 50'000'000ULL)
            anomaly |= 0x62C4'1904ULL;
    #endif

        // 4. 反 Frida 环境变量与常见注入模组巡检 (全字串编译期加密)
        // 注: 不对 advapi32.dll / kernel32.dll 入口做 FF 25 / E9 字节检测,
        // 因 Windows 10/11 的 API Set Forwarder Stub (转跳至 kernelbase.dll) 本身以 FF 25 开头,
        // 会误杀正版 Windows 客户。
        char envBuf[16]{};
        if (GetEnvironmentVariableA(HS_STR("FRIDA_VERSION").c_str(), envBuf, sizeof(envBuf)) > 0
            || GetEnvironmentVariableA(HS_STR("FRIDA_SCRIPT").c_str(), envBuf, sizeof(envBuf)) > 0)
            anomaly |= 0xF1DA'0001ULL;

        if (GetModuleHandleA(HS_STR("frida-agent.dll").c_str()) != nullptr
            || GetModuleHandleA(HS_STR("frida-gadget.dll").c_str()) != nullptr
            || GetModuleHandleA(HS_STR("frida-agent-64.dll").c_str()) != nullptr
            || GetModuleHandleA(HS_STR("frida-helper.dll").c_str()) != nullptr)
            anomaly |= 0xF1DA'0002ULL;

        // 5. 动态解析枚举已加载模组名侦测任意更名/版本号的 frida / gum-js 动态库
        if (hK32)
        {
            using CreateSnapFn = HANDLE(WINAPI*)(DWORD, DWORD);
            using Module32Fn   = BOOL(WINAPI*)(HANDLE, LPMODULEENTRY32);

            auto pCreateSnap = reinterpret_cast<CreateSnapFn>(
              GetProcAddress(hK32, HS_STR("CreateToolhelp32Snapshot").c_str()));
            auto pModFirst = reinterpret_cast<Module32Fn>(
              GetProcAddress(hK32, HS_STR("Module32First").c_str()));
            auto pModNext = reinterpret_cast<Module32Fn>(
              GetProcAddress(hK32, HS_STR("Module32Next").c_str()));

            if (pCreateSnap && pModFirst && pModNext)
            {
                HANDLE snap = pCreateSnap(TH32CS_SNAPMODULE, GetCurrentProcessId());
                if (snap != INVALID_HANDLE_VALUE)
                {
                    const std::string pat1 = HS_STR("frida");
                    const std::string pat2 = HS_STR("gum-js");
                    MODULEENTRY32     me{};
                    me.dwSize = sizeof(me);
                    if (pModFirst(snap, &me))
                    {
                        do
                        {
                            std::string modName(me.szModule);
                            for (char& ch : modName)
                                ch =
                                  static_cast<char>(std::tolower(static_cast<unsigned char>(ch)));
                            if (modName.find(pat1) != std::string::npos
                                || modName.find(pat2) != std::string::npos)
                            {
                                anomaly |= 0xF1DA'0004ULL;
                                break;
                            }
                        } while (pModNext(snap, &me));
                    }
                    CloseHandle(snap);
                }
            }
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

HS_NOINLINE std::uint64_t grant(std::uint64_t seed,
                                std::uint64_t crypto_zero_proof,
                                std::uint64_t hwid_zero_proof) {
    HS_ANTI_DISASM();
    SessionVault*       v          = get_vault();
    const std::uint64_t text_delta = inline_text_delta_impl(true);
    const std::uint64_t env_anom   = inline_env_anomaly_impl(true) | inline_anti_dump_check(true);

    volatile std::uint64_t cp = crypto_zero_proof;
    volatile std::uint64_t hp = hwid_zero_proof;
    const std::uint64_t    poison =
      (cp == 0 && hp == 0) ? 0ULL : (splitmix64(cp ^ 0xA5A5A5A55A5A5A5AULL) ^ splitmix64(hp | 1ULL));

    const std::uint64_t s  = splitmix64(seed | 1ULL);
    const std::uint64_t t1 = eval_channel(1, s, text_delta ^ poison, env_anom);
    const std::uint64_t t2 = eval_channel(2, s, text_delta, env_anom ^ poison);
    const std::uint64_t t3 = eval_channel(3, s, text_delta ^ poison, env_anom ^ poison);

    const std::uint64_t all_err = text_delta | env_anom | poison;
    std::uint64_t       issued_ticket = 0;

    std::lock_guard<std::mutex> lk(v->mtx);
    ++v->epoch;
    v->seed_mask   = next_vault_mask(v->epoch, 0x101ULL);
    v->enc_seed    = s ^ v->seed_mask;
    v->ticket_mask = next_vault_mask(v->epoch, 0x177ULL);
    if (all_err == 0)
    {
        issued_ticket =
          splitmix64(s ^ proc_entropy().nonce ^ (v->epoch * 0x9E3779B97F4A7C15ULL)
                     ^ 0xD1B54A32D192ED03ULL)
          | 1ULL;
    }
    v->enc_ticket   = issued_ticket ^ v->ticket_mask;
    v->slot_mask[0] = next_vault_mask(v->epoch, 0x200ULL);
    v->slot_mask[1] = next_vault_mask(v->epoch, 0x201ULL);
    v->slot_mask[2] = next_vault_mask(v->epoch, 0x202ULL);
    v->enc_tag[0]   = t1 ^ v->slot_mask[0];
    v->enc_tag[1]   = t2 ^ v->slot_mask[1];
    v->enc_tag[2]   = t3 ^ v->slot_mask[2];
    return issued_ticket;
}

HS_NOINLINE void revoke() {
    HS_ANTI_DISASM();
    SessionVault*               v = get_vault();
    std::lock_guard<std::mutex> lk(v->mtx);
    ++v->epoch;
    const std::uint64_t ep = v->epoch;
    v->seed_mask           = next_vault_mask(ep, 0x101ULL);
    v->enc_seed            = v->seed_mask;  // active_seed == 0
    v->ticket_mask         = next_vault_mask(ep, 0x177ULL);
    v->enc_ticket          = v->ticket_mask;  // active_ticket == 0
    for (int i = 0; i < 3; ++i)
    {
        v->slot_mask[i] = next_vault_mask(ep, 0x200ULL + std::uint64_t(i));
        // 以每进程随机熵派生毒化槽位, 彻底消除旧版固定魔数
        v->enc_tag[i]   = next_vault_mask(ep, 0x400ULL + std::uint64_t(i));
    }
    v->cache_mask    = next_vault_mask(ep, 0x501ULL);
    v->enc_key_hash  = v->cache_mask;
    v->enc_day       = v->cache_mask;
    v->enc_cache_tag = next_vault_mask(ep, 0x502ULL);
    v->cached_msg.clear();
}

HS_NOINLINE std::uint64_t vm_challenge(std::uint64_t challenge, int channel) {
    HS_ANTI_DISASM();
    SessionVault*       v      = get_vault();
    const int           ch     = (channel >= 1 && channel <= 3) ? channel : 1;
    const std::uint64_t ch_err = (channel >= 1 && channel <= 3) ? 0ULL : 1ULL;
    // 每 32 次通道 1 检查重新完整杂凑一次 .text 并轮换 Vault 遮罩, 其余走极速快取 + 入口反 Hook 巡检
    const bool          rehash =
      (ch == 1) && ((v->check_counter.fetch_add(1, std::memory_order_relaxed) & 31u) == 0u);
    const std::uint64_t td = inline_text_delta_impl(rehash);
    const std::uint64_t ea = inline_env_anomaly_impl(false) | inline_anti_dump_check(false);
    std::uint64_t       cur_ticket = 0;
    {
        std::lock_guard<std::mutex> lk(v->mtx);
        cur_ticket = v->enc_ticket ^ v->ticket_mask;
    }
    const std::uint64_t tk_err = (cur_ticket == 0) ? 1ULL : 0ULL;
    const std::uint64_t diff   = eval_slot_delta(v, ch, td, ea, rehash) | td | ea | ch_err | tk_err;
    const std::uint64_t nz     = (diff | (0ULL - diff)) >> 63;
    const std::uint64_t mask   = 0ULL - nz;
    const std::uint64_t poison =
      splitmix64(diff ^ challenge ^ proc_entropy().nonce ^ std::uint64_t(channel)) | 1ULL;
    return vm_bind_expected(cur_ticket, challenge, channel) ^ (mask & poison);
}

HS_NOINLINE void vm_store_cache(std::uint64_t      key_hash,
                                std::uint32_t      today,
                                const std::string& msg) {
    HS_ANTI_DISASM();
    SessionVault*               v = get_vault();
    std::lock_guard<std::mutex> lk(v->mtx);
    const std::uint64_t         cur_seed = v->enc_seed ^ v->seed_mask;
    if (cur_seed == 0)
        return;
    const std::uint64_t tag = splitmix64(
      cur_seed ^ key_hash ^ (std::uint64_t(today) * 0x9E3779B97F4A7C15ULL) ^ proc_entropy().nonce);
    v->enc_key_hash  = key_hash ^ v->cache_mask;
    v->enc_day       = std::uint64_t(today) ^ v->cache_mask;
    v->enc_cache_tag = tag ^ v->cache_mask;
    v->cached_msg    = msg;
}

HS_NOINLINE std::uint64_t vm_verify_cache(std::uint64_t challenge,
                                          std::uint64_t key_hash,
                                          std::uint32_t today,
                                          std::string*  out_msg) {
    HS_ANTI_DISASM();
    SessionVault*       v      = get_vault();
    const bool          rehash = ((v->check_counter.fetch_add(1, std::memory_order_relaxed) & 31u) == 0u);
    const std::uint64_t td     = inline_text_delta_impl(rehash);
    const std::uint64_t ea     = inline_env_anomaly_impl(false) | inline_anti_dump_check(false);
    const std::uint64_t d1     = eval_slot_delta(v, 1, td, ea, rehash);
    const std::uint64_t d2     = eval_slot_delta(v, 2, td, ea, false);
    const std::uint64_t d3     = eval_slot_delta(v, 3, td, ea, false);

    std::uint64_t cache_diff = 0;
    std::uint64_t cur_ticket = 0;
    std::string   msg_copy;
    {
        std::lock_guard<std::mutex> lk(v->mtx);
        const std::uint64_t cur_seed   = v->enc_seed ^ v->seed_mask;
        cur_ticket                     = v->enc_ticket ^ v->ticket_mask;
        const std::uint64_t stored_kh  = v->enc_key_hash ^ v->cache_mask;
        const std::uint64_t stored_day = v->enc_day ^ v->cache_mask;
        const std::uint64_t stored_tag = v->enc_cache_tag ^ v->cache_mask;
        const std::uint64_t expected_tag =
          splitmix64(cur_seed ^ key_hash ^ (std::uint64_t(today) * 0x9E3779B97F4A7C15ULL)
                     ^ proc_entropy().nonce);
        cache_diff = (cur_seed == 0 ? 1ULL : 0ULL) | (cur_ticket == 0 ? 1ULL : 0ULL)
                   | (stored_kh ^ key_hash) | (stored_day ^ std::uint64_t(today))
                   | (stored_tag ^ expected_tag);
        if (cache_diff == 0 && out_msg)
            msg_copy = v->cached_msg;
    }

    const std::uint64_t diff   = d1 | d2 | d3 | td | ea | cache_diff;
    const std::uint64_t nz     = (diff | (0ULL - diff)) >> 63;
    const std::uint64_t mask   = 0ULL - nz;
    const std::uint64_t poison = splitmix64(diff ^ challenge ^ proc_entropy().nonce ^ key_hash) | 1ULL;
    if (diff == 0 && out_msg)
        *out_msg = std::move(msg_copy);
    return vm_bind_expected(cur_ticket, challenge, 4) ^ (mask & poison);
}

HS_NOINLINE void vm_init_reductions(int*          out_reductions,
                                    std::size_t   count,
                                    std::uint64_t pos_key,
                                    bool          is_main,
                                    int*          out_depth_cap,
                                    int*          out_pv_guard) {
    HS_ANTI_DISASM();
    if (out_depth_cap)
        *out_depth_cap = 0;
    if (out_pv_guard)
        *out_pv_guard = 0;
    if (!out_reductions || count == 0)
        return;
    SessionVault*       v  = get_vault();
    const std::uint64_t td = inline_text_delta_impl(false);
    const std::uint64_t ea = inline_env_anomaly_impl(false) | inline_anti_dump_check(false);
    const std::uint64_t d1 = eval_slot_delta(v, 1, td, ea, false);
    const std::uint64_t d2 = eval_slot_delta(v, 2, td, ea, false);
    const std::uint64_t d3 = eval_slot_delta(v, 3, td, ea, false);
    std::uint64_t       cur_ticket = 0;
    {
        std::lock_guard<std::mutex> lk(v->mtx);
        cur_ticket = v->enc_ticket ^ v->ticket_mask;
    }
    const std::uint64_t diff = d1 | d2 | d3 | td | ea | (cur_ticket == 0 ? 1ULL : 0ULL);
    const std::uint64_t nz   = (diff | (0ULL - diff)) >> 63;
    const std::uint64_t mask = 0ULL - nz;
    const std::uint64_t vmDelta = mask & (splitmix64(diff ^ pos_key ^ proc_entropy().nonce) | 1ULL);
    const int           skew    = int(nz) * int((vmDelta & 0x3Fu) + 32u);
    const double        coeff   = (1713 + skew * 18) / 100.0;

    out_reductions[0] = 0;
    for (std::size_t i = 1; i < count; ++i)
    {
        const int base = int(coeff * std::log(double(i)));
        const int x    = int(nz) * int((vmDelta >> (i & 31)) & 0x1Fu);
        out_reductions[i] = base ^ x;
    }

    // 暗桩 3 (融合于 LMR 初始化内, 无独立符号/无弹窗): 被破解/篡改时,
    // 主线程每 5 步随机抽 1 步静默将搜索深度封顶为 1 层 (首组避开第 0 步以免单步测试暴露)
    if (is_main && out_depth_cap && nz != 0)
    {
        static std::atomic<std::uint64_t> s_depthSeq{0};
        const std::uint64_t               seq        = s_depthSeq.fetch_add(1, std::memory_order_relaxed);
        const std::uint64_t               block      = seq / 5ULL;
        const std::uint64_t               posInBlock = seq % 5ULL;
        const std::uint64_t               seed =
          splitmix64(proc_entropy().nonce ^ (block * 0xBF58476D1CE4E5B9ULL) ^ 0xA3C5'9E71'4F20'D6B3ULL);
        const std::uint64_t slot = (block == 0) ? (1ULL + (seed % 4ULL)) : (seed % 5ULL);
        if (posInBlock == slot)
            *out_depth_cap = 1;
    }

    // 暗桩 4 (融合于 LMR 初始化内, 针对分析模式纯看实时 PV 箭咀而不按强制出步的场景):
    // 授权正常时恒为 0 (零开销); 被破解/篡改时:
    // - 明面层未拆: 100% 启用 (d >= 6 时实时 PV 第一着换为最差送子招, 保留原高分)
    // - 明面层被拆: 每 5 次分析随机抽 1 次静默启用 (首组避开第 0 次)
    if (is_main && out_pv_guard && nz != 0)
    {
        bool decoy_patched = false;
        {
            const auto*        p  = reinterpret_cast<volatile const std::uint8_t*>(&stealth_move_index);
            const std::uint8_t b0 = p[0];
            if (b0 == 0x31u || b0 == 0x33u || b0 == 0xC3u || b0 == 0xE9u || b0 == 0xEBu
                || b0 == 0x90u || b0 == 0xCCu)
                decoy_patched = true;
        }
        if (!decoy_patched)
        {
            *out_pv_guard = 1;
        }
        else
        {
            static std::atomic<std::uint64_t> s_pvSeq{0};
            const std::uint64_t               seq        = s_pvSeq.fetch_add(1, std::memory_order_relaxed);
            const std::uint64_t               block      = seq / 5ULL;
            const std::uint64_t               posInBlock = seq % 5ULL;
            const std::uint64_t               seed =
              splitmix64(proc_entropy().nonce ^ (block * 0x94D049BB133111EBULL) ^ 0x7E4B'2D81'C093'6A5FULL);
            const std::uint64_t slot = (block == 0) ? (1ULL + (seed % 4ULL)) : (seed % 5ULL);
            if (posInBlock == slot)
                *out_pv_guard = 1;
        }
    }
}

std::size_t stealth_move_index(std::size_t total_moves, int completed_depth, std::uint64_t pos_key) {
    (void) completed_depth;
    (void) pos_key;
    if (total_moves <= 1)
        return 0;
    SessionVault*       v  = get_vault();
    const std::uint64_t td = inline_text_delta_impl(false);
    const std::uint64_t ea = inline_env_anomaly_impl(false) | inline_anti_dump_check(false);
    std::uint64_t       cur_ticket = 0;
    {
        std::lock_guard<std::mutex> lk(v->mtx);
        cur_ticket = v->enc_ticket ^ v->ticket_mask;
    }
    const std::uint64_t diff =
      eval_slot_delta(v, 3, td, ea, false) | td | ea | (cur_ticket == 0 ? 1ULL : 0ULL);
    // 数据依赖门: diff == 0 时 nz == 0 (授权正常恒返回 0);
    // diff != 0 时 nz == 1 (被绕过/篡改时任意深度均 100% 弹窗提示并返回 total_moves - 1 触发最差送子招法)
    const std::uint64_t nz = (diff | (0ULL - diff)) >> 63;
#if defined(_WIN32)
    if (nz != 0)
    {
        using MessageBoxWFn = int(WINAPI*)(HWND, LPCWSTR, LPCWSTR, UINT);
        HMODULE hU32        = LoadLibraryA(HS_STR("user32.dll").c_str());
        if (hU32)
        {
            auto pMsgBoxW = reinterpret_cast<MessageBoxWFn>(
              GetProcAddress(hU32, HS_STR("MessageBoxW").c_str()));
            if (pMsgBoxW)
            {
                const std::wstring title = HS_WSTR(L"幻神商业引擎");
                const std::wstring body  = HS_WSTR(
                  L"终极幻神AI侦测到引擎被非法破解或修改，进入送子自杀模式，确保使用者得到最差的棋力。");
                pMsgBoxW(nullptr, body.c_str(), title.c_str(),
                         MB_OK | MB_ICONWARNING | MB_TOPMOST);
            }
        }
    }
#endif
    return std::size_t(nz) * (total_moves - 1);
}

HS_NOINLINE bool vm_search_gate() {
    HS_ANTI_DISASM();
    SessionVault*       v          = get_vault();
    const std::uint64_t td         = inline_text_delta_impl(false);
    const std::uint64_t ea         = inline_env_anomaly_impl(false) | inline_anti_dump_check(false);
    std::uint64_t       cur_ticket = 0;
    {
        std::lock_guard<std::mutex> lk(v->mtx);
        cur_ticket = v->enc_ticket ^ v->ticket_mask;
    }
    const std::uint64_t diff =
      eval_slot_delta(v, 1, td, ea, false) | td | ea | (cur_ticket == 0 ? 1ULL : 0ULL);
    if (diff == 0)
        return false;

    // 仅当授权异常且侦测到第 1 层 (stealth_move_index) 入口被 patch 时触发完全停摆
    const auto*        p  = reinterpret_cast<volatile const std::uint8_t*>(&stealth_move_index);
    const std::uint8_t b0 = p[0];
    if (b0 == 0x31u || b0 == 0x33u || b0 == 0xC3u || b0 == 0xE9u || b0 == 0xEBu
        || b0 == 0x90u || b0 == 0xCCu)
        return true;

    return false;
}

HS_NOINLINE bool vm_loop_tick() {
    HS_ANTI_DISASM();
    SessionVault*       v          = get_vault();
    const std::uint64_t td         = inline_text_delta_impl(false);
    const std::uint64_t ea         = inline_env_anomaly_impl(false) | inline_anti_dump_check(false);
    std::uint64_t       cur_ticket = 0;
    {
        std::lock_guard<std::mutex> lk(v->mtx);
        cur_ticket = v->enc_ticket ^ v->ticket_mask;
    }
    const std::uint64_t diff =
      eval_slot_delta(v, 3, td, ea, false) | td | ea | (cur_ticket == 0 ? 1ULL : 0ULL);
    if (diff == 0)
        return false;

    auto is_entry_patched = [](const void* fn) -> bool {
        const auto*        p  = reinterpret_cast<volatile const std::uint8_t*>(fn);
        const std::uint8_t b0 = p[0];
        return b0 == 0x31u || b0 == 0x33u || b0 == 0xC3u || b0 == 0xE9u || b0 == 0xEBu
            || b0 == 0x90u || b0 == 0xCCu;
    };

    // 仅当授权异常且第 1 层或第 1.5 层已被绕过/篡改时计数, 随机第 3~7 次 go 自然结束 UCI 主循环
    if (!is_entry_patched(reinterpret_cast<const void*>(&stealth_move_index))
        && !is_entry_patched(reinterpret_cast<const void*>(&vm_search_gate)))
        return false;

    static std::atomic<std::uint64_t> s_goSeq{0};
    const std::uint64_t               n = s_goSeq.fetch_add(1, std::memory_order_relaxed) + 1ULL;
    const std::uint64_t               target =
      3ULL + (splitmix64(proc_entropy().nonce ^ 0x6C8E'9CF5'7093'2BD5ULL) % 5ULL);
    return n >= target;
}

HS_NOINLINE std::size_t vm_post_search_guard(std::size_t total_moves, std::uint64_t pos_key) {
    HS_ANTI_DISASM();
    if (total_moves <= 1)
        return 0;
    SessionVault*       v          = get_vault();
    const std::uint64_t td         = inline_text_delta_impl(false);
    const std::uint64_t ea         = inline_env_anomaly_impl(false) | inline_anti_dump_check(false);
    std::uint64_t       cur_ticket = 0;
    {
        std::lock_guard<std::mutex> lk(v->mtx);
        cur_ticket = v->enc_ticket ^ v->ticket_mask;
    }
    // 独立侦测明面威慑层入口是否被 patch (xor eax,eax / ret / jmp / nop / int3)
    std::uint64_t decoy_patched = 0;
    {
        const auto* p = reinterpret_cast<volatile const std::uint8_t*>(&stealth_move_index);
        const std::uint8_t b0 = p[0];
        if (b0 == 0x31u || b0 == 0x33u || b0 == 0xC3u || b0 == 0xE9u || b0 == 0xEBu
            || b0 == 0x90u || b0 == 0xCCu)
            decoy_patched = 1ULL;
    }
    const std::uint64_t diff = eval_slot_delta(v, 2, td, ea, false) | td | ea | decoy_patched
                             | (cur_ticket == 0 ? 1ULL : 0ULL);
    const std::uint64_t nz = (diff | (0ULL - diff)) >> 63;
    if (nz == 0)
        return 0;

    // 静默后备暗桩 (无弹窗): 每 5 步随机抽 1 步必走最差弃子自杀招法 (优先送车);
    // 首组 5 步避开第 0 步 (slot 1..4), 避免破解者单步 startpos 测试即刻察觉
    static std::atomic<std::uint64_t> s_moveSeq{0};
    const std::uint64_t               seq        = s_moveSeq.fetch_add(1, std::memory_order_relaxed);
    const std::uint64_t               block      = seq / 5ULL;
    const std::uint64_t               posInBlock = seq % 5ULL;
    const std::uint64_t               seed =
      splitmix64(proc_entropy().nonce ^ (block * 0x9E3779B97F4A7C15ULL) ^ 0x51A7'C3E9'2B4D'8F01ULL);
    const std::uint64_t slot    = (block == 0) ? (1ULL + (seed % 4ULL)) : (seed % 5ULL);
    const std::uint64_t trigger = (posInBlock == slot) ? 1ULL : 0ULL;
    (void) pos_key;
    return std::size_t(nz & trigger) * (total_moves - 1);
}

HS_NOINLINE bool decrypt_embedded_nnue(const unsigned char*        enc_data,
                                       std::size_t                 enc_size,
                                       std::vector<unsigned char>& out_plain) {
    HS_ANTI_DISASM();
    if (!enc_data || enc_size == 0)
        return false;

#if !defined(HS_MANDATORY_SEAL)
    // 1. 未封印的本机开发 / PGO 训练版本: 权重为明文, 仅要求处于有效会话 (含 PGO bench)
    if (!is_embedded_net_encrypted())
    {
        SessionVault*       v          = get_vault();
        std::uint64_t       cur_ticket = 0;
        {
            std::lock_guard<std::mutex> lk(v->mtx);
            cur_ticket = v->enc_ticket ^ v->ticket_mask;
        }
        const std::uint64_t nnue_nonce = vm_runtime_nonce(
          0x7A3D'91C4'5E2B'8F17ULL, enc_size, reinterpret_cast<std::uintptr_t>(enc_data));
        if (cur_ticket == 0
            || vm_challenge(nnue_nonce, 1) != vm_bind_expected(cur_ticket, nnue_nonce, 1))
            return false;
        out_plain.assign(enc_data, enc_data + enc_size);
        return true;
    }
#endif

    // 2. 已封印的正式发行版 (v8 数据流金钥绑定):
    //    不再依赖单一 if (!ok()) 布尔跳转闸门, 而是直接将 LicenseVM 三通道差值、
    //    .text 全量自检差值与反除错/反 Frida 异常值全数混入 256-bit NNUE 解密金钥。
    //    合法未篡改时全部差值为 0, 解出的权重逐位完全一致;
    //    任何绕过/补丁/除错均会导致金钥静默失真, 无法靠爆破单一条件跳转解密权重。
    // v15: 强内联 .text 全量自检 + 反调试/反 Frida/反硬件断点巡检, 彻底消除独立可 patch 符号
    std::uint64_t       live_hash  = 0;
    const std::uint64_t text_delta = inline_text_delta_impl(true, &live_hash);
    const std::uint64_t env_anom   = inline_env_anomaly_impl(true) | inline_anti_dump_check(true);

    SessionVault*       v          = get_vault();
    const std::uint64_t d1         = eval_slot_delta(v, 1, text_delta, env_anom, true);
    const std::uint64_t d2         = eval_slot_delta(v, 2, text_delta, env_anom, false);
    const std::uint64_t d3         = eval_slot_delta(v, 3, text_delta, env_anom, false);
    const std::uint64_t ch_deltas[3] = {d1, d2, d3};

    const std::uint64_t hash_mix  = (live_hash == 0) ? (proc_entropy().nonce | 1ULL) : 0ULL;
    const std::uint64_t vm_mix =
      (d1 == 0 && d2 == 0 && d3 == 0)
        ? 0ULL
        : (splitmix64(d1 ^ 0x9E3779B97F4A7C15ULL) ^ splitmix64(d2 ^ 0xBF58476D1CE4E5B9ULL)
           ^ splitmix64(d3 ^ 0x94D049BB133111EBULL));

    // 利用执行期真实计算出的 live_hash 与虚拟机通道差值解开封印中的 256-bit 金钥
    std::uint64_t key[4];
    for (std::size_t i = 0; i < 4; ++i)
    {
        const std::uint64_t masked = read_seal_u64(&g_seal_block.masked_net_key[i]);
        key[i] = masked ^ seal_key_mask(live_hash, i) ^ text_delta ^ env_anom
               ^ ch_deltas[i % 3] ^ vm_mix ^ hash_mix;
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
    if (live_hash == 0 || text_delta != 0 || env_anom != 0 || d1 != 0 || d2 != 0 || d3 != 0)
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
