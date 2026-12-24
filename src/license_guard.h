/*
  幻神引擎 授权状态守卫与多层防御核心 (v7 字节码虚拟机 + .text 自完整性 + 反 Frida + 隐蔽暗桩, 不含 windows.h)

  核心防御机制:
  1. 彻底废除静态可伪造的全局 Token 对: 会话状态存放于随机异或遮罩的堆内存 Vault,
     并绑定每进程随机 Nonce、Ed25519 签章摘要、HWID 差值与执行期 .text 完整性杂凑。
  2. 内置寄存器式字节码虚拟机 (LicenseVM): 关键校验逻辑编译为加密字节码指令流,
     经由动态解码与间接分发执行, 配合花指令大幅提高动态追踪与自动逆向成本。
  3. 执行期 .text 自完整性校验 + 代码洞侦测: 任何 1 字节的静态/动态补丁 (NOP 弹窗、
     修改跳转、尾端写代码洞) 均会改变 .text 杂凑并直接破坏暗桩及内嵌 NNUE 解密金钥。
  4. 低频反 Frida / 反 Inline Hook 静默侦测: 侦测 frida-agent / gum-js 与自身函式入口
     JMP/INT3 跳板, 绝不弹窗提示, 静默混入虚拟机毒化因子。
  5. 零热路径开销: 绝不在 search() / qsearch() / evaluate() / movegen() 内部调用,
     100% 不影响 NPS (K值)、上层速度与系统流畅度。
*/

#ifndef HS_LICENSE_GUARD_H_INCLUDED
#define HS_LICENSE_GUARD_H_INCLUDED

#include <array>
#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

#if defined(__GNUC__) || defined(__clang__)
    #define HS_ALWAYS_INLINE __attribute__((always_inline)) inline
    #define HS_NOINLINE      __attribute__((noinline))
#elif defined(_MSC_VER)
    #define HS_ALWAYS_INLINE __forceinline
    #define HS_NOINLINE      __declspec(noinline)
#else
    #define HS_ALWAYS_INLINE inline
    #define HS_NOINLINE
#endif

// x86-64 反组译花指令 (CPU 零周期跳过)
#if defined(__x86_64__) && (defined(__GNUC__) || defined(__clang__))
    #define HS_ANTI_DISASM()                                                   \
        do {                                                                   \
            __asm__ __volatile__(                                              \
              "clc\n\t"                                                        \
              "jnc 1f\n\t"                                                     \
              ".byte 0xE8, 0x48, 0x81, 0xE9, 0xFF, 0x25, 0x0F, 0x0B\n\t"       \
              "1:\n\t"                                                         \
              :                                                                \
              :                                                                \
              : "cc");                                                         \
        } while (0)
#else
    #define HS_ANTI_DISASM() ((void) 0)
#endif

namespace HuanShen {

namespace Obf {

template<std::size_t N, std::uint8_t Key>
struct ObfString {
    std::array<std::uint8_t, N> data{};

    constexpr ObfString(const char (&str)[N]) {
        for (std::size_t i = 0; i < N; ++i)
            data[i] = std::uint8_t(str[i]) ^ std::uint8_t(Key + i * 37u);
    }

    HS_ALWAYS_INLINE std::string decrypt() const {
        std::string out;
        out.resize(N - 1);
        volatile const std::uint8_t* p = data.data();
        for (std::size_t i = 0; i < N - 1; ++i)
            out[i] = static_cast<char>(p[i] ^ std::uint8_t(Key + i * 37u));
        return out;
    }
};

template<std::size_t N, std::uint16_t Key>
struct ObfWString {
    std::array<std::uint16_t, N> data{};

    constexpr ObfWString(const wchar_t (&str)[N]) {
        for (std::size_t i = 0; i < N; ++i)
            data[i] = std::uint16_t(str[i]) ^ std::uint16_t(Key + i * 131u);
    }

    HS_ALWAYS_INLINE std::wstring decrypt() const {
        std::wstring out;
        out.resize(N - 1);
        volatile const std::uint16_t* p = data.data();
        for (std::size_t i = 0; i < N - 1; ++i)
            out[i] = static_cast<wchar_t>(p[i] ^ std::uint16_t(Key + i * 131u));
        return out;
    }
};

}  // namespace Obf

#define HS_STR(s)                                                                             \
    ([]() -> std::string {                                                                    \
        constexpr HuanShen::Obf::ObfString<sizeof(s),                                         \
                                           std::uint8_t((__LINE__ * 73u + 0x5Au) & 0xFFu)>    \
          obf(s);                                                                             \
        return obf.decrypt();                                                                 \
    }())

#define HS_WSTR(s)                                                                            \
    ([]() -> std::wstring {                                                                   \
        constexpr HuanShen::Obf::ObfWString<                                                  \
          sizeof(s) / sizeof(wchar_t), std::uint16_t((__LINE__ * 193u + 0xA55Au) & 0xFFFFu)>  \
          obf(s);                                                                             \
        return obf.decrypt();                                                                 \
    }())

namespace LicenseGuard {

// 与 tools/hs_seal.cpp 严格一致的二进制封印结构
struct alignas(8) SealBlock {
    std::uint64_t magic0;
    std::uint64_t magic1;
    std::uint64_t sealed_flag;
    std::uint64_t expected_text_hash;
    std::uint64_t text_size;
    std::uint64_t masked_net_key[4];
    std::uint64_t net_encrypted;
    std::uint64_t net_size;
    std::uint64_t net_plain_hash;
};

// 由 license_integrity.cpp 提供的底层实现 (避免在公共头文件引入 windows.h)
// v15: 彻底移除独立导出的 runtime_text_delta() 与 runtime_env_anomaly(),
// 消灭单点 `xor eax, eax; ret` 补丁目标; 所有 .text 完整性与反除错/反 Frida 检查
// 全部强内联至 LLVM 混淆后的核心通道内。
bool          is_binary_sealed();
bool          is_embedded_net_encrypted();
void          register_probe_fn(const void* fn_ptr);

// 授权验证通过时写入受虚拟机与 .text 完整性绑定的堆会话 Vault,
// 并签发每进程随机 64-bit 会话票据 (未通过自检时返回 0)
std::uint64_t grant(std::uint64_t seed,
                    std::uint64_t crypto_zero_proof = 0,
                    std::uint64_t hwid_zero_proof   = 0);

// 撤销授权时清空并重置堆会话 Vault (含加密快取槽与会话票据)
void revoke();

// v12: 运行期动态挑战生成 (混入调用点盐值 + 运行期数据/栈地址, 杜绝编译期常量折叠)
HS_ALWAYS_INLINE std::uint64_t vm_runtime_nonce(std::uint64_t site_salt,
                                                std::uint64_t dyn_a,
                                                std::uint64_t dyn_b) {
    std::uint64_t z = site_salt ^ dyn_a ^ (dyn_b * 0x9E3779B97F4A7C15ULL);
#if defined(__GNUC__) || defined(__clang__)
    __asm__ __volatile__("" : "+r"(z));
#endif
    z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ULL;
    z = (z ^ (z >> 27)) * 0x94D049BB133111EBULL;
    return z ^ (z >> 31);
}

// v15: 会话票据绑定的 64-bit 挑战期望回应 (彻底消除仅依赖 (challenge, channel) 的静态公式泄露;
// ticket 由 grant() 在真实通过授权与 .text 完整性后随机签发, 不传入 vm_challenge() 参数)
HS_ALWAYS_INLINE std::uint64_t vm_bind_expected(std::uint64_t ticket,
                                                std::uint64_t challenge,
                                                int           channel) {
    std::uint64_t z = challenge ^ ticket
                    ^ (0x9E3779B97F4A7C15ULL * std::uint64_t(channel + 3))
                    ^ 0x6A09E667F3BCC908ULL;
#if defined(__GNUC__) || defined(__clang__)
    __asm__ __volatile__("" : "+r"(z));
#endif
    z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ULL;
    z = (z ^ (z >> 27)) * 0x94D049BB133111EBULL;
    return z ^ (z >> 31);
}

// 通过内置加密字节码虚拟机执行挑战-回应校验 (含 .text 完整性、反 Hook 与会话票据折叠, 非 bool 返回)
std::uint64_t vm_challenge(std::uint64_t challenge, int channel);

// 堆加密快取的虚拟机挑战-回应校验与写入 (彻底废除 .data 明文 AuthCache)
std::uint64_t vm_verify_cache(std::uint64_t challenge,
                              std::uint64_t key_hash,
                              std::uint32_t today,
                              std::string*  out_msg);
void          vm_store_cache(std::uint64_t      key_hash,
                             std::uint32_t      today,
                             const std::string& msg);

// v15: 数据流耦合的 LMR 折减表初始化 (每次 go 搜索前于 Worker::start_searching() 调用一次,
// 绝不进入搜索热循环, 零 K 值/算速/棋力损耗):
// 正常授权且 .text 完整时逐位精确写入原版 int(1713/100.0 * log(i)) 且 out_depth_cap / out_pv_guard 恒为 0;
// 被绕过或打补丁时折减表静默畸变, 主线程每 5 步随机抽 1 步将 out_depth_cap 锁为 1 层,
// 并为分析模式设置 out_pv_guard (实时 PV 假分送子); 若被 ret 桩跳过则折减表全零导致搜索崩溃
void vm_init_reductions(int*          out_reductions,
                        std::size_t   count,
                        std::uint64_t pos_key,
                        bool          is_main       = false,
                        int*          out_depth_cap = nullptr,
                        int*          out_pv_guard  = nullptr);

// 暗桩 1 (明面威慑层): 授权正常恒为 0 (零损失, 永远选第 0 步最佳着);
// 被绕过/篡改时在任意深度均 100% 弹窗提示并返回末尾索引, 配合 search.cpp 稳定挑选最差送子招法
std::size_t stealth_move_index(std::size_t total_moves, int completed_depth, std::uint64_t pos_key);

// 暗桩 1.5 (独立明面消耗层, 与 vm_init_reductions / vm_post_search_guard 完全隔离):
// 授权正常恒为 false (零开销); 仅当授权异常且侦测到第 1 层 stealth_move_index 被绕过/篡改时返回 true,
// 令引擎完全停止思考 (不启动辅助线程、不输出任何 info/bestmove, 点分析模式亦无反应)
bool vm_search_gate();

// 暗桩 1.8 (延迟自然退出层, 位于 UCI 主循环, 无 ExitProcess/exit 调用、无弹窗、无字串):
// 授权正常恒为 false (零开销); 当授权异常且第 1 层 (或第 1.5 层) 被绕过/篡改后,
// 避开前 2 步单步测试, 于对局随机第 3~7 步返回 true 令 UCI 主循环自然 break 结束进程
bool vm_loop_tick();

// 暗桩 2 (静默后备层, 无弹窗无字串): 若明面威慑层被破解者绕过/废除,
// 在 iterative_deepening() 末尾每 5 步随机抽 1 步静默触发最差弃子自杀招法 (优先送车);
// 授权正常恒为 0 (零 K 值/算速/棋力损耗)
std::size_t vm_post_search_guard(std::size_t total_moves, std::uint64_t pos_key);

// 授权 + .text 完整性双绑定的内嵌 NNUE 内存解密:
// 若未授权、.text 被打补丁或检测到 Frida/Hook, 拒绝解密并返回 false
bool decrypt_embedded_nnue(const unsigned char*        enc_data,
                           std::size_t                 enc_size,
                           std::vector<unsigned char>& out_plain);

}  // namespace LicenseGuard
}  // namespace HuanShen

#endif  // HS_LICENSE_GUARD_H_INCLUDED
