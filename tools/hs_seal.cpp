/*
  hs_seal - Post-link binary integrity stamper & embedded NNUE encryptor for 幻神商业引擎.

  Pure C++17 (no platform headers needed): works on Linux, Windows MSYS2/MinGW, macOS.
  100% idempotent: safe to run after linking and again after `strip`.

  What it does on a final PE32+ (Windows) or ELF64 (Linux) executable:
    1. If an unencrypted embedded NNUE header (HSNNUEBG) is present and not yet encrypted:
       - Generates a fresh 256-bit key K_net.
       - Encrypts the embedded NNUE payload in-place using the stream cipher.
       - Wipes the 16-byte magic header to random bytes so no static signature remains.
    2. Computes the 64-bit integrity hash H_text over the executable `.text` section
       (skipping any PE base relocation slots falling inside `.text`, and folding any
       non-padding slack-space bytes into the hash to defeat code-cave injection).
    3. Stamps ALL `SealBlock` instances in the binary (supports both single-arch and
       multi-slice x86-64-universal binaries) with:
       - expected_text_hash = H_text ^ SEAL_HASH_OBF
       - masked_net_key[i]  = K_net[i] ^ seal_key_mask(H_text, i)
       - sealed_flag        = HS_SEALED_FLAG
*/

#include <algorithm>
#include <array>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <fstream>
#include <iostream>
#include <random>
#include <set>
#include <string>
#include <vector>

#include "../src/license_pubkey.h"

namespace {

constexpr std::uint64_t SEAL_MAGIC_0      = 0xD48E'17A3'C952'F0B1ULL;
constexpr std::uint64_t SEAL_MAGIC_1      = 0x9F1C'3E7A'5B2D'8041ULL;
constexpr std::uint64_t HS_SEALED_FLAG    = 0x8B63'E2D9'14A7'C5F3ULL;
constexpr std::uint64_t SEAL_HASH_OBF     = 0xA5C3'91E7'4B28'D60FULL;

constexpr std::uint64_t NNUE_HDR_MAGIC_0  = 0x4853'4E4E'5545'4247ULL;  // "HSNNUEBG"
constexpr std::uint64_t NNUE_HDR_MAGIC_1  = 0x7E3A'91C4'5D20'B8F6ULL;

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

inline std::uint16_t rd16(const std::uint8_t* p) {
    std::uint16_t v;
    std::memcpy(&v, p, 2);
    return v;
}
inline std::uint32_t rd32(const std::uint8_t* p) {
    std::uint32_t v;
    std::memcpy(&v, p, 4);
    return v;
}
inline std::uint64_t rd64(const std::uint8_t* p) {
    std::uint64_t v;
    std::memcpy(&v, p, 8);
    return v;
}

inline std::uint64_t splitmix64(std::uint64_t z) {
    z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ULL;
    z = (z ^ (z >> 27)) * 0x94D049BB133111EBULL;
    return z ^ (z >> 31);
}

inline std::uint64_t seal_key_mask(std::uint64_t h_text, std::size_t idx) {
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

inline std::uint64_t fold_pubkey_hash(std::uint64_t h) {
    std::uint8_t pk[32];
    for (std::size_t i = 0; i < 32; ++i)
        pk[i] = static_cast<std::uint8_t>(HuanShen::License::PUBKEY_PART_A[i]
                                          ^ HuanShen::License::PUBKEY_PART_B[i]);
    return hs_hash_chunk(h, pk, 32);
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

struct TextHashResult {
    bool          ok        = false;
    std::uint64_t hash      = 0;
    std::uint64_t text_size = 0;
    std::string   format;
};

// Hash PE32+ (.text) identically to runtime Windows PE parser
TextHashResult hash_pe_text(const std::vector<std::uint8_t>& buf) {
    TextHashResult res;
    if (buf.size() < 0x100 || buf[0] != 'M' || buf[1] != 'Z')
        return res;

    const std::uint32_t e_lfanew = rd32(buf.data() + 0x3C);
    if (e_lfanew + 24 + 240 > buf.size())
        return res;
    if (std::memcmp(buf.data() + e_lfanew, "PE\0\0", 4) != 0)
        return res;

    const std::uint8_t* coff     = buf.data() + e_lfanew + 4;
    const std::uint16_t numSec   = rd16(coff + 2);
    const std::uint16_t optSize  = rd16(coff + 16);
    const std::uint8_t* opt      = coff + 20;
    const std::uint16_t optMagic = rd16(opt);
    if (optMagic != 0x20B)  // PE32+ (x86-64 / ARM64)
        return res;

    const std::uint32_t numRvaAndSizes = rd32(opt + 108);
    std::uint32_t       relocRva       = 0;
    std::uint32_t       relocSize      = 0;
    if (numRvaAndSizes > 5)
    {
        relocRva  = rd32(opt + 112 + 5 * 8);
        relocSize = rd32(opt + 112 + 5 * 8 + 4);
    }

    const std::uint8_t* secTable = opt + optSize;
    if (std::size_t(secTable - buf.data()) + std::size_t(numSec) * 40 > buf.size())
        return res;

    struct Sec {
        char          name[9]{};
        std::uint32_t vSize, vAddr, rSize, rPtr;
    };
    std::vector<Sec> secs;
    secs.reserve(numSec);
    int textIdx = -1;
    for (std::uint16_t i = 0; i < numSec; ++i)
    {
        const std::uint8_t* s = secTable + i * 40;
        Sec                 sc;
        std::memcpy(sc.name, s, 8);
        sc.name[8] = '\0';
        sc.vSize   = rd32(s + 8);
        sc.vAddr   = rd32(s + 12);
        sc.rSize   = rd32(s + 16);
        sc.rPtr    = rd32(s + 20);
        if (std::strcmp(sc.name, ".text") == 0)
            textIdx = int(i);
        secs.push_back(sc);
    }
    if (textIdx < 0)
        return res;

    const Sec& txt     = secs[textIdx];
    const std::size_t hashLen = std::min(txt.vSize, txt.rSize);
    if (std::size_t(txt.rPtr) + hashLen > buf.size() || hashLen == 0)
        return res;

    // Helper: RVA -> file offset
    auto rva_to_off = [&](std::uint32_t rva) -> std::size_t {
        for (const auto& s : secs)
        {
            const std::uint32_t span = std::max(s.vSize, s.rSize);
            if (rva >= s.vAddr && rva < s.vAddr + span)
            {
                const std::uint32_t delta = rva - s.vAddr;
                if (delta < s.rSize)
                    return std::size_t(s.rPtr) + delta;
            }
        }
        return std::size_t(-1);
    };

    // Collect any base relocation offsets inside .text (normally 0 on x86-64)
    std::set<std::uint32_t> relocOffsetsInText;
    if (relocRva && relocSize)
    {
        std::size_t off = rva_to_off(relocRva);
        if (off != std::size_t(-1) && off + relocSize <= buf.size())
        {
            std::size_t pos = 0;
            while (pos + 8 <= relocSize)
            {
                const std::uint32_t pageRva   = rd32(buf.data() + off + pos);
                const std::uint32_t blockSize = rd32(buf.data() + off + pos + 4);
                if (blockSize < 8 || pos + blockSize > relocSize)
                    break;
                const std::size_t count = (blockSize - 8) / 2;
                for (std::size_t k = 0; k < count; ++k)
                {
                    const std::uint16_t entry = rd16(buf.data() + off + pos + 8 + k * 2);
                    const std::uint16_t type  = entry >> 12;
                    const std::uint32_t rva   = pageRva + (entry & 0x0FFFu);
                    if ((type == 3 || type == 10) && rva >= txt.vAddr
                        && rva < txt.vAddr + hashLen)
                    {
                        const std::uint32_t sz = (type == 10) ? 8u : 4u;
                        for (std::uint32_t b = 0; b < sz && (rva - txt.vAddr + b) < hashLen; ++b)
                            relocOffsetsInText.insert(rva - txt.vAddr + b);
                    }
                }
                pos += blockSize;
            }
        }
    }

    std::uint64_t h = 0x14650FB0739D0383ULL ^ std::uint64_t(hashLen);
    if (relocOffsetsInText.empty())
    {
        h = hs_hash_chunk(h, buf.data() + txt.rPtr, hashLen);
    }
    else
    {
        std::vector<std::uint8_t> tmp(buf.begin() + txt.rPtr, buf.begin() + txt.rPtr + hashLen);
        for (std::uint32_t rel : relocOffsetsInText)
            tmp[rel] = 0;
        h = hs_hash_chunk(h, tmp.data(), tmp.size());
    }

    // Check trailing .text slack space [vSize, rSize) for code-cave bytes
    if (txt.rSize > txt.vSize && std::size_t(txt.rPtr) + txt.rSize <= buf.size())
    {
        for (std::size_t k = txt.vSize; k < txt.rSize; ++k)
        {
            const std::uint8_t b = buf[txt.rPtr + k];
            if (b != 0x00 && b != 0xCC && b != 0x90)
            {
                h ^= 0xCAFE'BACE'DEAD'0001ULL;
                break;
            }
        }
    }

    h = fold_pubkey_hash(h);

    res.ok        = true;
    res.hash      = splitmix64(h);
    res.text_size = hashLen;
    res.format    = "PE32+";
    return res;
}

// Hash ELF64 first executable PT_LOAD segment identically to runtime dl_iterate_phdr
TextHashResult hash_elf_text(const std::vector<std::uint8_t>& buf) {
    TextHashResult res;
    if (buf.size() < 64 || buf[0] != 0x7F || buf[1] != 'E' || buf[2] != 'L' || buf[3] != 'F')
        return res;
    if (buf[4] != 2)  // ELFCLASS64
        return res;

    const std::uint64_t e_phoff     = rd64(buf.data() + 32);
    const std::uint16_t e_phentsize = rd16(buf.data() + 54);
    const std::uint16_t e_phnum     = rd16(buf.data() + 56);
    if (e_phentsize < 56 || e_phoff + std::uint64_t(e_phentsize) * e_phnum > buf.size())
        return res;

    for (std::uint16_t i = 0; i < e_phnum; ++i)
    {
        const std::uint8_t* ph      = buf.data() + e_phoff + std::size_t(i) * e_phentsize;
        const std::uint32_t p_type  = rd32(ph + 0);
        const std::uint32_t p_flags = rd32(ph + 4);
        const std::uint64_t p_off   = rd64(ph + 8);
        const std::uint64_t p_filesz = rd64(ph + 32);

        // PT_LOAD (1), PF_X (1) and not PF_W (2)
        if (p_type == 1 && (p_flags & 1u) != 0 && (p_flags & 2u) == 0 && p_filesz > 0)
        {
            if (p_off + p_filesz > buf.size())
                return res;
            std::uint64_t h = 0x14650FB0739D0383ULL ^ p_filesz;
            h               = hs_hash_chunk(h, buf.data() + p_off, std::size_t(p_filesz));
            h               = fold_pubkey_hash(h);
            res.ok          = true;
            res.hash        = splitmix64(h);
            res.text_size   = p_filesz;
            res.format      = "ELF64";
            return res;
        }
    }
    return res;
}

std::vector<std::size_t> find_all_u64_pairs(const std::vector<std::uint8_t>& buf,
                                            std::uint64_t                    m0,
                                            std::uint64_t                    m1) {
    std::vector<std::size_t> hits;
    std::uint8_t             pat[16];
    std::memcpy(pat, &m0, 8);
    std::memcpy(pat + 8, &m1, 8);
    for (std::size_t pos = 0; pos + 16 <= buf.size();)
    {
        auto it = std::search(buf.begin() + pos, buf.end(), pat, pat + 16);
        if (it == buf.end())
            break;
        const std::size_t idx = std::size_t(it - buf.begin());
        hits.push_back(idx);
        pos = idx + 8;
    }
    return hits;
}

}  // namespace

int main(int argc, char* argv[]) {
    if (argc != 2)
    {
        std::cerr << "Usage: hs_seal <binary>\n";
        return 1;
    }
    const std::string path = argv[1];

    std::ifstream in(path, std::ios::binary);
    if (!in)
    {
        std::cerr << "[hs_seal] Failed to open: " << path << "\n";
        return 1;
    }
    std::vector<std::uint8_t> buf((std::istreambuf_iterator<char>(in)),
                                  std::istreambuf_iterator<char>());
    in.close();

    // 1. Find all SealBlock instances
    const auto sealOffsets = find_all_u64_pairs(buf, SEAL_MAGIC_0, SEAL_MAGIC_1);
    std::vector<std::size_t> validSeals;
    for (std::size_t off : sealOffsets)
    {
        if (off + sizeof(SealBlock) > buf.size())
            continue;
        SealBlock sb{};
        std::memcpy(&sb, buf.data() + off, sizeof(sb));
        if ((sb.sealed_flag == 0 || sb.sealed_flag == HS_SEALED_FLAG) && sb.net_encrypted <= 1)
            validSeals.push_back(off);
    }
    if (validSeals.empty())
    {
        std::cerr << "[hs_seal] Warning: no SealBlock found in " << path << " (skipping).\n";
        return 0;
    }

    // Read current state from first seal block (for idempotency)
    SealBlock firstSeal{};
    std::memcpy(&firstSeal, buf.data() + validSeals[0], sizeof(firstSeal));

    std::uint64_t netKey[4]    = {0, 0, 0, 0};
    std::uint64_t netEncrypted = firstSeal.net_encrypted;
    std::uint64_t netSize      = firstSeal.net_size;
    std::uint64_t netPlainHash = firstSeal.net_plain_hash;

    if (firstSeal.sealed_flag == HS_SEALED_FLAG && netEncrypted == 1)
    {
        const std::uint64_t oldHash = firstSeal.expected_text_hash ^ SEAL_HASH_OBF;
        for (std::size_t i = 0; i < 4; ++i)
            netKey[i] = firstSeal.masked_net_key[i] ^ seal_key_mask(oldHash, i);
    }
    else
    {
        // Encrypt embedded NNUE in-place if present
        const auto nnueHits = find_all_u64_pairs(buf, NNUE_HDR_MAGIC_0, NNUE_HDR_MAGIC_1);
        if (!nnueHits.empty())
        {
            const std::size_t hdrOff = nnueHits[0];
            if (hdrOff + 24 <= buf.size())
            {
                const std::uint64_t sz = rd64(buf.data() + hdrOff + 16);
                if (sz > 1024 && hdrOff + 24 + sz <= buf.size())
                {
                    netSize      = sz;
                    netPlainHash = splitmix64(
                      hs_hash_chunk(0x9E3779B97F4A7C15ULL, buf.data() + hdrOff + 24,
                                    std::min<std::size_t>(sz, 65536)));

                    std::random_device rd;
                    const std::uint64_t t =
                      std::uint64_t(std::chrono::high_resolution_clock::now().time_since_epoch().count());
                    for (std::size_t i = 0; i < 4; ++i)
                    {
                        std::uint64_t r = (std::uint64_t(rd()) << 32) ^ std::uint64_t(rd());
                        netKey[i]       = splitmix64(r ^ t ^ (netPlainHash + i * 0x9E3779B97F4A7C15ULL));
                    }

                    hs_stream_xor(buf.data() + hdrOff + 24, std::size_t(sz), netKey);
                    netEncrypted = 1;

                    // Wipe the 16-byte magic header so static scanners cannot locate the NNUE
                    const std::uint64_t wipe0 = splitmix64(netKey[0] ^ 0x1111'2222'3333'4444ULL);
                    const std::uint64_t wipe1 = splitmix64(netKey[1] ^ 0x5555'6666'7777'8888ULL);
                    std::memcpy(buf.data() + hdrOff, &wipe0, 8);
                    std::memcpy(buf.data() + hdrOff + 8, &wipe1, 8);
                }
            }
        }
    }

    // 2. Compute .text integrity hash
    TextHashResult th = hash_pe_text(buf);
    if (!th.ok)
        th = hash_elf_text(buf);
    if (!th.ok)
    {
        std::cerr << "[hs_seal] Unsupported binary format for " << path << "\n";
        return 1;
    }

    // 3. Stamp all SealBlock instances
    for (std::size_t off : validSeals)
    {
        SealBlock sb{};
        sb.magic0             = SEAL_MAGIC_0;
        sb.magic1             = SEAL_MAGIC_1;
        sb.sealed_flag        = HS_SEALED_FLAG;
        sb.expected_text_hash = th.hash ^ SEAL_HASH_OBF;
        sb.text_size          = th.text_size;
        for (std::size_t i = 0; i < 4; ++i)
            sb.masked_net_key[i] = netKey[i] ^ seal_key_mask(th.hash, i);
        sb.net_encrypted  = netEncrypted;
        sb.net_size       = netSize;
        sb.net_plain_hash = netPlainHash;
        std::memcpy(buf.data() + off, &sb, sizeof(sb));
    }

    std::ofstream out(path, std::ios::binary | std::ios::trunc);
    if (!out)
    {
        std::cerr << "[hs_seal] Failed to write: " << path << "\n";
        return 1;
    }
    out.write(reinterpret_cast<const char*>(buf.data()), std::streamsize(buf.size()));
    out.close();

    std::cout << "[hs_seal] Sealed " << path << " (" << th.format
              << ", .text=" << th.text_size << "B"
              << ", seals=" << validSeals.size()
              << ", nnue_enc=" << (netEncrypted ? "yes" : "no")
              << (netEncrypted ? (", " + std::to_string(netSize) + "B") : "") << ")\n";
    return 0;
}
