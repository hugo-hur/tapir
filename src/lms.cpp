// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (C) 2026 Hugo Hurskainen

// lms.cpp — see lms.hpp. Section and algorithm numbers are those of RFC 8554.

#include "lms.hpp"

#include "crypto.hpp"

#include <openssl/evp.h>

#include <algorithm>
#include <array>
#include <cstring>
#include <memory>
#include <stdexcept>
#include <vector>

namespace tapir::security
{
    namespace
    {
        constexpr std::size_t kN = 32;      // hash output, for every SHA-256 parameter set
        constexpr std::size_t kIdSize = 16; // the key identifier I

        // Domain separation values of sections 4.1 and 5.1.
        constexpr std::uint16_t kDPblc = 0x8080;
        constexpr std::uint16_t kDMesg = 0x8181;
        constexpr std::uint16_t kDLeaf = 0x8282;
        constexpr std::uint16_t kDIntr = 0x8383;

        struct OtsParams
        {
            unsigned w;  // bits per digit
            unsigned p;  // digits, checksum included
            unsigned ls; // left shift of the checksum
        };

        constexpr std::optional<OtsParams> OtsParamsOf(LmOtsType type) noexcept
        {
            switch (type)
            {
            case LmOtsType::Sha256N32W1:
                return OtsParams{1, 265, 7};
            case LmOtsType::Sha256N32W2:
                return OtsParams{2, 133, 6};
            case LmOtsType::Sha256N32W4:
                return OtsParams{4, 67, 4};
            case LmOtsType::Sha256N32W8:
                return OtsParams{8, 34, 0};
            }
            return std::nullopt;
        }

        constexpr std::optional<unsigned> HeightOf(LmsType type) noexcept
        {
            switch (type)
            {
            case LmsType::Sha256M32H5:
                return 5;
            case LmsType::Sha256M32H10:
                return 10;
            case LmsType::Sha256M32H15:
                return 15;
            case LmsType::Sha256M32H20:
                return 20;
            case LmsType::Sha256M32H25:
                return 25;
            }
            return std::nullopt;
        }

        inline unsigned char *U8(std::byte *p) noexcept { return reinterpret_cast<unsigned char *>(p); }

        inline void PutU32(std::byte *out, std::uint32_t v) noexcept
        {
            out[0] = static_cast<std::byte>(v >> 24);
            out[1] = static_cast<std::byte>(v >> 16);
            out[2] = static_cast<std::byte>(v >> 8);
            out[3] = static_cast<std::byte>(v);
        }
        inline void PutU16(std::byte *out, std::uint16_t v) noexcept
        {
            out[0] = static_cast<std::byte>(v >> 8);
            out[1] = static_cast<std::byte>(v);
        }
        inline std::uint32_t GetU32(const std::byte *in) noexcept
        {
            return (std::to_integer<std::uint32_t>(in[0]) << 24) | (std::to_integer<std::uint32_t>(in[1]) << 16) |
                   (std::to_integer<std::uint32_t>(in[2]) << 8) | std::to_integer<std::uint32_t>(in[3]);
        }

        // SHA-256 for very many short inputs: one context, set up once.
        class Sha256
        {
        public:
            Sha256() : ctx_(EVP_MD_CTX_new())
            {
                if (!ctx_ || EVP_DigestInit_ex(ctx_.get(), EVP_sha256(), nullptr) != 1)
                    throw CryptoError("LMS: SHA-256 is not available");
                fresh_ = true;
            }
            void Update(std::span<const std::byte> data)
            {
                Begin();
                if (!data.empty() && EVP_DigestUpdate(ctx_.get(), data.data(), data.size()) != 1)
                    throw CryptoError("LMS: SHA-256 failed");
            }
            void Final(std::byte *out)
            {
                Begin();
                unsigned int len = 0;
                if (EVP_DigestFinal_ex(ctx_.get(), U8(out), &len) != 1 || len != kN)
                    throw CryptoError("LMS: SHA-256 failed");
                fresh_ = false;
                started_ = false;
            }

        private:
            void Begin()
            {
                if (started_)
                    return;
                // The first hash uses the set-up from the constructor; every later
                // one starts the same digest again without looking it up.
                if (!fresh_ && EVP_DigestInit_ex2(ctx_.get(), nullptr, nullptr) != 1)
                    throw CryptoError("LMS: SHA-256 failed");
                started_ = true;
            }
            struct Free
            {
                void operator()(EVP_MD_CTX *c) const noexcept { EVP_MD_CTX_free(c); }
            };
            std::unique_ptr<EVP_MD_CTX, Free> ctx_;
            bool fresh_ = false;
            bool started_ = false;
        };

        // The buffer every hash of the scheme starts with:
        //   I(16) ‖ u32(q or node number) ‖ u16(index or D value) ‖ u8(j) ‖ value(32)
        // A hash takes the first 22 bytes of it, or all 55.
        constexpr std::size_t kOffNumber = 16;
        constexpr std::size_t kOffIndex = 20;
        constexpr std::size_t kOffJ = 22;
        constexpr std::size_t kOffValue = 23;
        constexpr std::size_t kHashBufSize = 55;

        struct HashBuf
        {
            std::array<std::byte, kHashBufSize> b{};
            HashBuf(std::span<const std::byte, kIdSize> id, std::uint32_t number)
            {
                std::copy(id.begin(), id.end(), b.begin());
                PutU32(b.data() + kOffNumber, number);
            }
            void Number(std::uint32_t v) noexcept { PutU32(b.data() + kOffNumber, v); }
            void Index(std::uint16_t v) noexcept { PutU16(b.data() + kOffIndex, v); }
            std::byte *value() noexcept { return b.data() + kOffValue; }
            std::span<const std::byte> prefix() const noexcept { return std::span(b).first(kOffJ); }
        };

        // Digit i of S, w bits wide (section 3.1.3).
        inline unsigned Coef(const std::byte *s, unsigned i, unsigned w) noexcept
        {
            const unsigned per_byte = 8 / w;
            const unsigned shift = 8 - (w * (i % per_byte) + w);
            return (std::to_integer<unsigned>(s[i / per_byte]) >> shift) & ((1u << w) - 1);
        }

        // Q ‖ Cksm(Q): the 34 bytes whose digits steer the hash chains (section 4.4).
        inline void AppendChecksum(std::array<std::byte, kN + 2> &q, const OtsParams &ots) noexcept
        {
            const unsigned top = (1u << ots.w) - 1;
            unsigned sum = 0;
            for (unsigned i = 0; i < kN * 8 / ots.w; ++i)
                sum += top - Coef(q.data(), i, ots.w);
            PutU16(q.data() + kN, static_cast<std::uint16_t>(sum << ots.ls));
        }
    } // namespace

    // ── parameters ───────────────────────────────────────────────────────────────

    bool LmsValid(LmsParameters params) noexcept
    {
        return HeightOf(params.lms).has_value() && OtsParamsOf(params.ots).has_value();
    }

    unsigned LmsHeight(LmsType type)
    {
        const auto h = HeightOf(type);
        if (!h)
            throw std::invalid_argument("LMS: unknown tree type");
        return *h;
    }

    std::uint64_t LmsCapacity(LmsType type) { return std::uint64_t{1} << LmsHeight(type); }

    std::size_t LmsSignatureSize(LmsParameters params)
    {
        const auto ots = OtsParamsOf(params.ots);
        if (!ots)
            throw std::invalid_argument("LMS: unknown one-time signature type");
        return 4 + 4 + kN * (ots->p + 1) + 4 + kN * LmsHeight(params.lms);
    }

    std::optional<LmsParameters> LmsParametersOf(std::span<const std::byte> public_key) noexcept
    {
        if (public_key.size() != kLmsPublicKeySize)
            return std::nullopt;
        const LmsParameters params{static_cast<LmsType>(GetU32(public_key.data())),
                                   static_cast<LmOtsType>(GetU32(public_key.data() + 4))};
        if (!LmsValid(params))
            return std::nullopt;
        return params;
    }

    std::optional<std::uint32_t> LmsSignatureNumber(std::span<const std::byte> signature) noexcept
    {
        if (signature.size() < 4)
            return std::nullopt;
        return GetU32(signature.data());
    }

    // ── verification ─────────────────────────────────────────────────────────────

    bool LmsVerify(std::span<const std::byte> public_key, std::span<const std::byte> message,
                   std::span<const std::byte> signature)
    {
        const auto params = LmsParametersOf(public_key);
        if (!params)
            return false;
        const OtsParams ots = *OtsParamsOf(params->ots);
        const unsigned height = *HeightOf(params->lms);
        if (signature.size() != LmsSignatureSize(*params))
            return false;
        const std::span<const std::byte, kIdSize> id(public_key.data() + 8, kIdSize);
        const std::byte *root = public_key.data() + 24;

        // The signature's parts. Its length is right, so every part is inside it.
        const std::byte *sig = signature.data();
        const std::uint32_t q = GetU32(sig);
        if (q >= (std::uint64_t{1} << height))
            return false;
        if (GetU32(sig + 4) != static_cast<std::uint32_t>(params->ots))
            return false;
        const std::byte *c = sig + 8;
        const std::byte *y = c + kN;
        const std::byte *after = y + kN * ots.p;
        if (GetU32(after) != static_cast<std::uint32_t>(params->lms))
            return false;
        const std::byte *path = after + 4;

        Sha256 h;
        Sha256 pub;
        HashBuf buf(id, q);

        // Q = H(I ‖ u32(q) ‖ u16(D_MESG) ‖ C ‖ message), then its checksum.
        std::array<std::byte, kN + 2> digits{};
        buf.Index(kDMesg);
        h.Update(buf.prefix());
        h.Update(std::span<const std::byte>(c, kN));
        h.Update(message);
        h.Final(digits.data());
        AppendChecksum(digits, ots);

        // Walk every chain from where the signer stopped to its end; the ends
        // together give the one-time public key (Algorithm 4b).
        const unsigned chain_end = (1u << ots.w) - 1;
        buf.Index(kDPblc);
        pub.Update(buf.prefix());
        for (unsigned i = 0; i < ots.p; ++i)
        {
            std::memcpy(buf.value(), y + kN * i, kN);
            buf.Index(static_cast<std::uint16_t>(i));
            for (unsigned j = Coef(digits.data(), i, ots.w); j < chain_end; ++j)
            {
                buf.b[kOffJ] = static_cast<std::byte>(j);
                h.Update(buf.b);
                h.Final(buf.value());
            }
            pub.Update(std::span<const std::byte>(buf.value(), kN));
        }
        std::array<std::byte, kN> node{};
        pub.Final(node.data());

        // From the leaf up to the root (Algorithm 6a).
        std::uint32_t number = (std::uint32_t{1} << height) + q;
        HashBuf up(id, number);
        up.Index(kDLeaf);
        h.Update(up.prefix());
        h.Update(node);
        h.Final(node.data());
        up.Index(kDIntr);
        for (unsigned level = 0; level < height; ++level)
        {
            const std::span<const std::byte> sibling(path + kN * level, kN);
            const bool right = (number & 1) != 0;
            number >>= 1;
            up.Number(number);
            h.Update(up.prefix());
            h.Update(right ? sibling : std::span<const std::byte>(node));
            h.Update(right ? std::span<const std::byte>(node) : sibling);
            h.Final(node.data());
        }
        return std::equal(node.begin(), node.end(), root);
    }

    // ── HSS: LMS trees in levels (RFC 8554 section 6) ────────────────────────────

    namespace
    {
        constexpr std::uint32_t kHssMaxLevels = 8; // section 6: L is 1 to 8

        // The length of the LMS signature at the start of `bytes`, read from the
        // types it carries; nothing if they are unknown or it does not fit.
        std::optional<std::size_t> LmsSignatureLengthAt(std::span<const std::byte> bytes) noexcept
        {
            if (bytes.size() < 8)
                return std::nullopt;
            const auto ots = OtsParamsOf(static_cast<LmOtsType>(GetU32(bytes.data() + 4)));
            if (!ots)
                return std::nullopt;
            const std::size_t type_at = 8 + kN * (ots->p + 1);
            if (bytes.size() < type_at + 4)
                return std::nullopt;
            const auto height = HeightOf(static_cast<LmsType>(GetU32(bytes.data() + type_at)));
            if (!height)
                return std::nullopt;
            const std::size_t len = type_at + 4 + kN * *height;
            if (bytes.size() < len)
                return std::nullopt;
            return len;
        }

        // An HSS signature cut into its parts: for each level but the last, an
        // LMS signature and the next level's public key; then the last signature.
        struct HssParts
        {
            std::vector<std::span<const std::byte>> signatures; // L of them
            std::vector<std::span<const std::byte>> keys;       // the L - 1 lower public keys
        };

        std::optional<HssParts> SplitHss(std::span<const std::byte> public_key,
                                         std::span<const std::byte> signature) noexcept
        {
            if (public_key.size() != 4 + kLmsPublicKeySize || signature.size() < 4)
                return std::nullopt;
            const std::uint32_t levels = GetU32(public_key.data());
            const std::uint32_t nspk = GetU32(signature.data());
            if (levels < 1 || levels > kHssMaxLevels || nspk + 1 != levels)
                return std::nullopt;
            HssParts parts;
            std::span<const std::byte> rest = signature.subspan(4);
            for (std::uint32_t i = 0; i <= nspk; ++i)
            {
                const auto len = LmsSignatureLengthAt(rest);
                if (!len)
                    return std::nullopt;
                parts.signatures.push_back(rest.first(*len));
                rest = rest.subspan(*len);
                if (i == nspk)
                    break;
                if (rest.size() < kLmsPublicKeySize)
                    return std::nullopt;
                parts.keys.push_back(rest.first(kLmsPublicKeySize));
                rest = rest.subspan(kLmsPublicKeySize);
            }
            if (!rest.empty())
                return std::nullopt;
            return parts;
        }
    } // namespace

    bool HssVerify(std::span<const std::byte> public_key, std::span<const std::byte> message,
                   std::span<const std::byte> signature)
    {
        const auto parts = SplitHss(public_key, signature);
        if (!parts)
            return false;
        // Each level signs the public key of the next; the last signs the message.
        std::span<const std::byte> key = public_key.subspan(4);
        for (std::size_t i = 0; i < parts->keys.size(); ++i)
        {
            if (!LmsVerify(key, parts->keys[i], parts->signatures[i]))
                return false;
            key = parts->keys[i];
        }
        return LmsVerify(key, message, parts->signatures.back());
    }

    std::optional<std::uint32_t> HssSignatureNumber(std::span<const std::byte> public_key,
                                                    std::span<const std::byte> signature) noexcept
    {
        const auto parts = SplitHss(public_key, signature);
        if (!parts)
            return std::nullopt;
        // The leaf's position across all levels: each level's q, as digits of
        // the heights below it.
        std::uint64_t number = 0;
        std::span<const std::byte> key = public_key.subspan(4);
        for (std::size_t i = 0; i < parts->signatures.size(); ++i)
        {
            const auto params = LmsParametersOf(key);
            if (!params)
                return std::nullopt;
            number = (number << LmsHeight(params->lms)) + GetU32(parts->signatures[i].data());
            if (number > 0xffffffffu)
                return std::nullopt;
            if (i < parts->keys.size())
                key = parts->keys[i];
        }
        return static_cast<std::uint32_t>(number);
    }

} // namespace tapir::security
