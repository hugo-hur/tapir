// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (C) 2026 Hugo Hurskainen

#include "tape_format.hpp"

#include "byte_writer.hpp"
#include "security.hpp"

#include <nlohmann/json.hpp>

#include <algorithm>
#include <concepts>
#include <cstdio>
#include <limits>
#include <stdexcept>
#include <utility>

namespace tapir::security
{
    namespace
    {
        using json = nlohmann::json;

        // Upper bounds for what a header may claim, so that garbage on tape cannot
        // make the reader allocate or loop without limit.
        constexpr std::size_t kMaxHeaderJson = 8u * 1024 * 1024;
        constexpr std::size_t kMaxCardSignature = 64u * 1024;
        constexpr std::size_t kMaxIssuerKey = 4u * 1024;
        constexpr std::size_t kMaxWraps = 256;

        // ── hex and base64 (strict: no whitespace, canonical padding) ────────────────

        constexpr std::string_view kHexDigits = "0123456789abcdef";
        constexpr std::string_view kB64Digits = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

        std::string ToHex(std::span<const std::byte> data)
        {
            std::string out;
            out.reserve(data.size() * 2);
            for (const std::byte b : data)
            {
                const unsigned v = std::to_integer<unsigned>(b);
                out += kHexDigits[v >> 4];
                out += kHexDigits[v & 0xf];
            }
            return out;
        }

        int HexValue(char c) noexcept
        {
            if (c >= '0' && c <= '9')
                return c - '0';
            if (c >= 'a' && c <= 'f')
                return c - 'a' + 10;
            if (c >= 'A' && c <= 'F')
                return c - 'A' + 10;
            return -1;
        }

        // Exactly out.size() bytes or failure.
        bool FromHex(std::string_view text, std::span<std::byte> out) noexcept
        {
            if (text.size() != out.size() * 2)
                return false;
            for (std::size_t i = 0; i < out.size(); ++i)
            {
                const int hi = HexValue(text[2 * i]), lo = HexValue(text[2 * i + 1]);
                if (hi < 0 || lo < 0)
                    return false;
                out[i] = static_cast<std::byte>((hi << 4) | lo);
            }
            return true;
        }

        std::string ToBase64(std::span<const std::byte> data)
        {
            std::string out;
            out.reserve((data.size() + 2) / 3 * 4);
            std::size_t i = 0;
            for (; i + 3 <= data.size(); i += 3)
            {
                const unsigned v = (std::to_integer<unsigned>(data[i]) << 16) |
                                   (std::to_integer<unsigned>(data[i + 1]) << 8) | std::to_integer<unsigned>(data[i + 2]);
                out += kB64Digits[(v >> 18) & 63];
                out += kB64Digits[(v >> 12) & 63];
                out += kB64Digits[(v >> 6) & 63];
                out += kB64Digits[v & 63];
            }
            const std::size_t rest = data.size() - i;
            if (rest == 1)
            {
                const unsigned v = std::to_integer<unsigned>(data[i]) << 16;
                out += kB64Digits[(v >> 18) & 63];
                out += kB64Digits[(v >> 12) & 63];
                out += "==";
            }
            else if (rest == 2)
            {
                const unsigned v =
                    (std::to_integer<unsigned>(data[i]) << 16) | (std::to_integer<unsigned>(data[i + 1]) << 8);
                out += kB64Digits[(v >> 18) & 63];
                out += kB64Digits[(v >> 12) & 63];
                out += kB64Digits[(v >> 6) & 63];
                out += '=';
            }
            return out;
        }

        int B64Value(char c) noexcept
        {
            if (c >= 'A' && c <= 'Z')
                return c - 'A';
            if (c >= 'a' && c <= 'z')
                return c - 'a' + 26;
            if (c >= '0' && c <= '9')
                return c - '0' + 52;
            if (c == '+')
                return 62;
            if (c == '/')
                return 63;
            return -1;
        }

        std::optional<std::vector<std::byte>> FromBase64(std::string_view text)
        {
            if (text.size() % 4 != 0)
                return std::nullopt;
            std::size_t pad = 0;
            if (!text.empty() && text.back() == '=')
                pad = (text[text.size() - 2] == '=') ? 2 : 1;

            std::vector<std::byte> out;
            out.reserve(text.size() / 4 * 3);
            for (std::size_t i = 0; i < text.size(); i += 4)
            {
                const bool last = (i + 4 == text.size());
                const std::size_t digits = last ? 4 - pad : 4;
                unsigned v = 0;
                for (std::size_t j = 0; j < 4; ++j)
                {
                    int d = 0;
                    if (j < digits)
                    {
                        d = B64Value(text[i + j]);
                        if (d < 0)
                            return std::nullopt;
                    }
                    else if (text[i + j] != '=')
                        return std::nullopt;
                    v = (v << 6) | static_cast<unsigned>(d);
                }
                // Bits that do not belong to a byte must be zero, so that every
                // byte string has exactly one spelling.
                if ((digits == 2 && (v & 0xffffu) != 0) || (digits == 3 && (v & 0xffu) != 0))
                    return std::nullopt;
                out.push_back(static_cast<std::byte>((v >> 16) & 0xff));
                if (digits >= 3)
                    out.push_back(static_cast<std::byte>((v >> 8) & 0xff));
                if (digits == 4)
                    out.push_back(static_cast<std::byte>(v & 0xff));
            }
            return out;
        }

        // ── reading typed fields out of JSON ─────────────────────────────────────────
        //
        // Every getter clears `ok` when its field is missing or not of the expected
        // form, and returns something harmless. The caller reads all fields and
        // looks at `ok` once.
        class Fields
        {
        public:
            Fields(const json *object, bool &ok) : o_(object && object->is_object() ? object : nullptr), ok_(ok)
            {
                if (!o_)
                    ok_ = false;
            }

            const json *Find(const char *key) const
            {
                if (!o_)
                    return nullptr;
                const auto it = o_->find(key);
                if (it == o_->end())
                {
                    ok_ = false;
                    return nullptr;
                }
                return &*it;
            }

            template <std::unsigned_integral T>
            T Uint(const char *key) const
            {
                const json *v = Find(key);
                if (!v || !v->is_number_unsigned() || v->get<std::uint64_t>() > std::numeric_limits<T>::max())
                {
                    ok_ = false;
                    return 0;
                }
                return static_cast<T>(v->get<std::uint64_t>());
            }

            std::string_view String(const char *key) const
            {
                const json *v = Find(key);
                if (!v || !v->is_string())
                {
                    ok_ = false;
                    return {};
                }
                return v->get_ref<const std::string &>();
            }

            void Hex(const char *key, std::span<std::byte> out) const
            {
                if (!FromHex(String(key), out))
                    ok_ = false;
            }

            // Base64 of exactly out.size() bytes.
            void Base64(const char *key, std::span<std::byte> out) const
            {
                const auto bytes = FromBase64(String(key));
                if (!bytes || bytes->size() != out.size())
                {
                    ok_ = false;
                    return;
                }
                std::copy(bytes->begin(), bytes->end(), out.begin());
            }

            // Base64 of 1 … max bytes.
            std::vector<std::byte> Base64Var(const char *key, std::size_t max) const
            {
                auto bytes = FromBase64(String(key));
                if (!bytes || bytes->empty() || bytes->size() > max)
                {
                    ok_ = false;
                    return {};
                }
                return std::move(*bytes);
            }

            Fields Object(const char *key) const { return Fields(Find(key), ok_); }

        private:
            const json *o_;
            bool &ok_;
        };

        // ── JSON form of the records ─────────────────────────────────────────────────

        json SignatureJson(const CardSignature &s) { return {{"number", s.number}, {"sig", ToBase64(s.bytes)}}; }

        CardSignature SignatureFromJson(const Fields &f)
        {
            CardSignature s;
            s.number = f.Uint<std::uint32_t>("number");
            s.bytes = f.Base64Var("sig", kMaxCardSignature);
            return s;
        }

        json GenesisJson(const TapeGenesis &g)
        {
            json wraps = json::array();
            for (const KeyWrap &w : g.keys.wraps)
                wraps.push_back({{"recipient", ToHex(w.recipient)},
                                 {"C", ToBase64(w.C)},
                                 {"E", ToBase64(w.E)},
                                 {"W", ToBase64(w.sealed)}});
            return {
                {"scheme", kSchemeId},
                {"volume_uuid", UuidToString(g.uuid)},
                {"issuer", {{"scheme", static_cast<unsigned>(g.issuer.scheme)}, {"key", ToBase64(g.issuer.key)}}},
                {"key_list_sha256", ToHex(g.key_list_hash)},
                {"tape_pub", {{"mlkem1024", ToBase64(g.keys.tape_pub.mlkem)}, {"p521", ToBase64(g.keys.tape_pub.p521)}}},
                {"wraps", std::move(wraps)},
                {"signature", SignatureJson(g.signature)},
            };
        }

        TapeGenesis GenesisFromFields(const Fields &f, bool &ok)
        {
            TapeGenesis g;
            if (f.String("scheme") != kSchemeId)
                ok = false; // a scheme this build does not know how to read
            if (const auto uuid = UuidFromString(f.String("volume_uuid")))
                g.uuid = *uuid;
            else
                ok = false;

            const Fields issuer = f.Object("issuer");
            g.issuer.scheme = static_cast<CardSignatureScheme>(issuer.Uint<std::uint8_t>("scheme"));
            g.issuer.key = issuer.Base64Var("key", kMaxIssuerKey);

            f.Hex("key_list_sha256", g.key_list_hash);
            const Fields tape_pub = f.Object("tape_pub");
            tape_pub.Base64("mlkem1024", g.keys.tape_pub.mlkem);
            tape_pub.Base64("p521", g.keys.tape_pub.p521);

            const json *wraps = f.Find("wraps");
            if (!wraps || !wraps->is_array() || wraps->empty() || wraps->size() > kMaxWraps)
                ok = false;
            else
                for (const json &item : *wraps)
                {
                    const Fields wf(&item, ok);
                    KeyWrap w;
                    wf.Hex("recipient", w.recipient);
                    wf.Base64("C", w.C);
                    wf.Base64("E", w.E);
                    wf.Base64("W", w.sealed);
                    g.keys.wraps.push_back(w);
                }

            g.signature = SignatureFromJson(f.Object("signature"));
            return g;
        }

        json HeaderJson(const SessionHeader &h)
        {
            return {
                {"format", kHeaderMagic},
                {"gen", h.session.generation},
                {"data_tape_file", h.data_tape_file},
                {"block_factor", h.block_factor},
                {"genesis", GenesisJson(h.genesis)},
                {"session",
                 {{"prev", ToHex(h.session.prev)},
                  {"signer_pub", ToBase64(h.session.signer_pub)},
                  {"certificate", SignatureJson(h.session.certificate)},
                  {"C", ToBase64(h.session.C)},
                  {"E", ToBase64(h.session.E)}}},
                {"signature", ToBase64(h.signature)},
            };
        }

        // Where the JSON of a header sits: after the line "tapir-session-v2 <n>\n".
        struct HeaderExtent
        {
            std::size_t json_begin = 0;
            std::size_t json_size = 0;
        };

        std::optional<HeaderExtent> ParseHeaderLine(std::span<const std::byte> block)
        {
            const std::size_t magic = kHeaderMagic.size();
            if (block.size() < magic + 3)
                return std::nullopt;
            for (std::size_t i = 0; i < magic; ++i)
                if (block[i] != static_cast<std::byte>(kHeaderMagic[i]))
                    return std::nullopt;
            if (block[magic] != std::byte{' '})
                return std::nullopt;

            std::size_t pos = magic + 1, size = 0, digits = 0;
            for (; pos < block.size() && digits < 9; ++pos, ++digits)
            {
                const unsigned c = std::to_integer<unsigned>(block[pos]);
                if (c < '0' || c > '9')
                    break;
                if (digits == 0 && c == '0')
                    return std::nullopt; // no leading zero, and never an empty header
                size = size * 10 + (c - '0');
            }
            if (digits == 0 || pos >= block.size() || block[pos] != std::byte{'\n'})
                return std::nullopt;
            if (size > kMaxHeaderJson)
                return std::nullopt;
            return HeaderExtent{pos + 1, size};
        }

        // ── frames ───────────────────────────────────────────────────────────────────

        std::array<std::byte, kGcmNonceSize> FrameNonce(std::uint64_t k) noexcept
        {
            std::array<std::byte, kGcmNonceSize> nonce{};
            for (std::size_t i = 0; i < 8; ++i)
                nonce[4 + i] = static_cast<std::byte>((k >> (56 - 8 * i)) & 0xffu);
            return nonce;
        }

        std::vector<std::byte> FrameAad(const TapeUuid &uuid, std::uint64_t generation, std::uint64_t k, bool last)
        {
            ByteWriter w(64);
            w.Label("tapir/v2/blk").Bytes(uuid).U64(generation).U64(k).U8(last ? 1 : 0);
            return w.Take();
        }

        Hash NodeHash(const Hash &left, const Hash &right)
        {
            const std::array<std::byte, 1> tag{std::byte{0x01}};
            return Sha256OfParts({tag, left, right});
        }
    } // namespace

    // ── UUID text form ───────────────────────────────────────────────────────────

    std::string UuidToString(const TapeUuid &uuid)
    {
        const std::string hex = ToHex(uuid);
        std::string out;
        out.reserve(36);
        for (std::size_t i = 0; i < hex.size(); ++i)
        {
            if (i == 8 || i == 12 || i == 16 || i == 20)
                out += '-';
            out += hex[i];
        }
        return out;
    }

    std::optional<TapeUuid> UuidFromString(std::string_view text)
    {
        try
        {
            // Parsing keeps the bytes as written; only UuidV4's other constructors set version bits.
            return TapeUuid(UuidV4(text));
        }
        catch (const std::invalid_argument &)
        {
            return std::nullopt;
        }
    }

    // ── frames ───────────────────────────────────────────────────────────────────

    void SealFrame(std::span<const std::byte, kKeySize> data_key, const TapeUuid &uuid, std::uint64_t generation,
                   std::uint64_t k, bool last, std::span<const std::byte> plaintext, std::span<std::byte> block)
    {
        if (k == 0)
            throw std::invalid_argument("SealFrame: block 0 of a data file is a header block, not a frame");
        if (block.size() != plaintext.size() + kGcmTagSize)
            throw std::invalid_argument("SealFrame: the block must be the plaintext size plus the tag");
        AesGcmSeal(data_key, FrameNonce(k), FrameAad(uuid, generation, k, last), plaintext, block);
    }

    bool OpenFrame(std::span<const std::byte, kKeySize> data_key, const TapeUuid &uuid, std::uint64_t generation,
                   std::uint64_t k, bool last, std::span<const std::byte> block, std::span<std::byte> plaintext)
    {
        if (k == 0 || block.size() < kGcmTagSize || plaintext.size() != block.size() - kGcmTagSize)
        {
            SecureWipe(plaintext);
            return false;
        }
        return AesGcmOpen(data_key, FrameNonce(k), FrameAad(uuid, generation, k, last), block, plaintext);
    }

    FrameKind OpenFrameAny(std::span<const std::byte, kKeySize> data_key, const TapeUuid &uuid,
                           std::uint64_t generation, std::uint64_t k, std::span<const std::byte> block,
                           std::span<std::byte> plaintext)
    {
        if (OpenFrame(data_key, uuid, generation, k, false, block, plaintext))
            return FrameKind::Data;
        if (OpenFrame(data_key, uuid, generation, k, true, block, plaintext))
            return FrameKind::LastData;
        return FrameKind::Damaged;
    }

    // ── hash tree ────────────────────────────────────────────────────────────────

    Hash LeafHash(std::uint64_t k, std::span<const std::byte> tape_block)
    {
        ByteWriter prefix(9);
        prefix.U8(0x00).U64(k);
        return Sha256OfParts({prefix.View(), tape_block});
    }

    void MerkleBuilder::Add(const Hash &leaf)
    {
        // Like adding one to a binary number: a full subtree at a level joins the
        // newcomer and carries one level up.
        Hash carry = leaf;
        std::size_t level = 0;
        for (; level < levels_.size() && levels_[level]; ++level)
        {
            carry = NodeHash(*levels_[level], carry);
            levels_[level].reset();
        }
        if (level == levels_.size())
            levels_.emplace_back(carry);
        else
            levels_[level] = carry;
        ++count_;
    }

    Hash MerkleBuilder::Root() const
    {
        if (count_ == 0)
            throw std::logic_error("MerkleBuilder::Root: no leaves");
        // From the smallest subtree up: an odd one out moves up unchanged until
        // it meets a larger subtree on its left.
        std::optional<Hash> acc;
        for (const std::optional<Hash> &level : levels_)
            if (level)
                acc = acc ? NodeHash(*level, *acc) : *level;
        return *acc;
    }

    // ── header blocks ────────────────────────────────────────────────────────────

    Hash EncapsulationHash(const SessionRecord &session) { return Sha256OfParts({session.C, session.E}); }

    std::vector<std::byte> HeaderMessage(const TapeUuid &uuid, std::uint64_t generation, std::uint32_t data_tape_file,
                                         std::uint32_t block_factor, const Hash &encapsulation_hash,
                                         const Hash &genesis_hash)
    {
        // No label here: SignHeader and VerifyHeaderSignature put "tapir/v2/header" in front.
        ByteWriter w;
        w.Bytes(uuid).U64(generation).U32(data_tape_file).U32(block_factor);
        w.Bytes(encapsulation_hash).Bytes(genesis_hash);
        return w.Take();
    }

    SessionHeader MakeHeader(const TapeGenesis &genesis, const WriteSession &session, std::uint32_t data_tape_file,
                             std::uint32_t block_factor)
    {
        if (session.uuid != genesis.uuid)
            throw std::invalid_argument("MakeHeader: the session belongs to another tape");
        if (block_factor == 0)
            throw std::invalid_argument("MakeHeader: the blocking factor must not be zero");

        SessionHeader header;
        header.genesis = genesis;
        header.session = session.record;
        header.data_tape_file = data_tape_file;
        header.block_factor = block_factor;
        header.signature =
            SignHeader(session, HeaderMessage(genesis.uuid, session.record.generation, data_tape_file, block_factor,
                                              EncapsulationHash(session.record), GenesisHash(genesis)));
        return header;
    }

    std::vector<std::byte> EncodeHeader(const SessionHeader &header)
    {
        const std::size_t block = BlockBytes(header.block_factor);
        if (block == 0)
            throw std::invalid_argument("EncodeHeader: the blocking factor must not be zero");

        const std::string body = HeaderJson(header).dump();
        if (body.size() > kMaxHeaderJson)
            throw std::length_error("EncodeHeader: the header is too large");
        std::string text(kHeaderMagic);
        text += ' ';
        text += std::to_string(body.size());
        text += '\n';
        text += body;

        std::vector<std::byte> out((text.size() + block - 1) / block * block); // zero-filled
        std::transform(text.begin(), text.end(), out.begin(), [](char c) { return static_cast<std::byte>(c); });
        return out;
    }

    std::optional<std::size_t> HeaderLength(std::span<const std::byte> first_block)
    {
        const auto extent = ParseHeaderLine(first_block);
        if (!extent)
            return std::nullopt;
        return extent->json_begin + extent->json_size;
    }

    std::optional<SessionHeader> DecodeHeader(std::span<const std::byte> bytes)
    {
        const auto extent = ParseHeaderLine(bytes);
        if (!extent || bytes.size() < extent->json_begin + extent->json_size)
            return std::nullopt;
        const char *begin = reinterpret_cast<const char *>(bytes.data()) + extent->json_begin;
        const json root = json::parse(begin, begin + extent->json_size, nullptr, /*allow_exceptions=*/false);
        if (root.is_discarded())
            return std::nullopt;

        bool ok = true;
        const Fields f(&root, ok);
        if (f.String("format") != kHeaderMagic)
            ok = false;

        SessionHeader h;
        h.session.generation = f.Uint<std::uint64_t>("gen");
        h.data_tape_file = f.Uint<std::uint32_t>("data_tape_file");
        h.block_factor = f.Uint<std::uint32_t>("block_factor");
        h.genesis = GenesisFromFields(f.Object("genesis"), ok);

        const Fields s = f.Object("session");
        s.Hex("prev", h.session.prev);
        s.Base64("signer_pub", h.session.signer_pub);
        h.session.certificate = SignatureFromJson(s.Object("certificate"));
        s.Base64("C", h.session.C);
        s.Base64("E", h.session.E);
        h.signature = f.Base64Var("signature", kMaxCardSignature);

        if (!ok || h.block_factor == 0 || h.session.generation == 0)
            return std::nullopt;
        return h;
    }

    HeaderStatus VerifyHeader(const SessionHeader &header)
    {
        if (!VerifyGenesis(header.genesis))
            return HeaderStatus::BadGenesis;
        if (!VerifySessionRecord(header.genesis.issuer, header.genesis.uuid, header.session))
            return HeaderStatus::BadSessionCertificate;
        const auto message =
            HeaderMessage(header.genesis.uuid, header.session.generation, header.data_tape_file, header.block_factor,
                          EncapsulationHash(header.session), GenesisHash(header.genesis));
        if (!VerifyHeaderSignature(header.session, message, header.signature))
            return HeaderStatus::BadSignature;
        return HeaderStatus::Ok;
    }

    std::string GenesisToJson(const TapeGenesis &genesis) { return GenesisJson(genesis).dump(); }

    std::optional<TapeGenesis> GenesisFromJson(std::string_view text)
    {
        const json root = json::parse(text.begin(), text.end(), nullptr, /*allow_exceptions=*/false);
        if (root.is_discarded())
            return std::nullopt;
        bool ok = true;
        TapeGenesis genesis = GenesisFromFields(Fields(&root, ok), ok);
        if (!ok)
            return std::nullopt;
        return genesis;
    }

    // ── statement ────────────────────────────────────────────────────────────────

    std::vector<std::byte> StatementBytes(const Statement &s)
    {
        ByteWriter w(320);
        w.Label("tapir/v2/session").Bytes(s.uuid).U64(s.generation).U32(s.data_tape_file).U32(s.block_factor);
        w.U64(s.block_count).Bytes(s.encapsulation_hash).Bytes(s.root).Bytes(s.entries_hash).Bytes(s.tags_hash);
        w.Bytes(s.genesis_hash).U64(static_cast<std::uint64_t>(s.claimed_time)).Bytes(s.prev);
        return w.Take();
    }

    Hash StatementHash(const Statement &statement) { return Sha256Of(StatementBytes(statement)); }

    // ── the chain ────────────────────────────────────────────────────────────────

    ChainResult VerifyChain(const TapeChain &chain)
    {
        if (!VerifyGenesis(chain.genesis))
            return ChainResult{ChainStatus::BadGenesis, 0};

        const TapeUuid &uuid = chain.genesis.uuid;
        const Hash genesis_hash = GenesisHash(chain.genesis);

        // The links: cheap hashing, no signatures.
        Hash tip = genesis_hash; // hash of the newest statement seen so far
        std::uint64_t last_generation = 0;
        for (std::size_t i = 0; i < chain.statements.size(); ++i)
        {
            const Statement &s = chain.statements[i];
            if (s.uuid != uuid || s.genesis_hash != genesis_hash)
                return ChainResult{ChainStatus::WrongTape, i};
            if (s.prev != tip)
                return ChainResult{ChainStatus::BrokenLink, i};
            if (s.generation <= last_generation)
                return ChainResult{ChainStatus::BadOrder, i};
            last_generation = s.generation;
            tip = StatementHash(s);
        }

        // The one signature that makes the links mean something.
        std::uint32_t last_number = chain.genesis.signature.number;
        if (!chain.statements.empty())
        {
            const std::size_t i = chain.statements.size() - 1;
            const Statement &last = chain.statements[i];
            if (!chain.newest)
                return ChainResult{ChainStatus::MissingSession, i};
            const SessionRecord &session = *chain.newest;
            if (session.generation != last.generation || session.prev != last.prev ||
                EncapsulationHash(session) != last.encapsulation_hash)
                return ChainResult{ChainStatus::SessionMismatch, i};
            if (!VerifySessionRecord(chain.genesis.issuer, uuid, session))
                return ChainResult{ChainStatus::BadSessionCertificate, i};
            if (!VerifyStatementSignature(session, tip, chain.newest_signature))
                return ChainResult{ChainStatus::BadStatementSignature, i};
            // The card numbers its signatures; a session certified "before" its own tape start is a lie.
            if (session.certificate.number <= last_number)
                return ChainResult{ChainStatus::BadSignatureOrder, i};
            last_number = session.certificate.number;
        }

        if (chain.final_signature)
        {
            if (!VerifyFinal(chain.genesis.issuer, uuid, tip, *chain.final_signature))
                return ChainResult{ChainStatus::BadFinal, 0};
            if (chain.final_signature->number <= last_number)
                return ChainResult{ChainStatus::BadSignatureOrder, 0};
        }
        return ChainResult{ChainStatus::Ok, 0};
    }

} // namespace tapir::security
