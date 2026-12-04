// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (C) 2026 Hugo Hurskainen

#include "tape_format.hpp"

#include "byte_writer.hpp"
#include "json_codec.hpp"
#include "security.hpp"
#include "tape.hpp"

#include <algorithm>
#include <concepts>
#include <cstdio>
#include <limits>
#include <stdexcept>
#include <utility>

namespace tapir::security
{
    using namespace detail; // the shared JSON helpers (json_codec.hpp)

    namespace
    {
        // Upper bound for what a header may claim (see also json_codec.hpp).
        constexpr std::size_t kMaxHeaderJson = 8u * 1024 * 1024;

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
                  {"start_signature", SignatureJson(h.session.start_signature)},
                  {"C", ToBase64(h.session.C)},
                  {"E", ToBase64(h.session.E)}}},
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

    namespace
    {
        // Root of the RFC 6962 tree over a run of leaf hashes (not empty).
        Hash RootOf(std::span<const Hash> leaves)
        {
            MerkleBuilder tree;
            for (const Hash &leaf : leaves)
                tree.Add(leaf);
            return tree.Root();
        }

        // The largest power of two smaller than n (n > 1): where RFC 6962 splits a tree.
        std::size_t SplitPoint(std::size_t n)
        {
            std::size_t k = 1;
            while (k * 2 < n)
                k *= 2;
            return k;
        }
    } // namespace

    std::vector<Hash> MerkleInclusionPath(std::span<const Hash> leaves, std::uint64_t index)
    {
        if (index >= leaves.size())
            throw std::out_of_range("MerkleInclusionPath: no such leaf");
        // PATH(m, D[n]) of the RFC, walked from the top; the hashes come out
        // highest first and are turned round at the end.
        std::vector<Hash> path;
        auto m = static_cast<std::size_t>(index);
        while (leaves.size() > 1)
        {
            const std::size_t k = SplitPoint(leaves.size());
            if (m < k)
            {
                path.push_back(RootOf(leaves.subspan(k)));
                leaves = leaves.first(k);
            }
            else
            {
                path.push_back(RootOf(leaves.first(k)));
                leaves = leaves.subspan(k);
                m -= k;
            }
        }
        std::reverse(path.begin(), path.end());
        return path;
    }

    bool VerifyMerkleInclusion(const Hash &leaf, std::uint64_t index, std::uint64_t tree_size,
                               std::span<const Hash> path, const Hash &root)
    {
        if (index >= tree_size)
            return false;
        std::uint64_t fn = index, sn = tree_size - 1;
        Hash r = leaf;
        for (const Hash &p : path)
        {
            if (sn == 0)
                return false; // more hashes than the tree has levels
            if ((fn & 1) != 0 || fn == sn)
            {
                r = NodeHash(p, r);
                // A node that was moved up unchanged has no sibling on those levels.
                while ((fn & 1) == 0 && fn != 0)
                {
                    fn >>= 1;
                    sn >>= 1;
                }
            }
            else
            {
                r = NodeHash(r, p);
            }
            fn >>= 1;
            sn >>= 1;
        }
        return sn == 0 && r == root;
    }

    // ── header blocks ────────────────────────────────────────────────────────────

    SessionHeader MakeHeader(const TapeGenesis &genesis, const WriteSession &session)
    {
        if (session.uuid != genesis.uuid)
            throw std::invalid_argument("MakeHeader: the session belongs to another tape");
        if (session.block_factor == 0)
            throw std::invalid_argument("MakeHeader: the blocking factor must not be zero");

        SessionHeader header;
        header.genesis = genesis;
        header.session = session.record;
        header.data_tape_file = session.data_tape_file;
        header.block_factor = session.block_factor;
        return header;
    }

    // The tape layer recognises an encrypted tape's data file by this line's start,
    // without the encryption code (tape.hpp).
    static_assert(kEncryptedDataMagic.size() == kHeaderMagic.size() + 1 &&
                  kEncryptedDataMagic.starts_with(kHeaderMagic) && kEncryptedDataMagic.back() == ' ');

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
        h.session.start_signature = SignatureFromJson(s.Object("start_signature"));
        s.Base64("C", h.session.C);
        s.Base64("E", h.session.E);

        if (!ok || h.block_factor == 0 || h.session.generation == 0)
            return std::nullopt;
        return h;
    }

    HeaderStatus VerifyHeader(const SessionHeader &header)
    {
        if (!VerifyGenesis(header.genesis))
            return HeaderStatus::BadGenesis;
        if (!VerifySessionStart(header.genesis, header.session, header.data_tape_file, header.block_factor))
            return HeaderStatus::BadSessionStart;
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

    std::vector<std::byte> StatementBodyBytes(const Statement &s)
    {
        ByteWriter w(256);
        w.Label("tapir/v2/statement-body").U32(s.data_tape_file).U32(s.block_factor).U64(s.block_count);
        w.Bytes(s.encapsulation_hash).Bytes(s.root).Bytes(s.entries_hash).Bytes(s.tags_hash);
        w.Bytes(s.genesis_hash).U64(static_cast<std::uint64_t>(s.claimed_time));
        return w.Take();
    }

    Hash StatementBodyHash(const Statement &statement) { return Sha256Of(StatementBodyBytes(statement)); }

    Hash StatementHash(const Statement &statement)
    {
        return StatementHashOf(statement.uuid, statement.generation, statement.prev, StatementBodyHash(statement));
    }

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

        // Every session was started by the card as its statement says: this
        // number, continuing from this prev, as this tape file with this blocking
        // factor and this encapsulation. The card numbers its signatures, and
        // each session starts after the one before it has ended.
        std::uint32_t last_number = chain.genesis.signature.number;
        if (chain.start_signatures.size() != chain.statements.size())
            return ChainResult{ChainStatus::MissingSignature,
                               std::min(chain.start_signatures.size(), chain.statements.size())};
        for (std::size_t i = 0; i < chain.statements.size(); ++i)
        {
            const Statement &s = chain.statements[i];
            const CardSignature &start = chain.start_signatures[i];
            const Hash fields = SessionFieldsHash(s.data_tape_file, s.block_factor, s.encapsulation_hash, genesis_hash);
            if (!VerifyCardSignature(chain.genesis.issuer, SessionStartMessage(uuid, s.generation, s.prev, fields),
                                     start))
                return ChainResult{ChainStatus::BadStartSignature, i};
            if (start.number <= last_number)
                return ChainResult{ChainStatus::BadSignatureOrder, i};
            last_number = start.number;
        }

        // The signature that makes the links mean something.
        if (!chain.statements.empty())
        {
            const std::size_t i = chain.statements.size() - 1;
            const Statement &last = chain.statements[i];
            if (!chain.newest_signature)
                return ChainResult{ChainStatus::MissingSignature, i};
            const CardSignature &signature = *chain.newest_signature;
            if (!VerifyStatementSignature(chain.genesis.issuer, uuid, last.generation, tip, signature))
                return ChainResult{ChainStatus::BadStatementSignature, i};
            // The card numbers its signatures; a statement signed "before" its own tape start is a lie.
            if (signature.number <= last_number)
                return ChainResult{ChainStatus::BadSignatureOrder, i};
            last_number = signature.number;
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
