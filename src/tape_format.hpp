// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (C) 2026 Hugo Hurskainen

// tape_format.hpp — what an encrypted data file and its statement look like.
//
// This layer defines bytes, not I/O: it turns the keys and records of
// tape_keys.hpp into tape blocks and back. Nothing here touches a drive, tar or
// the manifest; Tape and Index will call it.
//
// One encrypted data file (one write session) on tape:
//
//     block 0 … h−1   header blocks, plaintext    who wrote it and how to open it
//     block h … m     frames, AES-256-GCM         the tar stream, cut into pieces
//
//   * Every tape block has the same size B = block_factor × 512, as today.
//   * A frame carries P = B − 16 bytes of the tar stream plus the 16-byte GCM
//     tag. Its nonce and associated data contain the tape, the session and its
//     block number, so a frame only opens at the place it was written for, and
//     the last frame is marked, so a file cut short is noticed.
//   * A hash tree over all blocks, header included, gives one root. The
//     session's statement holds that root and the hash of the statement before
//     it, and is signed by the issuer card. One signature on the newest
//     statement therefore covers every block of every session back to the tape
//     start, and a verifier needs nothing but the tape.
//
// The header is as many whole blocks as it needs. It usually fits in one, but it
// holds three signatures and a wrap per opening card, which is more than a small
// blocking factor can take.

#ifndef TAPIR_TAPE_FORMAT_HPP
#define TAPIR_TAPE_FORMAT_HPP

#include "card.hpp"
#include "crypto.hpp"
#include "tape_keys.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace tapir::security
{
    // Names the algorithms of a tape, so a later change can be told apart.
    inline constexpr std::string_view kSchemeId = "mlkem1024-ecdh-p384-sha3-256+aes-256-gcm+slh-dsa-sha2-256s/v1";

    // First line of a header block.
    inline constexpr std::string_view kHeaderMagic = "tapir-session-v2";

    // ── block sizes ──────────────────────────────────────────────────────────────
    constexpr std::size_t BlockBytes(std::uint32_t block_factor) noexcept
    {
        return static_cast<std::size_t>(block_factor) * 512;
    }
    // Tar-stream bytes carried by one frame.
    constexpr std::size_t FramePlainBytes(std::uint32_t block_factor) noexcept
    {
        return BlockBytes(block_factor) - kGcmTagSize;
    }

    // ── UUID text form ───────────────────────────────────────────────────────────
    // "f47ac10b-58cc-4372-a567-0e02b2c3d479", as the manifest's volume_uuid.
    std::string UuidToString(const TapeUuid &uuid);
    std::optional<TapeUuid> UuidFromString(std::string_view text);

    // ── frames ───────────────────────────────────────────────────────────────────
    //
    //   nonce = 00 00 00 00 ‖ k                       (k = the block's number in the data file)
    //   AAD   = "tapir/v2/blk" ‖ uuid ‖ generation ‖ k ‖ last
    //   block = AES-256-GCM(data key, nonce, AAD, plaintext) ‖ tag
    //
    // The data key belongs to one session and k never repeats within a data
    // file, so a nonce is never used twice under one key.

    // `block.size()` must be `plaintext.size() + kGcmTagSize`. A last frame that
    // is not full is padded with zero bytes by the caller; tar ends in zero
    // blocks anyway. `k` must not be 0: block 0 is always a header block.
    void SealFrame(std::span<const std::byte, kKeySize> data_key, const TapeUuid &uuid, std::uint64_t generation,
                   std::uint64_t k, bool last, std::span<const std::byte> plaintext, std::span<std::byte> block);

    // False if the block is damaged, was written for another place, or `last` is
    // not what the writer said. `plaintext` is wiped in that case.
    [[nodiscard]] bool OpenFrame(std::span<const std::byte, kKeySize> data_key, const TapeUuid &uuid,
                                 std::uint64_t generation, std::uint64_t k, bool last,
                                 std::span<const std::byte> block, std::span<std::byte> plaintext);

    // For recovery without a manifest, where the reader does not know which
    // frame is the last one: tries both.
    enum class FrameKind
    {
        Damaged,
        Data,
        LastData,
    };
    [[nodiscard]] FrameKind OpenFrameAny(std::span<const std::byte, kKeySize> data_key, const TapeUuid &uuid,
                                         std::uint64_t generation, std::uint64_t k,
                                         std::span<const std::byte> block, std::span<std::byte> plaintext);

    // ── hash tree over the blocks of a data file ─────────────────────────────────
    //
    //   leaf_k = H(0x00 ‖ k ‖ tape block k)          k = 0 … m, header blocks included
    //   node   = H(0x01 ‖ left ‖ right)              an odd node moves up unchanged
    //
    // This is the Merkle tree of RFC 6962 (Certificate Transparency), section
    // 2.1, over the entries  k ‖ tape block k  with k as 8 bytes, big-endian: the
    // same leaf and node prefixes and the same shape. Its standard inclusion
    // proofs therefore apply as they are (below). The tests hold the published
    // Certificate Transparency test values.
    //
    // Built while streaming: MerkleBuilder keeps one hash per tree level.
    Hash LeafHash(std::uint64_t k, std::span<const std::byte> tape_block);

    class MerkleBuilder
    {
    public:
        void Add(const Hash &leaf);
        std::uint64_t count() const noexcept { return count_; }
        // The root over the leaves added so far. Throws std::logic_error when empty.
        Hash Root() const;

    private:
        std::vector<std::optional<Hash>> levels_; // levels_[i]: root of a full subtree of 2^i leaves
        std::uint64_t count_ = 0;
    };

    // Inclusion proof, RFC 6962 section 2.1.1: the hashes that lead from leaf
    // `index` up to the root of the tree over `leaves`, lowest first. With it,
    // one block is shown to belong to a signed statement without the other
    // blocks. Recomputes subtree roots from the leaves, so it costs a pass over
    // all of them. Throws std::out_of_range if `index` is not a leaf.
    std::vector<Hash> MerkleInclusionPath(std::span<const Hash> leaves, std::uint64_t index);

    // Check such a proof (the algorithm of RFC 9162 section 2.1.3.2): true only
    // if `leaf` is leaf number `index` of a tree of `tree_size` leaves with this
    // root. Take `tree_size` and `root` from the same signed statement (its
    // block count and root): a root alone does not fix the size of its tree.
    [[nodiscard]] bool VerifyMerkleInclusion(const Hash &leaf, std::uint64_t index, std::uint64_t tree_size,
                                             std::span<const Hash> path, const Hash &root);

    // ── header blocks ────────────────────────────────────────────────────────────
    //
    // Everything needed to attribute and open one data file even if every
    // manifest is lost: the tape-start record with the wraps, and this session's
    // number, encapsulation and start signature. The issuer card made that
    // signature before the first block was written; it covers the tape, the
    // session number, what the session continues from, this tape file number,
    // the blocking factor and the encapsulation (SessionStartMessage in card.hpp).
    //
    // On tape: the line "tapir-session-v2 <length of the JSON>\n", the JSON, then
    // zero bytes up to a whole number of blocks.
    struct SessionHeader
    {
        TapeGenesis genesis;
        SessionRecord session;
        std::uint32_t data_tape_file = 0;
        std::uint32_t block_factor = 0;
    };

    // The header of a session's data file. Nothing is signed here: the start
    // signature is already in the session.
    SessionHeader MakeHeader(const TapeGenesis &genesis, const WriteSession &session);

    // The header as whole tape blocks (a multiple of BlockBytes(header.block_factor)).
    std::vector<std::byte> EncodeHeader(const SessionHeader &header);

    // Given the first block of a data file: how many bytes from its start hold
    // the header (magic line and JSON, without the padding). Empty if the block
    // does not start a tapir-session-v2 header.
    std::optional<std::size_t> HeaderLength(std::span<const std::byte> first_block);

    // Parse a header from the start of a data file; `bytes` must hold at least
    // HeaderLength() bytes. Empty if it is malformed. Checks form only: call
    // VerifyHeader for the signatures.
    std::optional<SessionHeader> DecodeHeader(std::span<const std::byte> bytes);

    enum class HeaderStatus
    {
        Ok,
        BadGenesis,      // the issuer card's tape-start signature does not verify
        BadSessionStart, // the issuer card did not start this session, as this tape file, for this tape
    };
    // Checks the two signatures of a header. Whether the issuer key itself is
    // trusted is the caller's question (IssuerFingerprint).
    [[nodiscard]] HeaderStatus VerifyHeader(const SessionHeader &header);

    // The tape-start record alone, as JSON text: the form the manifest embeds.
    std::string GenesisToJson(const TapeGenesis &genesis);
    std::optional<TapeGenesis> GenesisFromJson(std::string_view json);

    // ── statement ────────────────────────────────────────────────────────────────
    //
    // What one session claims. Its hash is StatementHashOf(uuid, generation, prev,
    // body hash): the issuer card computes that itself when the session ends and
    // signs it (IssuerCard::EndSession); the next statement repeats it as `prev`.
    struct Statement
    {
        TapeUuid uuid{};
        std::uint64_t generation = 0;
        std::uint32_t data_tape_file = 0;
        std::uint32_t block_factor = 0;
        std::uint64_t block_count = 0; // tape blocks of the data file, header blocks included
        Hash encapsulation_hash{};     // EncapsulationHash of the session
        Hash root{};                   // hash tree root over all those blocks
        Hash entries_hash{};           // SHA-256 of the encrypted file list
        Hash tags_hash{};              // SHA-256 over the session's name tags and deleted tags
        Hash genesis_hash{};           // GenesisHash of the tape
        std::int64_t claimed_time = 0; // the writer's clock, seconds since 1970 UTC: a claim, not proof
        Hash prev{};                   // hash of the statement before, or GenesisHash for the first
        friend bool operator==(const Statement &, const Statement &) = default;
    };

    // Every field but uuid, generation and prev, in fixed binary form, and its
    // SHA-256: what the writer hands the card at the end of a session.
    std::vector<std::byte> StatementBodyBytes(const Statement &statement);
    Hash StatementBodyHash(const Statement &statement);
    // StatementHashOf(uuid, generation, prev, StatementBodyHash(statement)).
    Hash StatementHash(const Statement &statement);

    // ── the chain of a whole tape ────────────────────────────────────────────────
    //
    // What the newest manifest holds: the tape start, every statement with the
    // card's signature on its session's start, and the card's signature on the
    // newest statement. Each statement vouches for the one before it through
    // `prev`, so that one signature covers them all: the card computed each of
    // those hashes itself, from the prev it had recorded.
    struct TapeChain
    {
        TapeGenesis genesis;
        std::vector<Statement> statements;             // oldest first; empty right after tape start
        std::vector<CardSignature> start_signatures;   // one per statement: SessionStartMessage of its session
        std::optional<CardSignature> newest_signature; // the card's signature on the last statement
        std::optional<CardSignature> final_signature;  // present once the tape was finished
    };

    enum class ChainStatus
    {
        Ok,
        BadGenesis,            // tape-start signature
        WrongTape,             // a statement names another tape or another tape start
        BrokenLink,            // a statement does not continue from the one before it
        BadOrder,              // generation numbers do not increase
        MissingSignature,      // statements exist but the signature on the newest does not, or a start signature is missing
        BadStartSignature,     // the issuer card did not start a session as its statement says
        BadStatementSignature, // the issuer card did not sign the last statement
        BadSignatureOrder,     // the card's signature numbers are not in the order of events
        BadFinal,              // the closing signature
    };
    struct ChainResult
    {
        ChainStatus status = ChainStatus::Ok;
        std::size_t statement = 0; // index of the offending statement, where one applies
        explicit operator bool() const noexcept { return status == ChainStatus::Ok; }
    };
    // Public verification of a tape's history; needs no key. Does not read data
    // blocks: comparing each data file against its statement's root is a
    // separate pass over the tape.
    [[nodiscard]] ChainResult VerifyChain(const TapeChain &chain);

} // namespace tapir::security

#endif // TAPIR_TAPE_FORMAT_HPP
