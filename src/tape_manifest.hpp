// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (C) 2026 Hugo Hurskainen

// tape_manifest.hpp — the manifest of an encrypted tape.
//
// An unencrypted tapir manifest (format_version 2) is a snapshot: it lists every
// file on the tape and is rewritten whole. That cannot work here, because the
// writer cannot read what earlier sessions wrote. The manifest of an encrypted
// tape (format_version 3) is therefore a log: one group per write session, each
// written once and afterwards only copied.
//
//     tape start      the genesis record: issuer key, tape public key, wraps
//     group 1 … n     per session: its statement, its encapsulation (C, E), its
//                     name tags and deleted tags, and its encrypted file list
//     newest          the issuer card's signature on the newest statement,
//                     which covers everything before it
//     final           the issuer card's closing signature, once the tape is finished
//
// What is readable without any key: how many sessions there are, how many
// blocks each wrote, how many names each added or deleted, and the public keys.
// File names, sizes and times exist only inside the encrypted file lists.
//
// Name tags let a writer that cannot decrypt still answer "does this path
// exist?": a tag is a keyed one-way fingerprint of a path. The key comes from
// the issuer card at the start of every session of the tape, so the writer can
// compute tags but an outsider cannot test guessed names.
//
// This file defines the record and its checks. What goes inside a file list,
// and how the in-memory Index follows the log, belongs to the layer above.

#ifndef TAPIR_TAPE_MANIFEST_HPP
#define TAPIR_TAPE_MANIFEST_HPP

#include "card.hpp"
#include "crypto.hpp"
#include "tape_format.hpp"
#include "tape_keys.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <set>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace tapir::security
{
    // The manifest format number of an encrypted tape. 1 and 2 are the
    // unencrypted formats that Index reads and writes.
    inline constexpr int kEncryptedManifestVersion = 3;

    // ── name tags ────────────────────────────────────────────────────────────────
    //
    //   tag = HMAC-SHA-256(K_name, type ‖ NameForm(path))[0..16]   type: "f" file, "d" directory
    //
    // `path` is the absolute path inside the archive ("/dir/file", no trailing
    // slash). It is tagged in its NFC form (name_form.hpp), so the same text
    // gets the same tag whichever way its characters were composed; a path that
    // is not valid UTF-8 is tagged byte for byte. Hugo's decision, 2026-12-06.
    inline constexpr std::size_t kNameTagSize = 16;
    using NameTag = std::array<std::byte, kNameTagSize>;

    enum class NameKind : char
    {
        File = 'f',
        Directory = 'd',
    };

    NameTag MakeNameTag(std::span<const std::byte, kKeySize> name_key, NameKind kind, std::string_view path);

    // SHA-256 over a session's tags, as its statement records it:
    //   "tapir/v2/tags" ‖ count ‖ sorted name tags ‖ count ‖ sorted deleted tags
    // The order in which the tags are given does not matter.
    Hash TagsHash(std::span<const NameTag> name_tags, std::span<const NameTag> deleted_tags);

    // ── the encrypted file list of one session ───────────────────────────────────
    //
    //   entries_ct = nonce (12 B, random) ‖ AES-256-GCM(K_index, nonce,
    //                    AAD = "tapir/v2/index" ‖ uuid ‖ generation, file list) ‖ tag
    //
    // The nonce is random and stored, not fixed: a manifest write that is retried
    // with a changed list must not reuse a nonce under the same key.
    std::vector<std::byte> SealEntries(std::span<const std::byte, kKeySize> index_key, const TapeUuid &uuid,
                                       std::uint64_t generation, std::span<const std::byte> entries);

    // Empty if the list is damaged or was sealed for another tape or session.
    std::optional<std::vector<std::byte>> OpenEntries(std::span<const std::byte, kKeySize> index_key,
                                                      const TapeUuid &uuid, std::uint64_t generation,
                                                      std::span<const std::byte> entries_ct);

    // ── the manifest ─────────────────────────────────────────────────────────────

    // Everything one session added to the manifest. Written once, then copied.
    struct SessionGroup
    {
        Statement statement;
        CardSignature start_signature;                   // the card's signature on the session's start
        std::uint32_t manifest_tape_file = 0;            // where this session's own manifest lies
        std::array<std::byte, kMlKemCiphertextSize> C{}; // the session's encapsulation to the tape key,
        std::array<std::byte, kP384PublicSize> E{};      //   needed to open its file list
        std::vector<NameTag> name_tags;                  // every file and directory it created
        std::vector<NameTag> deleted_tags;               // every path it deleted
        std::vector<std::byte> entries_ct;               // SealEntries(...)
    };

    struct EncryptedManifest
    {
        TapeGenesis genesis;
        std::vector<SessionGroup> groups; // oldest first; empty right after tape start
        // The issuer card's signature on the newest group's statement (see
        // TapeChain). Meaningless while there are no groups.
        CardSignature newest_signature;
        std::optional<CardSignature> final_signature;
    };

    // Fill in a group from a finished session: its statement gets the hashes of
    // the tags and the file list, and the group gets the session's encapsulation.
    // `statement` must already carry the block count, root, tape-start hash and
    // claimed time; the tape file number and blocking factor come from the session.
    SessionGroup MakeGroup(const WriteSession &session, Statement statement, std::uint32_t manifest_tape_file,
                           std::vector<NameTag> name_tags, std::vector<NameTag> deleted_tags,
                           std::span<const std::byte> entries);

    // Throws std::invalid_argument unless `group` is this session's and continues
    // from `previous`. Call it before the card signs the statement, so that a
    // signature is not spent on a group that cannot be appended.
    void CheckAppend(const EncryptedManifest &previous, const WriteSession &session, const SessionGroup &group);

    // The manifest that follows `previous` after one more session: every earlier
    // group copied unchanged, the new group added, and the newest signature
    // replaced by `statement_signature`, the card's signature on the new
    // statement (EndWriteSession). Checks as CheckAppend does.
    EncryptedManifest AppendSession(const EncryptedManifest &previous, const WriteSession &session,
                                    SessionGroup group, CardSignature statement_signature);

    // The session record of a group in the form OpenSession() takes, for deriving
    // the keys of that session. Its start signature is the group's copy; the
    // header of the session's data file holds the same one.
    SessionRecord SessionRecordOf(const SessionGroup &group);

    // The manifest's history in the form VerifyChain() checks.
    TapeChain ChainOf(const EncryptedManifest &manifest);

    enum class ManifestStatus
    {
        Ok,
        BadChain,       // see `chain` for which check failed and where
        BadEntriesHash, // a group's file list is not the one its statement names
        BadTagsHash,    // a group's tags are not the ones its statement names
        BadEncapsulation, // a group's C and E are not the ones its statement names
    };
    struct ManifestResult
    {
        ManifestStatus status = ManifestStatus::Ok;
        std::size_t group = 0; // index of the offending group, where one applies
        ChainResult chain;     // set when status is BadChain
        explicit operator bool() const noexcept { return status == ManifestStatus::Ok; }
    };
    // Public verification of a manifest: the chain, and that every group's
    // contents are what its statement vouches for. Needs no key.
    [[nodiscard]] ManifestResult VerifyManifest(const EncryptedManifest &manifest);

    // The name tags that are live after all sessions of a manifest: every tag a
    // session added, minus those a later session deleted. A session's deletions
    // apply before its additions, so deleting a path and creating it again in
    // one session leaves it live.
    std::set<NameTag> LiveTags(const EncryptedManifest &manifest);

    // JSON text, as stored in the manifest tape file.
    std::string ManifestToJson(const EncryptedManifest &manifest);
    // Empty if the text is not a well-formed format_version 3 manifest. Checks
    // form only: call VerifyManifest for the signatures and hashes.
    std::optional<EncryptedManifest> ManifestFromJson(std::string_view json);

    // True if the text is JSON that announces an encrypted manifest, well-formed
    // or not. Lets the unencrypted reader refuse it with a clear message.
    bool LooksLikeEncryptedManifest(std::string_view json);

} // namespace tapir::security

#endif // TAPIR_TAPE_MANIFEST_HPP
