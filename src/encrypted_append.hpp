// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (C) 2026 Hugo Hurskainen

// encrypted_append.hpp — one append run on an encrypted tape.
//
// This is the "drop box": a writer that holds only the provider's issuer card
// adds files to a tape it cannot read. One run is one write session. It adds
// one data file and one manifest, uses two signatures of the card (the
// session's start and its statement), and leaves nothing behind: every key of
// the session lives in this object and is wiped with it. There is no signing
// key among them.
//
// The steps, in the order a caller makes them:
//
//   EncryptedAppend run(manifest_json, card);   read and verify the tape's history
//   run.CheckNames(names);                      refuse names that already exist (no signature spent)
//   run.Begin(data_tape_file, block_factor);    the card signs the session's start
//   run.WriteDataFile(fd, fill);                header blocks, then the tar stream as encrypted frames
//   run.AddMember(...) for every file           (from the tar helper's callback, during WriteDataFile)
//   json = run.Finish(manifest_tape_file, now); file list, name tags, statement (signed by the card), new manifest
//
// Nothing here knows about a tape drive. WriteDataFile takes a file descriptor
// that is already positioned, so the caller decides whether that is the drive
// at end of data or an ordinary file in a test; writing the returned manifest
// as the next tape file is the caller's job too.

#ifndef TAPIR_ENCRYPTED_APPEND_HPP
#define TAPIR_ENCRYPTED_APPEND_HPP

#include "card.hpp"
#include "session_entries.hpp"
#include "tape_manifest.hpp"
#include "tape_stream.hpp"

#include <sys/types.h>

#include <cstdint>
#include <ctime>
#include <functional>
#include <optional>
#include <set>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

struct archive; // libarchive (opaque)

namespace tapir
{
    // Why a run cannot go ahead, in words for the person running it.
    class AppendError : public std::runtime_error
    {
    public:
        using std::runtime_error::runtime_error;
    };

    class EncryptedAppend
    {
    public:
        // Parses the newest manifest and verifies the tape's whole history with
        // public data only. Throws AppendError if it is not the manifest of an
        // encrypted tape, does not verify, was issued by another card, or the
        // tape has been finished. `card` must outlive the run.
        EncryptedAppend(std::string_view manifest_json, security::IssuerCard &card);

        const security::EncryptedManifest &manifest() const noexcept { return manifest_; }
        // Number of sessions already on the tape.
        std::size_t sessions_on_tape() const noexcept { return manifest_.groups.size(); }

        // Throws AppendError if any of these member names cannot be added: it
        // already exists as a file or directory, a parent of it is a file, or
        // the list contradicts itself. Names are given as paths; they are
        // reduced to member names the way the tar helpers do it. Asks the card
        // for the tape's name key, which costs no signature. May be skipped: a
        // name that already exists is then replaced by the new file.
        void CheckNames(const std::vector<std::string> &names);

        // Start the session: uses ONE signature of the card. A run that stops
        // after this and before Finish leaves a session the card abandons when
        // the next one starts.
        void Begin(std::uint32_t data_tape_file, std::uint32_t block_factor);
        std::uint64_t generation() const;

        // Tar-stream bytes per frame. Pass this as `bsize` to the
        // tar_*_with_blocks helpers so member positions are counted in frames.
        std::int64_t stream_block_bytes() const;

        // Write the session's data file to `fd`: the header blocks, then
        // whatever `fill` writes into the tar archive, as encrypted frames of
        // one tape block each. Every write() is exactly one block. Returns
        // false if `fill` or a write failed; the run cannot be finished then.
        bool WriteDataFile(int fd, const std::function<bool(struct archive *out)> &fill);

        // Report one regular file that went into the archive. `block` and
        // `offset` locate its tar header in the tar stream, in units of
        // stream_block_bytes() (-1 if unknown), exactly as the tar helpers
        // report them.
        void AddMember(const std::string &name, std::int64_t block, std::int64_t offset, const std::string &sha256,
                       std::uint64_t size, time_t mtime, mode_t mode);
        std::size_t members() const noexcept { return members_.size(); }

        // Close the session: build the file list, the name tags and the signed
        // statement, and return the new manifest as JSON, to be written as tape
        // file `manifest_tape_file`. `now` is the writer's clock (seconds since
        // 1970 UTC) and goes into the statement as a claim.
        std::string Finish(std::uint32_t manifest_tape_file, std::int64_t now);

    private:
        struct Member
        {
            security::FileEntry file;
            std::int64_t stream_block = -1;
        };

        const security::SecureBytes<security::kKeySize> &NameKey();

        security::IssuerCard &card_;
        security::EncryptedManifest manifest_;
        std::set<security::NameTag> live_;
        std::optional<security::SecureBytes<security::kKeySize>> name_key_;
        std::optional<security::WriteSession> session_;
        std::uint32_t data_tape_file_ = 0;
        std::uint32_t block_factor_ = 0;
        std::optional<security::DataFileSummary> summary_;
        std::vector<Member> members_;
        bool finished_ = false;
    };

    // Why a manifest failed VerifyManifest, in words for the person running the tool.
    std::string DescribeManifestResult(const security::ManifestResult &result);

    // Start an encrypted tape with the issuer card's current key list and return
    // the tape-start manifest as JSON, to be written as the first tape file. Uses
    // ONE signature of the card and adds the tape to its ledger. Throws AppendError
    // if the card has no keys or no key list, cannot sign, or the list holds a card
    // of a kind this build cannot wrap to.
    std::string StartEncryptedTape(security::IssuerCard &card,
                                   security::Certification certification = security::Certification::Required);

    // Close an encrypted tape for good: verify the newest manifest, have the card
    // sign the closing statement, and return the final manifest as JSON, to be
    // written as the last tape file. Uses ONE signature of the card. Throws
    // AppendError as EncryptedAppend's constructor does, or if the card refuses.
    std::string FinishEncryptedTape(std::string_view manifest_json, security::IssuerCard &card);

} // namespace tapir

#endif // TAPIR_ENCRYPTED_APPEND_HPP
