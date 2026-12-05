// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (C) 2026 Hugo Hurskainen

// encrypted_restore.hpp — reading files back from an encrypted tape.
//
// The client's side of encrypted_append.hpp. One opening card and its PIN open
// the tape; everything after that happens in software. The steps, in order:
//
//   EncryptedRestore r(manifest_json, policy);   verify the history and decide trust: no card yet
//   r.Unlock(card);                              the card opens the tape key (one unwrap of its supply);
//                                                every session's file list is opened and replayed
//   r.listing();                                 what the tape holds now
//   for (plan : r.Plan(paths))                   which data files hold the wanted files, in tape order
//       r.RestoreDataFile(plan, fd, options);    read one data file block by block, extract
//
// What is checked before a file appears under its name:
//   * the tape's history verifies (VerifyManifest) and its writer card is
//     trusted by the caller's policy (VerifyTrust) — both before the card is
//     asked for anything, so a tape from an untrusted writer never costs an
//     unwrap or sees the PIN;
//   * the data file's header blocks are the ones its session's start signature
//     covers, for this tape, this session and this tape file;
//   * every block opens with the session's key at its own position (AES-GCM);
//   * the file's contents have the SHA-256 that the signed file list records.
// A file whose list entry has no SHA-256 is held back until the whole data file
// has been read and its hash tree root matches the signed statement.
//
// Each file is first written under a temporary name in its directory and only
// renamed into place once it checks out; a file that does not check out is
// removed. Directories on the way are created; an existing symbolic link on the
// way is refused, so a restore never writes outside the destination.
//
// Nothing here knows about a tape drive: RestoreDataFile reads from a file
// descriptor already positioned at the start of the data file, which may be the
// drive or an ordinary file in a test.
//
// What a restore cannot tell: whether this is the newest manifest the tape ever
// had. A tape cut back to an older manifest still verifies, as an older state.

#ifndef TAPIR_ENCRYPTED_RESTORE_HPP
#define TAPIR_ENCRYPTED_RESTORE_HPP

#include "card.hpp"
#include "crypto.hpp"
#include "session_entries.hpp"
#include "tape_manifest.hpp"
#include "trust.hpp"

#include <cstddef>
#include <cstdint>
#include <functional>
#include <optional>
#include <stdexcept>
#include <string>
#include <sys/types.h>
#include <string_view>
#include <vector>

namespace tapir
{
    // Why a restore cannot go ahead, in words for the person running it.
    class RestoreError : public std::runtime_error
    {
    public:
        using std::runtime_error::runtime_error;
    };

    // The files to take from one data file.
    struct RestorePlan
    {
        std::size_t group = 0;            // index into manifest().groups: the session that wrote the data file
        std::uint32_t data_tape_file = 0; // where it is on tape
        std::vector<security::ListedFile> files;
    };

    struct RestoreOptions
    {
        std::string destination; // an existing directory
        bool overwrite = false;  // replace files that exist there; otherwise they are left alone and reported
        // Called for every file once it is in place under its name.
        std::function<void(const security::ListedFile &file)> on_restored;
        // Blocks read ahead and opened together; 0 for about 4 MiB. Tests use
        // small batches to reach their edges with small files.
        std::size_t batch_blocks = 0;
    };

    struct RestoreReport
    {
        std::size_t restored = 0;          // files now in place under their names
        std::vector<std::string> problems; // one line per file not restored, and per problem with the data file
        bool data_file_verified = false;   // every block was read and the whole file matches its signed statement
        bool ok() const noexcept { return data_file_verified && problems.empty(); }
    };

    class EncryptedRestore
    {
    public:
        // Parses the manifest, verifies the tape's whole history and decides
        // whether its writer card is trusted. Needs no card. Throws RestoreError.
        EncryptedRestore(std::string_view manifest_json, const security::TrustPolicy &policy);

        const security::EncryptedManifest &manifest() const noexcept { return manifest_; }

        // Opens the tape's key with one opening card, which must be logged in,
        // then every session's file list. Costs the card one unwrap. Throws
        // RestoreError: the card is not one this tape was written for, the card
        // refuses, or a file list does not open.
        void Unlock(security::OpeningCard &card);
        bool unlocked() const noexcept { return tape_secret_.has_value(); }

        // Every file on the tape now, after all sessions. Needs Unlock.
        const security::Listing &listing() const;

        // The files a restore of `select` takes, one plan per data file, in the
        // order they lie on tape. `select` holds paths of files or directories in
        // the archive (a directory takes everything under it); empty takes
        // everything. Throws RestoreError for a path that is not on the tape.
        // Needs Unlock.
        std::vector<RestorePlan> Plan(const std::vector<std::string> &select) const;

        // Read the data file of `plan` from `fd`, which is positioned at its
        // first block, to its end, and put the plan's files into the
        // destination. Problems with single files or with the data file are
        // reported, not thrown; RestoreError only if the destination cannot be
        // opened. Needs Unlock.
        RestoreReport RestoreDataFile(const RestorePlan &plan, int fd, const RestoreOptions &options) const;

    private:
        security::EncryptedManifest manifest_;
        std::optional<security::HybridSecretKey> tape_secret_;
        security::Listing listing_;
    };

    // Open `name` beneath the directory `dir`. The kernel refuses a path that
    // would lead out of `dir` (a "..", an absolute path; errno EXDEV) or go
    // through a symbolic link (ELOOP), whatever the name holds (openat2 with
    // RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS). Where openat2 is missing (Linux
    // before 5.6, or a sandbox that answers ENOSYS) only one plain component is
    // opened, with O_NOFOLLOW. A name with a NUL is refused (EINVAL). O_CLOEXEC
    // is added. Returns the descriptor, or -1 with errno set. The restore opens
    // every directory and file it writes with this; public for its tests.
    int OpenBeneath(int dir, const std::string &name, int flags, mode_t mode = 0);

} // namespace tapir

#endif // TAPIR_ENCRYPTED_RESTORE_HPP
