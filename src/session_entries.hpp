// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (C) 2026 Hugo Hurskainen

// session_entries.hpp — what a session's encrypted file list contains.
//
// The manifest of an encrypted tape is a log (tape_manifest.hpp), so a session
// does not record the state of the archive, only what it changed: an ordered
// list of operations. Someone who has unlocked the tape replays the lists of
// all sessions, oldest first, and arrives at the current set of files.
//
// Deletes and renames are in the list as well as in the name tags. The tags
// serve the writer, which cannot decrypt; the list serves whoever restores,
// who holds an opening card but not the issuer card's name key and therefore
// could not tell from a tag which path was deleted.
//
// Paths are tar member names as the rest of tapir uses them: relative, no
// leading "/", components separated by "/". Directories are not listed; as in
// an unencrypted manifest they are implied by the files in them.

#ifndef TAPIR_SESSION_ENTRIES_HPP
#define TAPIR_SESSION_ENTRIES_HPP

#include "tape_format.hpp"

#include <cstddef>
#include <cstdint>
#include <map>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace tapir::security
{
    // One file as a session wrote it.
    struct FileEntry
    {
        std::string path;
        std::uint64_t size = 0;
        std::int64_t mtime = 0;
        std::uint32_t perm = 0;            // permission bits; 0 = not recorded
        std::string sha256;                // of the file's contents, lower-case hex; may be empty
        std::int64_t tape_block = -1;      // block of the data file holding the member's tar header; -1 = unknown
        std::int64_t tape_block_offset = -1; // offset of that header within the block's plaintext
        friend bool operator==(const FileEntry &, const FileEntry &) = default;
    };

    struct EntryOp
    {
        enum class Kind
        {
            File,   // `file` was written; replaces any file already at that path
            Delete, // `path` (a file, or a directory with everything under it) was deleted
            Rename, // `path` (a file, or a directory with everything under it) became `to`
        };
        Kind kind = Kind::File;
        FileEntry file;   // Kind::File
        std::string path; // Kind::Delete, Kind::Rename
        std::string to;   // Kind::Rename
        friend bool operator==(const EntryOp &, const EntryOp &) = default;
    };

    struct SessionEntries
    {
        std::vector<EntryOp> ops; // in the order they happened
        friend bool operator==(const SessionEntries &, const SessionEntries &) = default;
    };

    // True if `path` can name a file in the archive: not empty, relative, no
    // empty, "." or ".." component, and no NUL or other control character.
    bool UsablePath(std::string_view path);

    // The list as bytes (JSON text), ready for SealEntries().
    std::vector<std::byte> EntriesToBytes(const SessionEntries &entries);
    // Empty if the bytes are not a well-formed list.
    std::optional<SessionEntries> EntriesFromBytes(std::span<const std::byte> bytes);

    // A file in the archive, with where it lives on tape.
    struct ListedFile
    {
        FileEntry file;
        std::string tape_member;          // its tar member name on tape, if a rename changed its path
        std::uint64_t generation = 0;     // session that wrote it
        std::uint32_t data_tape_file = 0; // tape file holding its data
        std::uint32_t block_factor = 0;
        friend bool operator==(const ListedFile &, const ListedFile &) = default;
    };
    // NameForm(path) → file, for everything that currently exists. The key is the
    // name's NFC form (name_form.hpp), so two spellings of the same text are one
    // file, as they are one name tag; `file.file.path` keeps the bytes the file
    // was written under, which is the name a restore gives it.
    using Listing = std::map<std::string, ListedFile>;

    // Replay one session's list on top of `listing`. Call for every session of
    // the tape, oldest first; `statement` is that session's statement.
    void ApplyEntries(Listing &listing, const SessionEntries &entries, const Statement &statement);

} // namespace tapir::security

#endif // TAPIR_SESSION_ENTRIES_HPP
