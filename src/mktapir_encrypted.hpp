// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (C) 2026 Hugo Hurskainen

// mktapir_encrypted.hpp — the commands of mktapir that deal with encrypted tapes
// and with cards. Built into mktapir only when configure enables encryption.
//
// These are thin: they open the card, read or position the tape, and call the
// run in encrypted_append.hpp. Everything that decides something lives there
// and is tested without a drive.

#ifndef TAPIR_MKTAPIR_ENCRYPTED_HPP
#define TAPIR_MKTAPIR_ENCRYPTED_HPP

#include "tape.hpp"

#include <string>
#include <vector>

namespace tapir::mk
{
    // What an append run adds: an existing tar file, or a list of paths.
    struct AppendSource
    {
        std::string tarpath;            // re-stream this tar, or
        std::vector<std::string> paths; // make a tar from these files
        std::string description;        // for the closing message
    };

    // `mktapir card <command> ...`. `argv` starts at the word after "card".
    int card_command(int argc, char **argv);

    // True if the text is the manifest of an encrypted tape (well-formed or not).
    bool is_encrypted_manifest(const std::string &manifest_json);

    // Start an encrypted tape: write the tape-start manifest at the start of
    // tape. The caller has already decided that overwriting is allowed. On
    // success `manifest_json` holds what was written.
    int encrypted_start(Tape &tape, const std::string &card_spec, std::string &manifest_json);

    // One append run. `manifest_json` is the newest manifest on the tape. With
    // `replace`, files whose names already exist on the tape replace them;
    // without it such a run is refused before anything is written.
    int encrypted_append(Tape &tape, const std::string &manifest_json, const std::string &card_spec,
                         const AppendSource &source, int block_factor, bool verbose, bool replace);

    // Close an encrypted tape for good.
    int encrypted_finish(Tape &tape, const std::string &manifest_json, const std::string &card_spec);

    // What `list` and `restore` ask for.
    struct ReadRequest
    {
        std::string card_spec;          // the opening card
        std::string trust_file;         // which writer and master cards to trust (trust.hpp)
        std::vector<std::string> paths; // restore: files or directories in the archive; empty = everything
        std::string destination = ".";  // restore: where the files go
        bool list_only = false;
        bool overwrite = false;
        bool verbose = false;
    };

    // List or restore the files of an encrypted tape. `manifest_json` is its
    // newest manifest. The history and the trust file are checked before the
    // opening card is asked for its PIN; opening the tape costs the card one
    // unwrap of its lifetime supply.
    int encrypted_read(Tape &tape, const std::string &manifest_json, const ReadRequest &request);

} // namespace tapir::mk

#endif // TAPIR_MKTAPIR_ENCRYPTED_HPP
