// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (C) 2026 Hugo Hurskainen

// mktapir.cpp — build / convert the tapir index on a tape (cf. mkltfs).
//
//   mktapir import <device> [-f <tape-files>] [-b <block-factor>] [-m <manifest-bf>]
//
// Scans existing tar tape files, computes each member's SHA-256, and adds them to
// the index recording each archive's tape file + (auto-detected) block factor.
// With no -f it scans the whole tape (every data file; manifest files skipped),
// converting a pre-existing, non-tapir tape — whose data tars may each use a
// different blocking factor — in a single command. An updated manifest is written
// at end of tape; existing data is never rewritten.

#ifndef _GNU_SOURCE
#define _GNU_SOURCE 1
#endif

#ifdef HAVE_CONFIG_H
#include "config.h"
#endif

#include "cli.hpp"
#include "index.hpp"
#include "tape.hpp"
#include "tar_io.hpp"
#include "raii.hpp"
#ifdef TAPIR_ENCRYPTION
#include "mktapir_encrypted.hpp"
#endif

#include <archive.h>

#include <clocale>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <iostream>
#include <string>
#include <tuple>
#include <vector>

using namespace tapir;

static std::string join_numbers(const std::vector<int> &v)
{
    std::string out;
    for (std::size_t i = 0; i < v.size(); ++i)
        out += (i ? "," : "") + std::to_string(v[i]);
    return out;
}

// Finds the newest index the way everything that adds to a tape must: by walking
// back over tape files that certainly hold none (Tape::find_latest_manifest), not
// by looking at the last tape file alone. Prints what the user needs to know.
// False: stop; nothing has been written.
static bool find_index(Tape &tape, ManifestSearch &found)
{
    found = tape.find_latest_manifest();
    switch (found.result)
    {
    case ManifestSearch::Result::TapeError:
        std::fprintf(stderr, "mktapir: cannot read the tape to find its index\n");
        return false;
    case ManifestSearch::Result::Blocked:
        if (found.blocking_kind == TapeFileKind::LegacyManifest)
            std::fprintf(stderr,
                         "mktapir: tape file %d holds a manifest.json without the tapir mark: an index of\n"
                         "         tapir 1.x (convert it with tfsck --upgrade-manifest) or an unrelated\n"
                         "         archive. Nothing written.\n",
                         found.tape_file);
        else
            std::fprintf(stderr,
                         "mktapir: tape file %d cannot be read, or does not read as a whole index. It may\n"
                         "         be the newest index, damaged or cut off. Nothing written: stepping over\n"
                         "         it could drop what it holds, and a new index would hide the tape's\n"
                         "         contents. Try again (a read error may pass), or check the tape with tfsck.\n",
                         found.tape_file);
        return false;
    case ManifestSearch::Result::Found:
    case ManifestSearch::Result::NoIndex:
        break;
    }
    if (!found.passed_over.empty())
        std::fprintf(stderr,
                     "mktapir: tape file(s) %s after the newest index hold no index (left by a run that\n"
                     "         did not finish?); they stay on the tape as they are\n",
                     join_numbers(found.passed_over).c_str());
    return true;
}

// An encrypted tape must never get a plain index: refuses if anything found on the
// way to the newest index belongs to an encrypted tape.
static bool refuse_if_encrypted_data(const ManifestSearch &found)
{
    if (!found.encrypted_data_seen)
        return false;
    std::fprintf(stderr,
                 "mktapir: this tape holds data files of an encrypted tape, but no encrypted index was\n"
                 "         found after them; refusing to write a plain index onto it\n");
    return true;
}

// import: index existing tar tape files. `files` empty → every data tape file.
// Block size is auto-detected per file; bf_hint (-b) is only a fallback/override.
static int do_import(const std::string &dev, const std::vector<int> &files, int bf_hint, int mbf, bool verbose)
{
    Tape tape(dev, mbf);
    tape.set_verbose(verbose); // narrate tape positioning/reads

    // One forward survey: how many tape files, and is the tape full?
    bool full = false;
    const int count = tape.survey(full);
    if (count < 0)
    {
        std::fprintf(stderr, "mktapir: cannot read tape %s\n", dev.c_str());
        return 1;
    }
    if (full)
    {
        std::fprintf(stderr, "mktapir: tape is full — no room to write the index. A tar that\n"
                             "         spans multiple tapes is not supported; refusing.\n");
        return 1;
    }

    // An explicit -f list adds to the existing index; a full scan (no -f) is only
    // for tapes that have never had a tapir index written — if one already exists,
    // refuse: a rescan would recover index-deleted files and mis-index overwritten
    // files (first occurrence wins, not latest). Use tfsck for recovery instead.
    Index idx;
    if (!files.empty())
    {
        ManifestSearch found;
        if (!find_index(tape, found) || refuse_if_encrypted_data(found))
            return 1;
        if (found.result == ManifestSearch::Result::Found)
        {
            try
            {
                idx.load(found.manifest);
                std::fprintf(stderr, "mktapir: loaded existing index (%zu file(s))\n", idx.flat().size());
            }
            catch (const UnsupportedManifest &ex)
            {
                // Not damage: starting a fresh plain index here would cut off the tape's history.
                std::fprintf(stderr, "mktapir: %s\nmktapir: refusing to write a plain index onto this tape\n",
                             ex.what());
                return 1;
            }
            catch (const std::exception &ex)
            {
                // A new index would hide everything the old one lists.
                std::fprintf(stderr,
                             "mktapir: the newest index (tape file %d) cannot be loaded (%s); nothing written.\n"
                             "         tfsck can check it and roll back to an earlier index.\n",
                             found.tape_file, ex.what());
                return 1;
            }
        }
        else
        {
            std::fprintf(stderr, "mktapir: no index anywhere on this tape; starting a new one\n");
        }
    }
    else
    {
        std::string existing;
        if (count > 0 && tape.read_manifest_at(count - 1, existing))
        {
            std::fprintf(stderr,
                         "mktapir: tape already has a tapir index — refusing full rescan.\n"
                         "         A rescan would resurrect index-deleted files whose data is still\n"
                         "         on tape. Use -f <tape-files> to add specific new tape files to the\n"
                         "         index, or use tfsck for index recovery and rollback.\n");
            return 1;
        }
        std::fprintf(stderr, "mktapir: building a new index from all data on the tape\n");
    }

    // Default target set: every tape file. Manifest tape files are skipped
    // automatically (their sole member is manifest.json).
    std::vector<int> targets = files;
    if (targets.empty())
        for (int f = 0; f < count; ++f)
            targets.push_back(f);

    int total = 0, skipped = 0, incomplete = 0;
    for (const int f : targets)
    {
        if (f >= count)
        {
            std::fprintf(stderr, "mktapir: tape file %d is past end-of-data (%d files); skipping\n", f, count);
            continue;
        }
        int detected = 0;
        bool saw_manifest = false;
        struct MemberRec { std::string name, sha; uint64_t size; time_t mtime; mode_t mode;
                           int64_t block, offset; };
        std::vector<MemberRec> members;
        const bool ok = tape.scan_archive_detect_with_blocks(
            f, detected,
            [&](const std::string &name, int64_t block, int64_t offset,
                const std::string &sha, uint64_t size, time_t mtime, mode_t mode)
            {
                if (name == "manifest.json")
                    return; // always skip from data indexing (tapir or not)
                members.push_back({name, sha, size, mtime, mode, block, offset});
                if (verbose)
                    std::fprintf(stderr, "      %s  %llu  block %lld+%lld\n",
                                 sha.c_str(), static_cast<unsigned long long>(size),
                                 static_cast<long long>(block), static_cast<long long>(offset));
            },
            [&](const std::string &name, int64_t block, bool is_tapir_index)
            {
                if (is_tapir_index)
                    saw_manifest = true;
                else if (verbose)
                    std::fprintf(stderr, "    %-55s  block %lld\n",
                                 name.c_str(), static_cast<long long>(block));
            });
        if (saw_manifest)
        {
            std::fprintf(stderr,
                         "mktapir: tape file %d is a tapir index — refusing to import over an existing index.\n"
                         "         Use -f <tape-files> to add specific new data tape files to the index,\n"
                         "         or use tfsck for index recovery and rollback.\n", f);
            return 1;
        }
        if (!ok && members.empty())
        {
            // Nothing parsed: no valid tar header at the file's start — the tail of
            // an archive spanned from a previous tape, or corrupt. Disregard it.
            std::fprintf(stderr,
                         "mktapir: WARNING: tape file %d has no valid tar header at its start\n"
                         "         (a continuation from another tape, or corrupt); skipping it.\n",
                         f);
            ++skipped;
            continue;
        }
        if (!ok)
        {
            // Parsed some complete members, then hit an error: the archive is
            // incomplete — truncated, or it continues on another tape. Keep the
            // complete members; the cut-off trailing one is disregarded.
            std::fprintf(stderr,
                         "mktapir: WARNING: tape file %d is incomplete (truncated, or it continues on\n"
                         "         another tape) — indexing the %zu complete member(s) before the cut.\n",
                         f, members.size());
            ++incomplete;
        }
        if (members.empty())
            continue; // empty or unrecognised tape file — skip silently

        const int detected_bf = detected > 0 ? (detected + 511) / 512 : 0;
        const int bf = detected_bf > 0 ? detected_bf : bf_hint;
        if (bf <= 0)
        {
            std::fprintf(stderr, "mktapir: could not detect block size at tape file %d; pass -b\n", f);
            continue;
        }
        if (bf_hint > 0 && detected_bf > 0 && bf_hint != detected_bf)
            std::fprintf(stderr, "mktapir: WARNING: -b %d disagrees with detected block factor %d "
                                 "at tape file %d; using detected\n",
                         bf_hint, detected_bf, f);

        for (const auto &m : members)
        {
            idx.add_file(m.name, m.size, m.sha, f, bf, m.mtime, m.mode);
            idx.fill_block_location(m.name, f, m.block, m.offset);
        }
        total += static_cast<int>(members.size());
        std::fprintf(stderr, "mktapir: tape file %d: %zu file(s), block size %d bytes (factor %d)\n",
                     f, members.size(), detected, bf);
    }

    if (skipped || incomplete)
        std::fprintf(stderr, "mktapir: %d tape file(s) skipped, %d incomplete\n", skipped, incomplete);

    if (total == 0)
    {
        std::fprintf(stderr, "mktapir: nothing to index\n");
        return 1;
    }

    int dtf = 0;
    // write_data is null, so the manifest lands at the tape file passed to make_manifest;
    // record it so every indexed data file points at this import's manifest.
    if (!tape.append(mbf, nullptr, [&](int manifest_tf)
                     { return idx.serialize(-1, mbf, manifest_tf); }, dtf))
    {
        std::fprintf(stderr, "mktapir: failed to write updated manifest\n");
        return 1;
    }
    std::fprintf(stderr, "mktapir: indexed %d file(s) across %zu tape file(s); wrote index at end of tape\n",
                 total, targets.size());
    std::fprintf(stderr, "mktapir: volume %s, write-generation %llu\n",
                 idx.volume_uuid().c_str(), static_cast<unsigned long long>(idx.latest_generation()));
    return 0;
}

static int append_data(Tape &tape, Index &idx, const std::string &tarpath,
                       const std::string &filelist, int bf, int mbf, bool verbose,
                       bool from_start);
static bool load_path_list(const std::string &filelist, std::vector<std::string> &paths,
                           std::string &source_desc);

// What the encryption options of a command line ask for.
struct CryptOpts
{
    bool encrypt = false; // create: start an encrypted tape
    bool replace = false; // append: a file with an existing name replaces it
    std::string card;     // the issuer card, as a card spec (soft:<path>)
};

// Recognise --encrypt, --replace and --card <spec>; for use in a parse_tape_opts callback.
static bool parse_crypt_opt(const char *a, int &i, int argc, char **argv, CryptOpts &out)
{
    if (std::strcmp(a, "--encrypt") == 0) { out.encrypt = true; return true; }
    if (std::strcmp(a, "--replace") == 0) { out.replace = true; return true; }
    if (std::strcmp(a, "--card") == 0 && i + 1 < argc) { out.card = argv[++i]; return true; }
    return false;
}

#ifdef TAPIR_ENCRYPTION
// Turn the command line's data arguments into what an encrypted append takes.
static bool make_append_source(const std::string &tarpath, const std::string &filelist, mk::AppendSource &source)
{
    if (!tarpath.empty())
    {
        source.tarpath = tarpath;
        source.description = tarpath;
        return true;
    }
    return load_path_list(filelist, source.paths, source.description);
}
#endif

// init/create: write a fresh tapir index at the start of a blank (or force-overwritten)
// tape. With no data input this writes an empty index (the classic behaviour). With a
// <file.tar> or -T <filelist> it streams that data as tape file 0 in the same step,
// then the manifest as tape file 1 — no separate append needed.
static int do_init(const std::string &dev, const std::string &tarpath,
                   const std::string &filelist, int bf, int mbf, bool verbose, bool force,
                   const CryptOpts &crypt)
{
    if (crypt.encrypt != !crypt.card.empty() || crypt.replace)
    {
        std::fprintf(stderr, "mktapir: an encrypted tape is started with --encrypt and --card <card> together;\n"
                             "         --replace applies to append only\n");
        return 2;
    }
#ifndef TAPIR_ENCRYPTION
    if (crypt.encrypt)
    {
        std::fprintf(stderr, "mktapir: this build has no encryption support (it needs OpenSSL 3.5 or newer)\n");
        return 1;
    }
#endif
    Tape tape(dev, mbf);
    tape.set_verbose(verbose);
    const bool has_data = !tarpath.empty() || !filelist.empty();

    bool full = false;
    const int count = tape.survey(full);
    if (count < 0)
    {
        std::fprintf(stderr, "mktapir: cannot read tape %s\n", dev.c_str());
        return 1;
    }
    if (full)
    {
        std::fprintf(stderr, "mktapir: tape is full — cannot write index\n");
        return 1;
    }

    if (count > 0 && !force)
    {
        std::fprintf(stderr,
                     "mktapir: tape already has %d file(s) — refusing to write a new index.\n"
                     "         Use --force to rewind and overwrite at start of tape anyway.\n"
                     "         In this case existing data on tape will be lost.\n",
                     count);
        return 1;
    }
    if (count > 0)
        std::fprintf(stderr,
                     "mktapir: WARNING: tape has %d existing file(s); rewinding and writing at\n"
                     "         start of tape. Existing data will be inaccessible (on WORM tapes\n"
                     "         the drive will reject this write).\n",
                     count);

#ifdef TAPIR_ENCRYPTION
    if (crypt.encrypt)
    {
        // An encrypted tape starts with its tape-start manifest as tape file 0. Data
        // given on the same command line is then added as the tape's first session.
        mk::AppendSource source;
        if (has_data && !make_append_source(tarpath, filelist, source))
            return 1;
        std::string manifest;
        if (const int rc = mk::encrypted_start(tape, crypt.card, manifest); rc != 0 || !has_data)
            return rc;
        return mk::encrypted_append(tape, manifest, crypt.card, source, bf, verbose, /*replace=*/false);
    }
#endif

    Index idx;
    if (has_data) // one-step create: data at tape file 0, manifest at file 1
        return append_data(tape, idx, tarpath, filelist, bf, mbf, verbose, /*from_start=*/true);

    // Empty index: blank manifest at start of tape (no data file).
    int dtf = 0;
    if (!tape.create_from_start(mbf, nullptr, [&](int mp) { return idx.serialize(-1, mbf, mp); }, dtf))
    {
        std::fprintf(stderr, "mktapir: failed to write index\n");
        return 1;
    }
    std::fprintf(stderr, "mktapir: initialised tape %s — volume %s, generation %llu\n",
                 dev.c_str(),
                 idx.volume_uuid().c_str(),
                 static_cast<unsigned long long>(idx.latest_generation()));
    return 0;
}

// append: stream files into a new tape file at EOD and index them.
// tarpath: path to a .tar file to re-stream (empty when using filelist mode).
// filelist: path to a file containing one disk path per line, or "-" for stdin
//           (empty when using tarpath mode).
// Collect files (from a tar file or a path list) into a new tape file and append the
// updated manifest. The Index is supplied by the caller — loaded from the existing
// manifest for `append`, or fresh for one-step `create`. When from_start is true the
// data is written at BOT (tape file 0) via create_from_start (one-step create/--force);
// otherwise it is appended at EOD.
static int append_data(Tape &tape, Index &idx, const std::string &tarpath,
                       const std::string &filelist, int bf, int mbf, bool verbose,
                       bool from_start)
{
    struct AppendRec { std::string name, sha; uint64_t size; time_t mtime; mode_t mode;
                       int64_t block, offset; };
    std::vector<AppendRec> collected;
    int dtf = 0;
    const int bsize = bf * 512;

    auto on_member = [&](const std::string &name, int64_t block, int64_t offset,
                          const std::string &sha, uint64_t size, time_t mtime, mode_t mode)
    {
        collected.push_back({name, sha, size, mtime, mode, block, offset});
        if (verbose)
            std::fprintf(stderr, "    %s  %llu  %s  block %lld+%lld\n",
                         name.c_str(),
                         static_cast<unsigned long long>(size), sha.c_str(),
                         static_cast<long long>(block),
                         static_cast<long long>(offset));
    };

    auto make_manifest = [&](int data_tape_file) -> std::string
    {
        for (const auto &m : collected)
        {
            idx.add_file(m.name, m.size, m.sha, data_tape_file, bf, m.mtime, m.mode);
            if (m.block >= 0)
                idx.fill_block_location(m.name, data_tape_file, m.block, m.offset);
        }
        // Data was written at data_tape_file, so this manifest follows it at +1.
        return idx.serialize(-1, mbf, data_tape_file + 1);
    };

    bool ok;
    std::string source_desc;

    if (!filelist.empty())
    {
        std::vector<std::string> paths;
        if (!load_path_list(filelist, paths, source_desc))
            return 1;
        auto writer = [&](struct archive *out)
        { return tar_create_from_paths_with_blocks(paths, out, bsize, on_member); };
        ok = from_start ? tape.create_from_start(bf, writer, make_manifest, dtf)
                        : tape.append(bf, writer, make_manifest, dtf);
    }
    else
    {
        // Re-stream an existing tar file onto tape.
        ArchiveReadPtr in(archive_read_new());
        archive_read_support_filter_all(in.get()); // gzip/xz/zstd/etc.
        archive_read_support_format_all(in.get()); // V7/ustar/GNU/pax/star
        if (archive_read_open_filename(in.get(), tarpath.c_str(), 1 << 16) != ARCHIVE_OK)
        {
            std::fprintf(stderr, "mktapir: cannot open tar %s\n", tarpath.c_str());
            return 1;
        }
        source_desc = tarpath;
        auto writer = [&](struct archive *out)
        { return tar_copy_members_with_blocks(in.get(), out, bsize, on_member); };
        ok = from_start ? tape.create_from_start(bf, writer, make_manifest, dtf)
                        : tape.append(bf, writer, make_manifest, dtf);
    }

    if (!ok)
    {
        std::fprintf(stderr, "mktapir: append failed\n");
        return 1;
    }
    std::fprintf(stderr, "mktapir: wrote %zu file(s) from %s as tape file %d; index updated\n",
                 collected.size(), source_desc.c_str(), dtf);
    std::fprintf(stderr, "mktapir: volume %s, write-generation %llu\n",
                 idx.volume_uuid().c_str(), static_cast<unsigned long long>(idx.latest_generation()));
    return 0;
}

// Read file paths from stdin ("-") or a named file, one per line. False, with a
// message, if the list cannot be read or is empty.
static bool load_path_list(const std::string &filelist, std::vector<std::string> &paths,
                           std::string &source_desc)
{
    auto read_paths = [&](std::istream &is)
    {
        std::string line;
        while (std::getline(is, line))
        {
            if (!line.empty() && line.back() == '\r')
                line.pop_back();
            if (!line.empty())
                paths.push_back(std::move(line));
        }
    };
    if (filelist == "-")
    {
        read_paths(std::cin);
        source_desc = "stdin file list";
    }
    else
    {
        std::ifstream fs(filelist);
        if (!fs)
        {
            std::fprintf(stderr, "mktapir: cannot open file list %s\n", filelist.c_str());
            return false;
        }
        read_paths(fs);
        source_desc = "file list " + filelist;
    }
    if (paths.empty())
    {
        std::fprintf(stderr, "mktapir: empty file list\n");
        return false;
    }
    return true;
}

// append: load the existing manifest (or start fresh) and append data at EOD.
static int do_append(const std::string &dev, const std::string &tarpath,
                     const std::string &filelist, int bf, int mbf, bool verbose,
                     const CryptOpts &crypt)
{
    if (crypt.encrypt)
    {
        std::fprintf(stderr, "mktapir: --encrypt starts a tape; an existing tape is encrypted or not as it was started\n");
        return 2;
    }
    Tape tape(dev, mbf);
    tape.set_verbose(verbose); // narrate tape positioning/reads
    Index idx;

    ManifestSearch found;
    if (!find_index(tape, found))
        return 1;
    const bool have_manifest = found.result == ManifestSearch::Result::Found;
    const std::string &manifest = found.manifest;
#ifdef TAPIR_ENCRYPTION
    if (have_manifest && mk::is_encrypted_manifest(manifest))
    {
        if (crypt.card.empty())
        {
            std::fprintf(stderr, "mktapir: this is an encrypted tape; adding to it needs its issuer card (--card <card>)\n");
            return 1;
        }
        mk::AppendSource source;
        if (!make_append_source(tarpath, filelist, source))
            return 1;
        return mk::encrypted_append(tape, manifest, crypt.card, source, bf, verbose, crypt.replace);
    }
#endif
    // From here on nothing found shows an encrypted tape, unless a data file does.
    if (refuse_if_encrypted_data(found))
        return 1;
    if (!crypt.card.empty() || crypt.replace)
    {
        std::fprintf(stderr, "mktapir: --card and --replace apply to encrypted tapes only; this tape is not one\n");
        return 1;
    }
    if (have_manifest)
    {
        try
        {
            idx.load(manifest);
            std::fprintf(stderr, "mktapir: loaded existing index (%zu file(s))\n", idx.flat().size());
        }
        catch (const UnsupportedManifest &ex)
        {
            // Not damage: starting a fresh plain index here would cut off the tape's history.
            std::fprintf(stderr, "mktapir: %s\nmktapir: refusing to write a plain index onto this tape\n",
                         ex.what());
            return 1;
        }
        catch (const std::exception &ex)
        {
            // A new index would hide everything the old one lists.
            std::fprintf(stderr,
                         "mktapir: the newest index (tape file %d) cannot be loaded (%s); nothing written.\n"
                         "         tfsck can check it and roll back to an earlier index.\n",
                         found.tape_file, ex.what());
            return 1;
        }
        if (!found.passed_over.empty())
            std::fprintf(stderr, "mktapir: `mktapir import %s -f %s` can add what those tape files hold\n",
                         dev.c_str(), join_numbers(found.passed_over).c_str());
    }
    else if (found.tape_files > 0)
    {
        std::fprintf(stderr, "mktapir: no index anywhere on this tape (%d tape file(s) of other data);\n"
                             "         starting a new index\n",
                     found.tape_files);
    }
    else
    {
        std::fprintf(stderr, "mktapir: empty tape; starting a new index\n");
    }
    return append_data(tape, idx, tarpath, filelist, bf, mbf, verbose, /*from_start=*/false);
}

// finish: close an encrypted tape for good. The issuer card signs the closing
// statement and will not start another session on this tape afterwards.
static int do_finish(const std::string &dev, int mbf, bool verbose, const CryptOpts &crypt)
{
#ifdef TAPIR_ENCRYPTION
    Tape tape(dev, mbf);
    tape.set_verbose(verbose);
    ManifestSearch found;
    if (!find_index(tape, found))
        return 1;
    if (found.result != ManifestSearch::Result::Found || !mk::is_encrypted_manifest(found.manifest))
    {
        std::fprintf(stderr, "mktapir: finish applies to encrypted tapes only; no encrypted manifest found\n");
        return 1;
    }
    return mk::encrypted_finish(tape, found.manifest, crypt.card);
#else
    (void)dev; (void)mbf; (void)verbose; (void)crypt;
    std::fprintf(stderr, "mktapir: this build has no encryption support (it needs OpenSSL 3.5 or newer)\n");
    return 1;
#endif
}

// list / restore: read an encrypted tape with an opening card. Reads only; the
// tape is never written.
static int do_read(const std::string &dev, int mbf, bool verbose, const std::string &card,
                   const std::string &trust, const std::string &dest, bool overwrite, bool list_only,
                   const std::vector<std::string> &paths)
{
#ifdef TAPIR_ENCRYPTION
    Tape tape(dev, mbf);
    tape.set_verbose(verbose);
    ManifestSearch found;
    if (!find_index(tape, found))
        return 1;
    if (found.result != ManifestSearch::Result::Found || !mk::is_encrypted_manifest(found.manifest))
    {
        std::fprintf(stderr, "mktapir: %s applies to encrypted tapes only; no encrypted manifest found\n",
                     list_only ? "list" : "restore");
        return 1;
    }
    mk::ReadRequest request;
    request.card_spec = card;
    request.trust_file = trust;
    request.paths = paths;
    if (!dest.empty())
        request.destination = dest;
    request.list_only = list_only;
    request.overwrite = overwrite;
    request.verbose = verbose;
    return mk::encrypted_read(tape, found.manifest, request);
#else
    (void)dev; (void)mbf; (void)verbose; (void)card; (void)trust; (void)dest; (void)overwrite; (void)list_only;
    (void)paths;
    std::fprintf(stderr, "mktapir: this build has no encryption support (it needs OpenSSL 3.5 or newer)\n");
    return 1;
#endif
}

static void usage(const char *argv0)
{
    std::fprintf(stderr,
                 "mktapir " PACKAGE_VERSION " — build/convert the tapir index on a tape\n"
                 "usage:\n"
                 "  %s <tape-device> [<file.tar>] [-T <filelist>] [-b <block-factor>] [-m <manifest-bf>] [--force] [-v]\n"
                 "      Create the tapir index at the start of tape. With no data argument,\n"
                 "      writes a fresh EMPTY index (does not read stdin). With <file.tar> or\n"
                 "      -T <filelist> (same inputs as `append`), streams that data as tape\n"
                 "      file 0 and the manifest as file 1 in one step. Refuses if the tape\n"
                 "      already has files unless --force is given; --force rewinds to the\n"
                 "      start of tape and overwrites (on WORM tapes the drive will reject\n"
                 "      this if data already exists).\n"
                 "  %s import <tape-device> [-f <tape-files>] [-b <block-factor>] [-m <manifest-bf>] [-v]\n"
                 "      Index existing tar tape files and write an updated manifest at end of\n"
                 "      tape. With no -f, scans every data tape file (manifest files are\n"
                 "      skipped); -f takes a comma-separated list (e.g. -f 0,2,5). The block\n"
                 "      size is auto-detected per file; -b is only a fallback/override.\n"
                 "  %s append <tape-device> [<file.tar>] [-T <filelist>] [-b <block-factor>] [-m <manifest-bf>] [-v]\n"
                 "      Write a new tape file at EOD and add its contents to the index.\n"
                 "      <file.tar>: re-stream this tar; its members are indexed individually.\n"
                 "      No filename: read a list of disk paths from stdin, one per line,\n"
                 "                   and create a tar from those files.\n"
                 "      -T <filelist>: read disk paths from a file instead of stdin.\n"
                 "  -v / --verbose   log tape positioning and, per member, '<name> <size> <sha256>'\n"
                 "                   as each member's SHA-256 finishes.\n"
                 "\n"
                 "encrypted tapes (the writer can add to them but cannot read them):\n"
                 "  %s <tape-device> --encrypt --card <card> [<file.tar>] [-T <filelist>] [--force] ...\n"
                 "      Start an encrypted tape for the opening cards in the issuer card's key\n"
                 "      list. Data given here becomes the tape's first session.\n"
                 "  %s append <tape-device> --card <card> [<file.tar>] [-T <filelist>] [--replace] ...\n"
                 "      Add files as one session: one data file, one manifest, two signatures of\n"
                 "      the issuer card. A file whose name is already on the tape stops the run\n"
                 "      before anything is written, unless --replace is given.\n"
                 "  %s finish <tape-device> --card <card>\n"
                 "      Close the tape for good; nothing can be added afterwards.\n"
                 "  %s list <tape-device> --card <opening-card> --trust <file>\n"
                 "  %s restore <tape-device> --card <opening-card> --trust <file> [-C <dir>] [--overwrite] [<path>...]\n"
                 "      Read the tape with one of the client's opening cards (its PIN from\n"
                 "      TAPIR_CARD_PIN or typed). The history is verified and the writer card\n"
                 "      checked against the trust file (lines 'master <fp>', 'writer <fp>',\n"
                 "      'revoked <fp>') before the card is asked; opening costs the card one\n"
                 "      unwrap. restore puts the files, or the given files and directories, into\n"
                 "      <dir> (default: here); a file is put in place only once it matches the\n"
                 "      signed file list. Existing files are kept unless --overwrite.\n"
                 "  %s card ...\n"
                 "      Make and inspect software cards (development only); see `%s card`.\n"
                 "  <card> is a card spec such as soft:<path>.\n",
                 argv0, argv0, argv0, argv0, argv0, argv0, argv0, argv0, argv0, argv0);
}

int main(int argc, char **argv)
{
    std::setlocale(LC_ALL, "");

    // Default command: mktapir <device> [--force] [-m N]
    // Detected when the first argument looks like a device path.
    if (argc >= 2 && std::string(argv[1]).rfind("/dev/", 0) == 0)
    {
        TapeOpts opts;
        opts.device = argv[1];
        std::string tarpath, filelist;
        bool force = false;
        CryptOpts crypt;

        // Optional positional tarpath: present when the next arg is not a flag.
        int start = 2;
        if (start < argc && argv[start][0] != '-')
            tarpath = argv[start++];

        auto extra = [&](const char *a, int &i, int argc, char **argv) -> bool {
            if (std::strcmp(a, "--force") == 0) { force = true; return true; }
            if (parse_crypt_opt(a, i, argc, argv, crypt)) return true;
            if ((std::strcmp(a, "-T") == 0 || std::strcmp(a, "--files-from") == 0) && i + 1 < argc)
            {
                filelist = argv[++i];
                return true;
            }
            return false;
        };
        if (!parse_tape_opts(argc, argv, start, opts, argv[0], extra))
        {
            usage(argv[0]);
            return 2;
        }
        if (!tarpath.empty() && !filelist.empty())
        {
            std::fprintf(stderr, "mktapir: a positional tar file and -T are mutually exclusive\n");
            return 2;
        }
        // Unlike `append`, a bare `mktapir <device>` with no data input writes an EMPTY
        // index (it does not read stdin) — so filelist is left empty here, not "-".
        return do_init(opts.device, tarpath, filelist, opts.bf, opts.mbf, opts.verbose, force, crypt);
    }

    if (argc >= 3 && std::strcmp(argv[1], "import") == 0)
    {
        TapeOpts opts;
        opts.device = argv[2];
        opts.bf = 0; // 0 = auto-detect
        std::vector<int> files;
        auto extra = [&](const char *a, int &i, int argc, char **argv) -> bool {
            if ((std::strcmp(a, "-f") == 0 || std::strcmp(a, "--tape-file") == 0) && i + 1 < argc)
            {
                for (int n : parse_int_list(argv[++i]))
                    files.push_back(n);
                return true;
            }
            return false;
        };
        if (!parse_tape_opts(argc, argv, 3, opts, argv[0], extra))
        {
            usage(argv[0]);
            return 2;
        }
        if (opts.device.rfind("/dev/", 0) != 0) { usage(argv[0]); return 2; }
        return do_import(opts.device, files, opts.bf, opts.mbf, opts.verbose);
    }

    if (argc >= 3 && std::strcmp(argv[1], "append") == 0)
    {
        TapeOpts opts;
        opts.device = argv[2];
        std::string tarpath, filelist;
        CryptOpts crypt;

        // Optional positional tarpath: present when the next arg is not a flag.
        int start = 3;
        if (start < argc && argv[start][0] != '-')
            tarpath = argv[start++];

        auto extra = [&](const char *a, int &i, int argc, char **argv) -> bool {
            if ((std::strcmp(a, "-T") == 0 || std::strcmp(a, "--files-from") == 0) && i + 1 < argc)
            {
                filelist = argv[++i];
                return true;
            }
            return parse_crypt_opt(a, i, argc, argv, crypt);
        };
        if (!parse_tape_opts(argc, argv, start, opts, argv[0], extra))
        {
            usage(argv[0]);
            return 2;
        }
        if (opts.device.rfind("/dev/", 0) != 0) { usage(argv[0]); return 2; }
        if (!tarpath.empty() && !filelist.empty())
        {
            std::fprintf(stderr, "mktapir: a positional tar file and -T are mutually exclusive\n");
            return 2;
        }
        // No tar file and no -T <file>: default to reading paths from stdin.
        if (tarpath.empty() && filelist.empty())
            filelist = "-";
        return do_append(opts.device, tarpath, filelist, opts.bf, opts.mbf, opts.verbose, crypt);
    }

    if (argc >= 3 && std::strcmp(argv[1], "finish") == 0)
    {
        TapeOpts opts;
        opts.device = argv[2];
        CryptOpts crypt;
        auto extra = [&](const char *a, int &i, int argc, char **argv) -> bool {
            return parse_crypt_opt(a, i, argc, argv, crypt);
        };
        if (!parse_tape_opts(argc, argv, 3, opts, argv[0], extra))
        {
            usage(argv[0]);
            return 2;
        }
        if (opts.device.rfind("/dev/", 0) != 0 || crypt.card.empty() || crypt.encrypt || crypt.replace)
        {
            usage(argv[0]);
            return 2;
        }
        return do_finish(opts.device, opts.mbf, opts.verbose, crypt);
    }

    if (argc >= 3 && (std::strcmp(argv[1], "list") == 0 || std::strcmp(argv[1], "restore") == 0))
    {
        const bool list_only = std::strcmp(argv[1], "list") == 0;
        TapeOpts opts;
        opts.device = argv[2];
        std::string card, trust, dest;
        bool overwrite = false;
        std::vector<std::string> paths;
        auto extra = [&](const char *a, int &i, int argc, char **argv) -> bool {
            if (std::strcmp(a, "--card") == 0 && i + 1 < argc) { card = argv[++i]; return true; }
            if (std::strcmp(a, "--trust") == 0 && i + 1 < argc) { trust = argv[++i]; return true; }
            if (list_only)
                return false;
            if ((std::strcmp(a, "-C") == 0 || std::strcmp(a, "--directory") == 0) && i + 1 < argc)
            {
                dest = argv[++i];
                return true;
            }
            if (std::strcmp(a, "--overwrite") == 0) { overwrite = true; return true; }
            if (a[0] != '-') { paths.emplace_back(a); return true; }
            return false;
        };
        if (!parse_tape_opts(argc, argv, 3, opts, argv[0], extra))
        {
            usage(argv[0]);
            return 2;
        }
        if (opts.device.rfind("/dev/", 0) != 0 || card.empty() || trust.empty())
        {
            std::fprintf(stderr, "mktapir: %s needs <tape-device>, --card <opening-card> and --trust <file>\n",
                         argv[1]);
            return 2;
        }
        return do_read(opts.device, opts.mbf, opts.verbose, card, trust, dest, overwrite, list_only, paths);
    }

    if (argc >= 2 && std::strcmp(argv[1], "card") == 0)
    {
#ifdef TAPIR_ENCRYPTION
        return mk::card_command(argc - 2, argv + 2);
#else
        std::fprintf(stderr, "mktapir: this build has no encryption support (it needs OpenSSL 3.5 or newer)\n");
        return 1;
#endif
    }

    usage(argv[0]);
    return 2;
}
