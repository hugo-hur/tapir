// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (C) 2026 Hugo Hurskainen

#include "encrypted_append.hpp"

#include "name_form.hpp"
#include "raii.hpp"
#include "session_entries.hpp"
#include "tape_format.hpp"
#include "tape_keys.hpp"
#include "tar_io.hpp"

#include <archive.h>

#include <unistd.h>

#include <cerrno>
#include <cstddef>
#include <map>
#include <span>
#include <utility>

namespace tapir
{
    using namespace security;

    namespace
    {
        const char *Describe(ChainStatus status)
        {
            switch (status)
            {
            case ChainStatus::Ok: return "ok";
            case ChainStatus::BadGenesis: return "the tape-start signature does not verify";
            case ChainStatus::WrongTape: return "a session belongs to another tape";
            case ChainStatus::BrokenLink: return "a session does not continue from the one before it";
            case ChainStatus::BadOrder: return "the session numbers do not increase";
            case ChainStatus::MissingSignature: return "the signature on the newest session is missing";
            case ChainStatus::BadStatementSignature: return "the issuer card did not sign the newest session";
            case ChainStatus::BadStartSignature: return "the issuer card did not start a session as its statement says";
            case ChainStatus::BadSignatureOrder: return "the card's signature numbers are out of order";
            case ChainStatus::BadFinal: return "the closing signature does not verify";
            }
            return "unknown";
        }
    } // namespace

    std::string DescribeManifestResult(const ManifestResult &result)
    {
        const std::string where = "session " + std::to_string(result.group + 1) + ": ";
        switch (result.status)
        {
        case ManifestStatus::Ok: return "ok";
        case ManifestStatus::BadEntriesHash: return where + "its file list is not the one it signed for";
        case ManifestStatus::BadTagsHash: return where + "its name tags are not the ones it signed for";
        case ManifestStatus::BadEncapsulation: return where + "its key material is not the one it signed for";
        case ManifestStatus::BadChain: return Describe(result.chain.status);
        }
        return "unknown";
    }

    namespace
    {
        // "/a/b/c" for member name "a/b/c": the form name tags are computed over.
        std::string TagPath(std::string_view member) { return "/" + std::string(member); }

        // The directories a member lies in, outermost first: "a", "a/b" for "a/b/c".
        std::vector<std::string_view> Ancestors(std::string_view member)
        {
            std::vector<std::string_view> out;
            for (std::size_t slash = member.find('/'); slash != std::string_view::npos;
                 slash = member.find('/', slash + 1))
                if (slash > 0)
                    out.push_back(member.substr(0, slash));
            return out;
        }

        // libarchive hands over the tar stream in pieces; pass them to the frame writer.
        la_ssize_t WriteCallback(struct archive *a, void *client, const void *buffer, size_t length)
        {
            auto *writer = static_cast<EncryptedFileWriter *>(client);
            const std::span<const std::byte> data(static_cast<const std::byte *>(buffer), length);
            if (!writer->Write(data))
            {
                archive_set_error(a, EIO, "could not write an encrypted block");
                return -1;
            }
            return static_cast<la_ssize_t>(length);
        }
    } // namespace

    EncryptedAppend::EncryptedAppend(std::string_view manifest_json, IssuerCard &card) : card_(card)
    {
        auto parsed = ManifestFromJson(manifest_json);
        if (!parsed)
            throw AppendError(LooksLikeEncryptedManifest(manifest_json)
                                  ? "the newest manifest on this tape is an encrypted one but is damaged"
                                  : "the newest manifest on this tape is not that of an encrypted tape");
        if (const ManifestResult result = VerifyManifest(*parsed); !result)
            throw AppendError("the tape's history does not verify: " + DescribeManifestResult(result));
        if (parsed->final_signature)
            throw AppendError("this tape has been finished; nothing can be added to it");
        try
        {
            if (!(card_.PublicKey() == parsed->genesis.issuer))
                throw AppendError("this tape was started by another issuer card");
        }
        catch (const CardError &e)
        {
            throw AppendError(std::string("the issuer card cannot be used: ") + e.what());
        }
        manifest_ = std::move(*parsed);
        live_ = LiveTags(manifest_);
    }

    const SecureBytes<kKeySize> &EncryptedAppend::NameKey()
    {
        if (session_)
            return session_->name_key;
        if (!name_key_)
        {
            try
            {
                name_key_.emplace(card_.NameKey(manifest_.genesis.uuid));
            }
            catch (const CardError &e)
            {
                throw AppendError(std::string("the issuer card gave no name key for this tape: ") + e.what());
            }
        }
        return *name_key_;
    }

    void EncryptedAppend::CheckNames(const std::vector<std::string> &names)
    {
        const SecureBytes<kKeySize> &key = NameKey();
        const auto is_live = [&](NameKind kind, std::string_view member) {
            return live_.contains(MakeNameTag(key.span(), kind, TagPath(member)));
        };

        // Keyed by the name's NFC form: two spellings of the same text are one name.
        std::map<std::string, std::string> files; // form -> member as given
        for (const std::string &name : names)
        {
            std::string member = tar_member_name(name);
            if (member.empty() || !UsablePath(member))
                throw AppendError("'" + name + "' is not a usable file name");
            const auto [at, added] = files.emplace(NameForm(member), member);
            if (!added)
                throw AppendError(at->second == member ? "'" + member + "' is listed more than once"
                                                       : "'" + at->second + "' and '" + member +
                                                             "' are the same name, written two ways");
        }
        for (const auto &[form, member] : files)
        {
            if (is_live(NameKind::File, member))
                throw AppendError("'" + member + "' already exists on the tape");
            if (is_live(NameKind::Directory, member))
                throw AppendError("'" + member + "' is a directory on the tape");
            for (const std::string_view dir : Ancestors(member))
            {
                if (is_live(NameKind::File, dir))
                    throw AppendError("'" + std::string(dir) + "' is a file on the tape, so '" + member +
                                      "' cannot be put under it");
                if (files.contains(NameForm(dir)))
                    throw AppendError("'" + std::string(dir) + "' is listed both as a file and as a directory");
            }
        }
    }

    void EncryptedAppend::Begin(std::uint32_t data_tape_file, std::uint32_t block_factor)
    {
        if (session_ || finished_)
            throw std::logic_error("EncryptedAppend::Begin called twice");
        if (block_factor == 0)
            throw AppendError("the blocking factor must not be zero");
        const Hash prev = manifest_.groups.empty() ? GenesisHash(manifest_.genesis)
                                                   : StatementHash(manifest_.groups.back().statement);
        try
        {
            session_.emplace(BeginWriteSession(card_, manifest_.genesis, prev, data_tape_file, block_factor));
        }
        catch (const CardError &e)
        {
            throw AppendError(std::string("the issuer card refused to start a session: ") + e.what());
        }
        name_key_.reset(); // the session carries the same key from here on
        data_tape_file_ = data_tape_file;
        block_factor_ = block_factor;
    }

    std::uint64_t EncryptedAppend::generation() const
    {
        if (!session_)
            throw std::logic_error("EncryptedAppend::generation before Begin");
        return session_->record.generation;
    }

    std::int64_t EncryptedAppend::stream_block_bytes() const
    {
        if (block_factor_ == 0)
            throw std::logic_error("EncryptedAppend::stream_block_bytes before Begin");
        return static_cast<std::int64_t>(FramePlainBytes(block_factor_));
    }

    bool EncryptedAppend::WriteDataFile(int fd, const std::function<bool(struct archive *out)> &fill)
    {
        if (!session_ || summary_ || finished_)
            throw std::logic_error("EncryptedAppend::WriteDataFile needs Begin first and runs once");

        // One write() per block, never split: on a tape drive each write is one tape block.
        const BlockSink sink = [fd](std::span<const std::byte> block) {
            for (;;)
            {
                const ssize_t n = ::write(fd, block.data(), block.size());
                if (n == static_cast<ssize_t>(block.size()))
                    return true;
                if (n < 0 && errno == EINTR)
                    continue;
                return false;
            }
        };

        try
        {
            const SessionHeader header = MakeHeader(manifest_.genesis, *session_);
            EncryptedFileWriter writer(header, *session_, sink);

            ArchiveWritePtr out(archive_write_new());
            if (!out)
                return false;
            archive_write_set_format_pax_restricted(out.get());
            // libarchive buffers one frame's worth and hands it over; the frame
            // writer pads the final frame itself, so no padding is asked for here.
            archive_write_set_bytes_per_block(out.get(), static_cast<int>(writer.frame_bytes()));
            archive_write_set_bytes_in_last_block(out.get(), 1);
            if (archive_write_open(out.get(), &writer, nullptr, WriteCallback, nullptr) != ARCHIVE_OK)
                return false;
            if (!fill(out.get()))
                return false;
            if (archive_write_close(out.get()) != ARCHIVE_OK)
                return false;

            DataFileSummary summary;
            if (!writer.Finish(summary))
                return false;
            summary_ = summary;
            return true;
        }
        catch (const std::runtime_error &)
        {
            return false; // the header blocks could not be written
        }
    }

    void EncryptedAppend::AddMember(const std::string &name, std::int64_t block, std::int64_t offset,
                                    const std::string &sha256, std::uint64_t size, time_t mtime, mode_t mode)
    {
        Member member;
        member.file.path = name;
        member.file.size = size;
        member.file.mtime = static_cast<std::int64_t>(mtime);
        member.file.perm = static_cast<std::uint32_t>(mode) & 07777u;
        member.file.sha256 = sha256;
        if (block >= 0 && offset >= 0)
        {
            member.stream_block = block;
            member.file.tape_block_offset = offset;
        }
        members_.push_back(std::move(member));
    }

    std::string EncryptedAppend::Finish(std::uint32_t manifest_tape_file, std::int64_t now)
    {
        if (!session_ || !summary_ || finished_)
            throw std::logic_error("EncryptedAppend::Finish needs a written data file and runs once");
        const WriteSession &session = *session_;

        SessionEntries entries;
        std::vector<NameTag> added, deleted;
        std::set<NameTag> added_set;
        for (const Member &member : members_)
        {
            FileEntry file = member.file;
            if (member.stream_block >= 0) // frames are numbered after the header blocks
                file.tape_block = member.stream_block + static_cast<std::int64_t>(summary_->header_blocks);
            const std::string path = file.path;
            entries.ops.push_back(EntryOp{EntryOp::Kind::File, std::move(file), {}, {}});

            const NameTag tag = MakeNameTag(session.name_key.span(), NameKind::File, TagPath(path));
            if (added_set.insert(tag).second)
            {
                added.push_back(tag);
                // A name that was already on the tape (CheckNames skipped): the new
                // file replaces it, which the tags express as deleted and created.
                if (live_.contains(tag))
                    deleted.push_back(tag);
            }
            for (const std::string_view dir : Ancestors(path))
            {
                const NameTag dir_tag = MakeNameTag(session.name_key.span(), NameKind::Directory, TagPath(dir));
                if (!live_.contains(dir_tag) && added_set.insert(dir_tag).second)
                    added.push_back(dir_tag);
            }
        }

        Statement statement;
        statement.data_tape_file = data_tape_file_;
        statement.block_factor = block_factor_;
        statement.block_count = summary_->block_count;
        statement.root = summary_->root;
        statement.genesis_hash = GenesisHash(manifest_.genesis);
        statement.claimed_time = now;

        SessionGroup group = MakeGroup(session, statement, manifest_tape_file, std::move(added), std::move(deleted),
                                       EntriesToBytes(entries));
        // The card signs the statement last, when nothing but the tape write can
        // still go wrong: a signature is not spent on a group that does not fit.
        CheckAppend(manifest_, session, group);
        CardSignature signature;
        try
        {
            signature = EndWriteSession(card_, session, StatementBodyHash(group.statement));
        }
        catch (const CardError &e)
        {
            throw AppendError(std::string("the issuer card refused to sign the session's statement: ") + e.what());
        }
        manifest_ = AppendSession(manifest_, session, std::move(group), std::move(signature));
        live_ = LiveTags(manifest_);
        finished_ = true;
        session_.reset(); // wipes the session's data, index and name keys
        return ManifestToJson(manifest_);
    }

    std::string StartEncryptedTape(IssuerCard &card, Certification certification)
    {
        try
        {
            EncryptedManifest manifest;
            manifest.genesis = StartTape(card, certification);
            return ManifestToJson(manifest);
        }
        catch (const CardError &e)
        {
            throw AppendError(std::string("the issuer card cannot start a tape: ") + e.what());
        }
        catch (const std::invalid_argument &e)
        {
            throw AppendError(e.what()); // the key list holds a card this build cannot wrap to
        }
    }

    std::string FinishEncryptedTape(std::string_view manifest_json, IssuerCard &card)
    {
        // The same checks as for an append: right tape, right card, history intact, not finished yet.
        const EncryptedAppend checked(manifest_json, card);
        EncryptedManifest manifest = checked.manifest();
        const Hash tip = manifest.groups.empty() ? GenesisHash(manifest.genesis)
                                                 : StatementHash(manifest.groups.back().statement);
        try
        {
            manifest.final_signature = card.Finish(manifest.genesis.uuid, tip);
        }
        catch (const CardError &e)
        {
            throw AppendError(std::string("the issuer card refused to finish the tape: ") + e.what());
        }
        if (const ManifestResult result = VerifyManifest(manifest); !result)
            throw AppendError("the finished tape does not verify: " + DescribeManifestResult(result));
        return ManifestToJson(manifest);
    }

} // namespace tapir
