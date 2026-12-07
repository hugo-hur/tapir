// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (C) 2026 Hugo Hurskainen

#include "encrypted_restore.hpp"

#include "encrypted_append.hpp"
#include "name_form.hpp"
#include "raii.hpp"
#include "security.hpp"
#include "tape_format.hpp"
#include "tape_keys.hpp"
#include "tape_stream.hpp"
#include "tar_io.hpp"

#include <archive.h>
#include <archive_entry.h>

#include <config.h>
#include <fcntl.h> // with HAVE_OPENAT2 (glibc >= 2.43): openat2() and struct open_how
#ifndef HAVE_OPENAT2
#include <linux/openat2.h> // struct open_how; glibc's <fcntl.h> would clash with it
#include <sys/syscall.h>
#endif
#include <sys/stat.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <cerrno>
#include <cstdio>
#include <condition_variable>
#include <cstring>
#include <cstdint>
#include <deque>
#include <map>
#include <mutex>
#include <thread>
#include <span>
#include <string>
#include <string_view>
#include <utility>

namespace tapir
{
    using namespace security;

    namespace
    {
        bool IsAtOrUnder(std::string_view candidate, std::string_view path)
        {
            return path.empty() || candidate == path ||
                   (candidate.size() > path.size() && candidate.starts_with(path) && candidate[path.size()] == '/');
        }

        std::string Errno(const char *what) { return std::string(what) + ": " + std::strerror(errno); }

        // The member name a listed file has in its tar stream.
        const std::string &TapeName(const ListedFile &file)
        {
            return file.tape_member.empty() ? file.file.path : file.tape_member;
        }

        // ── the destination, without following symbolic links ─────────────────

        // Split "a/b/c" into its components; empty if the path is not usable
        // (UsablePath: an empty, "." or ".." component, or a control character).
        // The file list was checked when it was read; this checks again right
        // before the names reach the file system.
        std::vector<std::string> Components(std::string_view path)
        {
            if (!UsablePath(path))
                return {};
            std::vector<std::string> out;
            std::size_t start = 0;
            for (;;)
            {
                const std::size_t slash = path.find('/', start);
                const std::string_view part = path.substr(start, slash == std::string_view::npos ? slash : slash - start);
                if (part.empty() || part == "." || part == "..")
                    return {};
                out.emplace_back(part);
                if (slash == std::string_view::npos)
                    return out;
                start = slash + 1;
            }
        }

        // One path component that names an entry of its own directory: not empty,
        // no '/', no NUL, not "." or "..". mkdirat and renameat2 cannot be told to
        // stay beneath a directory as openat2 can, so they only ever get these.
        bool IsPlainName(std::string_view name)
        {
            return !name.empty() && name != "." && name != ".." && name.find('/') == std::string_view::npos &&
                   name.find('\0') == std::string_view::npos;
        }

        // Open (creating as needed) the directory `dirs` under `root`. The kernel
        // keeps every step beneath the directory before it (OpenBeneath), so a
        // name that would lead out of the destination or through a symbolic link
        // is refused there, whatever the checks before it let through.
        Fd OpenDirectory(int root, std::span<const std::string> dirs, std::string &error)
        {
            Fd current(::fcntl(root, F_DUPFD_CLOEXEC, 0));
            if (!current.valid())
            {
                error = Errno("cannot use the destination");
                return Fd();
            }
            for (const std::string &dir : dirs)
            {
                if (!IsPlainName(dir))
                {
                    error = "a directory in its path is not a plain name";
                    return Fd();
                }
                constexpr int kFlags = O_RDONLY | O_DIRECTORY | O_NOFOLLOW;
                Fd next(OpenBeneath(current.get(), dir, kFlags));
                if (!next.valid() && errno == ENOENT)
                {
                    if (::mkdirat(current.get(), dir.c_str(), 0755) != 0 && errno != EEXIST)
                    {
                        error = Errno(("cannot make directory '" + dir + "'").c_str());
                        return Fd();
                    }
                    next = Fd(OpenBeneath(current.get(), dir, kFlags));
                }
                if (!next.valid())
                {
                    error = (errno == ELOOP || errno == ENOTDIR)
                                ? "'" + dir + "' exists in the destination and is not a directory (or is a symbolic link)"
                            : errno == EXDEV ? "'" + dir + "' would lead out of the destination"
                                             : Errno(("cannot open directory '" + dir + "'").c_str());
                    return Fd();
                }
                current = std::move(next);
            }
            return current;
        }

        // A file written under a temporary name, waiting to be renamed into place.
        struct Pending
        {
            const ListedFile *file = nullptr;
            Fd dir;
            std::string temp;
            std::string name;
        };

        std::string TempName()
        {
            static unsigned counter = 0;
            std::array<std::byte, 6> r{};
            RandomBytes(r);
            std::string hex;
            for (const std::byte b : r)
            {
                static constexpr char digits[] = "0123456789abcdef";
                hex += digits[std::to_integer<unsigned>(b) >> 4];
                hex += digits[std::to_integer<unsigned>(b) & 0xf];
            }
            return ".tapir-restore-" + std::to_string(::getpid()) + "-" + std::to_string(++counter) + "-" + hex;
        }

        // Put a pending file under its name. Without `overwrite` an existing name is left alone.
        bool Commit(Pending &p, bool overwrite, std::string &error)
        {
            const int r = ::renameat2(p.dir.get(), p.temp.c_str(), p.dir.get(), p.name.c_str(),
                                      overwrite ? 0u : static_cast<unsigned>(RENAME_NOREPLACE));
            if (r == 0)
                return true;
            error = errno == EEXIST ? "it exists in the destination already (use overwrite to replace it)"
                                    : Errno("cannot put it in place");
            ::unlinkat(p.dir.get(), p.temp.c_str(), 0);
            return false;
        }

        void Discard(Pending &p) { ::unlinkat(p.dir.get(), p.temp.c_str(), 0); }

        // ── the data file as blocks ───────────────────────────────────────────

        enum class Got
        {
            Block,
            End,   // end of the data file (a filemark on tape, end of an ordinary file)
            Short, // fewer bytes than a block: a block of another size, or a cut file
            Error,
            Limit, // ReadAhead only: it read as many blocks as it may and stopped
        };

        // One whole block. On a tape each read() returns one tape block; an
        // ordinary file may need several reads.
        Got ReadBlock(int fd, std::span<std::byte> block)
        {
            std::size_t got = 0;
            while (got < block.size())
            {
                const ssize_t n = ::read(fd, block.data() + got, block.size() - got);
                if (n < 0)
                {
                    if (errno == EINTR)
                        continue;
                    return Got::Error;
                }
                if (n == 0)
                    break;
                got += static_cast<std::size_t>(n);
            }
            if (got == 0)
                return Got::End;
            return got == block.size() ? Got::Block : Got::Short;
        }

        // Reads a data file's blocks ahead on a thread of its own, a batch at a
        // time, so the drive reads while the batch before it is opened. It reads
        // at most `limit` blocks, and stops at the first read that does not give
        // a whole block; why it stopped comes with the batch that ends there. At
        // most kBuffers batches exist at a time, so it stays a little ahead only.
        class ReadAhead
        {
        public:
            struct Batch
            {
                std::vector<std::byte> blocks;
                std::size_t count = 0;  // whole blocks in `blocks`
                Got end = Got::Block;   // Block: more may follow; else why reading stopped after them
                int error = 0;          // errno, for Got::Error
            };

            ReadAhead(int fd, std::size_t block_bytes, std::size_t batch_blocks, std::uint64_t limit)
                : fd_(fd), block_bytes_(block_bytes), batch_blocks_(batch_blocks), limit_(limit),
                  thread_([this](std::stop_token st) { Loop(st); })
            {
            }

            ~ReadAhead()
            {
                thread_.request_stop();
                cv_.notify_all();
            } // jthread joins once the read it may be in returns

            // The next batch, in order; waits for it.
            Batch Next()
            {
                std::unique_lock lock(mutex_);
                cv_.wait(lock, [&] { return !ready_.empty(); });
                Batch batch = std::move(ready_.front());
                ready_.pop_front();
                return batch;
            }

            // Give a batch's buffer back once its blocks are no longer needed.
            void Recycle(std::vector<std::byte> buffer)
            {
                {
                    std::lock_guard lock(mutex_);
                    free_.push_back(std::move(buffer));
                }
                cv_.notify_all();
            }

        private:
            static constexpr std::size_t kBuffers = 3;

            void Loop(std::stop_token st)
            {
                std::uint64_t read = 0;
                std::size_t buffers = 0;
                for (;;)
                {
                    Batch batch;
                    {
                        std::unique_lock lock(mutex_);
                        if (!cv_.wait(lock, st, [&] { return !free_.empty() || buffers < kBuffers; }))
                            return;
                        if (!free_.empty())
                        {
                            batch.blocks = std::move(free_.back());
                            free_.pop_back();
                        }
                        else
                            ++buffers;
                    }
                    batch.blocks.resize(batch_blocks_ * block_bytes_);
                    while (batch.count < batch_blocks_ && !st.stop_requested())
                    {
                        if (read == limit_)
                        {
                            batch.end = Got::Limit;
                            break;
                        }
                        const Got got =
                            ReadBlock(fd_, std::span(batch.blocks).subspan(batch.count * block_bytes_, block_bytes_));
                        if (got != Got::Block)
                        {
                            batch.end = got;
                            batch.error = errno;
                            break;
                        }
                        ++batch.count;
                        ++read;
                    }
                    const bool done = batch.end != Got::Block || st.stop_requested();
                    {
                        std::lock_guard lock(mutex_);
                        ready_.push_back(std::move(batch));
                    }
                    cv_.notify_all();
                    if (done)
                        return;
                }
            }

            int fd_;
            std::size_t block_bytes_;
            std::size_t batch_blocks_;
            std::uint64_t limit_;
            std::mutex mutex_;
            std::condition_variable_any cv_;
            std::deque<Batch> ready_;
            std::vector<std::vector<std::byte>> free_;
            std::jthread thread_; // last: starts after everything it uses
        };

        // Feeds a data file's frames to libarchive as its tar stream: the blocks
        // after the header come from ReadAhead and are opened a batch at a time.
        class FrameSource
        {
        public:
            // `fd` is positioned just after the header blocks, which `reader` has
            // had. At most `limit` blocks are read from it, `batch` at a time.
            FrameSource(int fd, EncryptedFileReader &reader, std::size_t block_bytes, std::size_t batch,
                        std::uint64_t limit)
                : reader_(reader), block_bytes_(block_bytes), frame_bytes_(reader.frame_bytes()), batch_(batch),
                  plain_(batch_ * frame_bytes_), steps_(batch_), ahead_(fd, block_bytes, batch_, limit)
            {
            }

            ~FrameSource() { SecureWipe(plain_); }

            // Open the next frame into frame(). False with error() set if it fails.
            bool Next()
            {
                for (;;)
                {
                    if (pos_ < fed_)
                    {
                        const std::uint64_t number = first_ + pos_;
                        const EncryptedFileReader::Step step = steps_[pos_];
                        frame_ = std::span(plain_).subspan(pos_ * frame_bytes_, frame_bytes_);
                        ++pos_;
                        switch (step)
                        {
                        case EncryptedFileReader::Step::Data: return true;
                        case EncryptedFileReader::Step::LastData: last_seen_ = true; return true;
                        case EncryptedFileReader::Step::Damaged:
                            error_ = "block " + std::to_string(number) +
                                     " does not decrypt: it is damaged, or was not written for this place";
                            return false;
                        case EncryptedFileReader::Step::Header:
                        case EncryptedFileReader::Step::AfterEnd: break;
                        }
                        error_ = "block " + std::to_string(number) + " is out of place";
                        return false;
                    }
                    if (end_ != Got::Block)
                    {
                        const std::string number = std::to_string(reader_.blocks());
                        switch (end_)
                        {
                        case Got::End: error_ = "the data file ends before its last block"; break;
                        case Got::Short: error_ = "block " + number + " is not a whole block"; break;
                        case Got::Error:
                            errno = end_errno_;
                            error_ = Errno(("block " + number + " cannot be read").c_str());
                            break;
                        case Got::Limit:
                        case Got::Block: error_ = "it has more blocks than its statement says"; break;
                        }
                        return false;
                    }
                    Load();
                }
            }

            // What follows the last frame: End for a data file that ends there.
            // Sets errno for Got::Error.
            Got AfterLast()
            {
                if (pos_ < count_)
                    return Got::Block; // more blocks in the batch the last frame came in
                for (;;)
                {
                    if (end_ != Got::Block)
                    {
                        errno = end_errno_;
                        // At the limit nothing more was read; the block count, checked
                        // next, tells whether the file is longer than its statement.
                        return end_ == Got::Limit ? Got::End : end_;
                    }
                    Load();
                    if (count_ > 0)
                        return Got::Block;
                }
            }

            std::span<const std::byte> frame() const noexcept { return frame_; }
            bool last_seen() const noexcept { return last_seen_; }
            const std::string &error() const noexcept { return error_; }

        private:
            // The next batch from ReadAhead, opened. After the last frame its
            // blocks are only counted.
            void Load()
            {
                ReadAhead::Batch batch = ahead_.Next();
                first_ = reader_.blocks();
                count_ = batch.count;
                end_ = batch.end;
                end_errno_ = batch.error;
                pos_ = 0;
                fed_ = count_ == 0 || last_seen_
                           ? 0
                           : reader_.FeedMany(std::span(batch.blocks).first(count_ * block_bytes_),
                                              std::span(plain_).first(count_ * frame_bytes_),
                                              std::span(steps_).first(count_));
                ahead_.Recycle(std::move(batch.blocks));
            }

            EncryptedFileReader &reader_;
            std::size_t block_bytes_;
            std::size_t frame_bytes_;
            std::size_t batch_;
            std::vector<std::byte> plain_; // the batch's frames, opened
            std::vector<EncryptedFileReader::Step> steps_;
            std::uint64_t first_ = 0;  // block number of the batch's first block
            std::size_t count_ = 0;    // blocks in the batch
            std::size_t fed_ = 0;      // blocks the reader took (fewer after a damaged one)
            std::size_t pos_ = 0;      // next frame to hand out
            Got end_ = Got::Block;     // why reading stopped after this batch, if it did
            int end_errno_ = 0;
            std::span<const std::byte> frame_;
            bool last_seen_ = false;
            std::string error_; // why the stream stopped early
            ReadAhead ahead_;   // last: its thread starts after the rest is set up
        };

        la_ssize_t ReadCallback(struct archive *a, void *client, const void **buffer)
        {
            auto *src = static_cast<FrameSource *>(client);
            if (src->last_seen() || !src->error().empty())
                return 0;
            if (!src->Next())
            {
                archive_set_error(a, EIO, "%s", src->error().c_str());
                return -1;
            }
            *buffer = src->frame().data();
            return static_cast<la_ssize_t>(src->frame().size());
        }

        // Copy the current member's data into `fd`, hashing it. Holes in a sparse
        // member are written out as zeros so the hash covers them too.
        bool CopyMember(struct archive *a, int fd, Sha256 &sha, std::uint64_t &total, std::string &error)
        {
            const void *buf = nullptr;
            size_t size = 0;
            la_int64_t offset = 0;
            static const std::vector<char> zeros(64 * 1024, 0);
            const auto put = [&](const void *data, std::size_t n) {
                const char *p = static_cast<const char *>(data);
                while (n > 0)
                {
                    const ssize_t w = ::write(fd, p, n);
                    if (w < 0)
                    {
                        if (errno == EINTR)
                            continue;
                        error = Errno("cannot write");
                        return false;
                    }
                    sha.update(p, static_cast<std::size_t>(w));
                    p += w;
                    n -= static_cast<std::size_t>(w);
                    total += static_cast<std::uint64_t>(w);
                }
                return true;
            };
            for (;;)
            {
                const int r = archive_read_data_block(a, &buf, &size, &offset);
                if (r == ARCHIVE_EOF)
                    return true;
                if (r != ARCHIVE_OK && r != ARCHIVE_WARN)
                {
                    const char *why = archive_error_string(a);
                    error = std::string("its data cannot be read: ") + (why ? why : "tar error");
                    return false;
                }
                if (offset < 0 || static_cast<std::uint64_t>(offset) < total)
                {
                    error = "its tar member is malformed";
                    return false;
                }
                while (total < static_cast<std::uint64_t>(offset))
                    if (!put(zeros.data(), std::min<std::uint64_t>(zeros.size(), static_cast<std::uint64_t>(offset) - total)))
                        return false;
                if (!put(buf, size))
                    return false;
            }
        }
    } // namespace

    namespace
    {
        // openat2 through the C library where it has it (configure: HAVE_OPENAT2),
        // else straight through the system call. Either gives -1 and ENOSYS on a
        // kernel without it.
        int Openat2(int dir, const char *path, struct open_how &how)
        {
#ifdef HAVE_OPENAT2
            return ::openat2(dir, path, &how, sizeof how);
#else
            return static_cast<int>(::syscall(SYS_openat2, dir, path, &how, sizeof how));
#endif
        }
    } // namespace

    int OpenBeneath(int dir, const std::string &name, int flags, mode_t mode)
    {
        if (name.find('\0') != std::string::npos) // c_str() would cut it short
        {
            errno = EINVAL;
            return -1;
        }
        struct open_how how{};
        how.flags = static_cast<std::uint64_t>(flags | O_CLOEXEC);
        how.mode = (flags & O_CREAT) ? mode : 0;
        how.resolve = RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS;
        for (;;)
        {
            const int fd = Openat2(dir, name.c_str(), how);
            if (fd >= 0)
                return fd;
            if (errno == EAGAIN || errno == EINTR) // EAGAIN: a rename raced the lookup; the kernel asks to retry
                continue;
            if (errno != ENOSYS)
                return -1;
            break;
        }
        // No openat2 (Linux before 5.6, or a sandbox that answers ENOSYS): open one
        // plain component only, without following a symbolic link.
        if (name.empty() || name == "." || name == ".." || name.find('/') != std::string::npos)
        {
            errno = EXDEV;
            return -1;
        }
        return ::openat(dir, name.c_str(), flags | O_NOFOLLOW | O_CLOEXEC, mode);
    }

    EncryptedRestore::EncryptedRestore(std::string_view manifest_json, const TrustPolicy &policy)
    {
        auto parsed = ManifestFromJson(manifest_json);
        if (!parsed)
            throw RestoreError(LooksLikeEncryptedManifest(manifest_json)
                                   ? "the newest manifest on this tape is an encrypted one but is damaged"
                                   : "the newest manifest on this tape is not that of an encrypted tape");
        if (const ManifestResult result = VerifyManifest(*parsed); !result)
            throw RestoreError("the tape's history does not verify: " + DescribeManifestResult(result));
        if (const TrustStatus trust = VerifyTrust(parsed->genesis, policy); trust != TrustStatus::Ok)
            throw RestoreError(std::string("this tape is not trusted: ") + TrustStatusText(trust));
        manifest_ = std::move(*parsed);
    }

    void EncryptedRestore::Unlock(OpeningCard &card)
    {
        if (tape_secret_)
            throw std::logic_error("EncryptedRestore::Unlock called twice");
        UnwrapResult opened;
        try
        {
            opened = UnwrapTapeKey(card, manifest_.genesis.keys);
        }
        catch (const CardError &e)
        {
            throw RestoreError(std::string("the opening card refused: ") + e.what());
        }
        switch (opened.status)
        {
        case UnwrapStatus::Ok: break;
        case UnwrapStatus::NotARecipient: throw RestoreError("this tape was not written for this opening card");
        case UnwrapStatus::UnsupportedSuite:
            throw RestoreError("this tape's key for this card is of a kind this build cannot open");
        case UnwrapStatus::Damaged: throw RestoreError("this tape's key for this card is damaged");
        }

        Listing listing;
        for (std::size_t i = 0; i < manifest_.groups.size(); ++i)
        {
            const SessionGroup &group = manifest_.groups[i];
            const std::string where = "session " + std::to_string(group.statement.generation) + ": ";
            std::optional<SessionEntries> entries;
            try
            {
                const SessionReadKeys keys = OpenSession(*opened.tape_secret, manifest_.genesis.keys.tape_pub,
                                                         manifest_.genesis.uuid, SessionRecordOf(group));
                const auto bytes = OpenEntries(keys.index_key.span(), manifest_.genesis.uuid,
                                               group.statement.generation, group.entries_ct);
                if (!bytes)
                    throw RestoreError(where + "its file list does not open");
                entries = EntriesFromBytes(*bytes);
            }
            catch (const CryptoError &e)
            {
                throw RestoreError(where + "its key material is unusable: " + e.what());
            }
            if (!entries)
                throw RestoreError(where + "its file list opens but is not one this build can read");
            ApplyEntries(listing, *entries, group.statement);
        }
        listing_ = std::move(listing);
        tape_secret_.emplace(std::move(*opened.tape_secret));
    }

    const Listing &EncryptedRestore::listing() const
    {
        if (!tape_secret_)
            throw std::logic_error("EncryptedRestore::listing before Unlock");
        return listing_;
    }

    std::vector<RestorePlan> EncryptedRestore::Plan(const std::vector<std::string> &select) const
    {
        const Listing &all = listing();
        std::vector<std::string> wanted;
        for (const std::string &s : select)
        {
            std::string m = tar_member_name(s);
            while (!m.empty() && m.back() == '/')
                m.pop_back();
            if (m == ".")
                m.clear();
            wanted.push_back(NameForm(m)); // the listing is keyed by name form
        }
        std::vector<bool> matched(wanted.size(), false);

        std::map<std::uint64_t, std::size_t> group_of; // generation → index
        for (std::size_t i = 0; i < manifest_.groups.size(); ++i)
            group_of[manifest_.groups[i].statement.generation] = i;

        std::map<std::uint32_t, RestorePlan> plans; // by data tape file: tape order
        for (const auto &[path, file] : all)
        {
            bool take = wanted.empty();
            for (std::size_t i = 0; i < wanted.size(); ++i)
                if (IsAtOrUnder(path, wanted[i]))
                    take = matched[i] = true;
            if (!take)
                continue;
            const auto g = group_of.find(file.generation);
            if (g == group_of.end())
                throw std::logic_error("a listed file names a session that is not in the manifest");
            RestorePlan &plan = plans[file.data_tape_file];
            plan.group = g->second;
            plan.data_tape_file = file.data_tape_file;
            plan.files.push_back(file);
        }
        for (std::size_t i = 0; i < wanted.size(); ++i)
            if (!matched[i])
                throw RestoreError("'" + select[i] + "' is not on the tape");

        std::vector<RestorePlan> out;
        for (auto &[tape_file, plan] : plans)
            out.push_back(std::move(plan));
        return out;
    }

    RestoreReport EncryptedRestore::RestoreDataFile(const RestorePlan &plan, int fd,
                                                    const RestoreOptions &options) const
    {
        if (!tape_secret_)
            throw std::logic_error("EncryptedRestore::RestoreDataFile before Unlock");
        const SessionGroup &group = manifest_.groups.at(plan.group);
        const Statement &st = group.statement;
        const std::string where = "tape file " + std::to_string(st.data_tape_file) + ": ";
        RestoreReport report;
        const auto problem = [&](const std::string &text) { report.problems.push_back(text); };
        const auto all_files_lost = [&](const std::string &why) {
            for (const ListedFile &f : plan.files)
                problem(f.file.path + ": not restored: " + why);
        };

        Fd root(::open(options.destination.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC));
        if (!root.valid())
            throw RestoreError(Errno(("cannot open the destination " + options.destination).c_str()));

        // ·· the header blocks: they must be this session's, as its start signature says ··
        const std::size_t B = BlockBytes(st.block_factor);
        std::vector<std::byte> header_bytes(B);
        if (ReadBlock(fd, header_bytes) != Got::Block)
        {
            problem(where + "its first block cannot be read");
            all_files_lost("its data file cannot be read");
            return report;
        }
        const auto length = HeaderLength(header_bytes);
        if (!length)
        {
            problem(where + "it does not start with a session header");
            all_files_lost("its data file is not the one the manifest names");
            return report;
        }
        const std::uint64_t header_blocks = std::max<std::uint64_t>(1, (*length + B - 1) / B);
        if (header_blocks >= st.block_count)
        {
            problem(where + "its header is longer than the signed statement allows");
            all_files_lost("its data file is not the one the manifest names");
            return report;
        }
        header_bytes.resize(header_blocks * B);
        for (std::uint64_t k = 1; k < header_blocks; ++k)
            if (ReadBlock(fd, std::span(header_bytes).subspan(k * B, B)) != Got::Block)
            {
                problem(where + "its header blocks cannot be read");
                all_files_lost("its data file cannot be read");
                return report;
            }
        const auto header = DecodeHeader(header_bytes);
        if (!header || VerifyHeader(*header) != HeaderStatus::Ok ||
            GenesisHash(header->genesis) != GenesisHash(manifest_.genesis) || header->session.C != group.C ||
            header->session.E != group.E || header->session.generation != st.generation ||
            header->data_tape_file != st.data_tape_file || header->block_factor != st.block_factor)
        {
            problem(where + "its header is not that of session " + std::to_string(st.generation) + " of this tape");
            all_files_lost("its data file is not the one the manifest names");
            return report;
        }

        std::optional<SessionReadKeys> keys;
        try
        {
            keys.emplace(OpenSession(*tape_secret_, manifest_.genesis.keys.tape_pub, manifest_.genesis.uuid,
                                     SessionRecordOf(group)));
        }
        catch (const CryptoError &e)
        {
            problem(where + "its key material is unusable: " + e.what());
            all_files_lost("its key cannot be derived");
            return report;
        }
        EncryptedFileReader reader(manifest_.genesis.uuid, st.generation, st.block_factor, header_blocks,
                                   keys->data_key.span());
        std::vector<std::byte> scratch(reader.frame_bytes());
        for (std::uint64_t k = 0; k < header_blocks; ++k)
            if (reader.Feed(std::span(header_bytes).subspan(k * B, B), scratch) != EncryptedFileReader::Step::Header)
                throw std::logic_error("header block not taken as one");

        // ·· which member is which file: by the position the list records, else by name ··
        const std::int64_t P = static_cast<std::int64_t>(reader.frame_bytes());
        std::map<std::int64_t, std::size_t> by_position;
        std::multimap<std::string, std::size_t> by_name;
        for (std::size_t i = 0; i < plan.files.size(); ++i)
        {
            const FileEntry &f = plan.files[i].file;
            const std::int64_t first = static_cast<std::int64_t>(header_blocks);
            if (f.tape_block >= first && f.tape_block_offset >= 0 && f.tape_block_offset < P)
                by_position[(f.tape_block - first) * P + f.tape_block_offset] = i;
            else
                by_name.emplace(TapeName(plan.files[i]), i);
        }
        std::vector<bool> seen(plan.files.size(), false);
        std::vector<Pending> waiting; // written, but with no SHA-256 to check: wait for the root

        // Never more than the statement's blocks and one more, which on a good
        // data file is the end (the filemark), as reading block by block found it.
        const std::uint64_t limit = st.block_count > header_blocks ? st.block_count - header_blocks + 1 : 1;
        FrameSource source(fd, reader, B,
                           options.batch_blocks ? options.batch_blocks : DefaultBatchFrames(st.block_factor), limit);

        ArchiveReadPtr a(archive_read_new());
        archive_read_support_format_tar(a.get());
        std::string stream_problem;
        if (archive_read_open(a.get(), &source, nullptr, ReadCallback, nullptr) != ARCHIVE_OK)
            stream_problem = source.error().empty() ? "its tar stream cannot be read" : source.error();
        else
        {
            struct archive_entry *e = nullptr;
            int r;
            while ((r = archive_read_next_header(a.get(), &e)) == ARCHIVE_OK || r == ARCHIVE_WARN)
            {
                if (archive_entry_filetype(e) != AE_IFREG)
                    continue;
                const char *raw = archive_entry_pathname_utf8(e);
                if (!raw)
                    raw = archive_entry_pathname(e);
                const std::string name = tar_member_name(raw ? raw : "");
                const std::int64_t position = archive_read_header_position(a.get());

                std::optional<std::size_t> index;
                if (const auto it = by_position.find(position); it != by_position.end())
                {
                    index = it->second;
                    by_position.erase(it);
                    if (TapeName(plan.files[*index]) != name)
                    {
                        seen[*index] = true;
                        problem(plan.files[*index].file.path + ": not restored: the tar member at its recorded "
                                                               "place is '" + name + "'");
                        continue;
                    }
                }
                else if (const auto it = by_name.find(name); it != by_name.end())
                {
                    index = it->second;
                    by_name.erase(it);
                }
                if (!index)
                    continue; // not wanted; libarchive skips its data
                seen[*index] = true;
                const ListedFile &file = plan.files[*index];

                // Write it under a temporary name next to where it belongs.
                const std::vector<std::string> parts = Components(file.file.path);
                if (parts.empty())
                {
                    problem(file.file.path + ": not restored: not a usable path");
                    continue;
                }
                std::string error;
                Pending p;
                p.file = &file;
                p.dir = OpenDirectory(root.get(), std::span(parts).first(parts.size() - 1), error);
                if (!p.dir.valid())
                {
                    problem(file.file.path + ": not restored: " + error);
                    continue;
                }
                p.name = parts.back();
                if (!IsPlainName(p.name)) // it goes to renameat2, which cannot be kept beneath p.dir
                {
                    problem(file.file.path + ": not restored: not a usable path");
                    continue;
                }
                p.temp = TempName();
                Fd out(OpenBeneath(p.dir.get(), p.temp, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0600));
                if (!out.valid())
                {
                    problem(file.file.path + ": not restored: " + Errno("cannot create a file"));
                    continue;
                }
                Sha256 sha;
                std::uint64_t total = 0;
                const bool copied = CopyMember(a.get(), out.get(), sha, total, error);
                if (copied)
                {
                    const mode_t mode = file.file.perm ? static_cast<mode_t>(file.file.perm & 0777u) : 0644;
                    const struct timespec times[2] = {{0, UTIME_OMIT}, {static_cast<time_t>(file.file.mtime), 0}};
                    if (::fchmod(out.get(), mode) != 0 || ::futimens(out.get(), times) != 0)
                        error = Errno("cannot set its mode or time");
                }
                if (!copied || !error.empty() || ::close(out.release()) != 0)
                {
                    if (error.empty())
                        error = Errno("cannot write");
                    Discard(p);
                    problem(file.file.path + ": not restored: " + error);
                    if (!copied && !source.error().empty())
                        break; // the stream itself failed; nothing more comes
                    continue;
                }
                if (total != file.file.size)
                {
                    Discard(p);
                    problem(file.file.path + ": not restored: it has " + std::to_string(total) +
                            " bytes on tape, the file list says " + std::to_string(file.file.size));
                    continue;
                }
                if (file.file.sha256.empty())
                {
                    waiting.push_back(std::move(p)); // put in place only if the whole data file checks out
                    continue;
                }
                if (sha.hex() != file.file.sha256)
                {
                    Discard(p);
                    problem(file.file.path + ": not restored: its contents do not match the signed file list");
                    continue;
                }
                if (!Commit(p, options.overwrite, error))
                {
                    problem(file.file.path + ": not restored: " + error);
                    continue;
                }
                ++report.restored;
                if (options.on_restored)
                    options.on_restored(file);
            }
            if (r != ARCHIVE_EOF && stream_problem.empty())
            {
                const char *why = archive_error_string(a.get());
                stream_problem = !source.error().empty() ? source.error()
                                                       : std::string("its tar stream is malformed: ") +
                                                             (why ? why : "tar error");
            }
        }

        // ·· read on to the end, so the whole data file is checked against its statement ··
        while (stream_problem.empty() && !source.last_seen())
            if (!source.Next())
                stream_problem = source.error();
        if (stream_problem.empty())
        {
            switch (source.AfterLast())
            {
            case Got::End:
            case Got::Limit: break;
            case Got::Error: stream_problem = Errno("cannot read past its last block"); break;
            case Got::Block:
            case Got::Short: stream_problem = "it goes on after its last block"; break;
            }
        }
        if (stream_problem.empty() && reader.blocks() != st.block_count)
            stream_problem = "it has " + std::to_string(reader.blocks()) + " blocks, its statement says " +
                             std::to_string(st.block_count);
        if (stream_problem.empty() && reader.Root() != st.root)
            stream_problem = "its blocks are not the ones its signed statement covers";
        report.data_file_verified = stream_problem.empty();
        if (!report.data_file_verified)
            problem(where + stream_problem);

        for (Pending &p : waiting)
        {
            std::string error;
            if (!report.data_file_verified)
            {
                Discard(p);
                problem(p.file->file.path + ": not restored: the file list has no checksum for it, and its data "
                                            "file did not verify");
            }
            else if (!Commit(p, options.overwrite, error))
                problem(p.file->file.path + ": not restored: " + error);
            else
            {
                ++report.restored;
                if (options.on_restored)
                    options.on_restored(*p.file);
            }
        }
        for (std::size_t i = 0; i < plan.files.size(); ++i)
            if (!seen[i])
                problem(plan.files[i].file.path +
                        (report.data_file_verified
                             ? ": not restored: not found in tape file " + std::to_string(plan.data_tape_file)
                             : std::string(": not restored: its data file broke off before it")));
        return report;
    }

} // namespace tapir
