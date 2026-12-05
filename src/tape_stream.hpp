// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (C) 2026 Hugo Hurskainen

// tape_stream.hpp — one encrypted data file as a stream.
//
// tape_format.hpp says what a block looks like; this turns a tar stream into
// the sequence of blocks of one data file and back. It still does no I/O of
// its own: the writer hands finished blocks to a sink, and the reader is fed
// blocks one at a time. A sink that writes to the drive, to a file or into
// memory makes no difference here, which is what lets the whole write path be
// tested without a tape.
//
//   writer:  header blocks, then the tar stream cut into frames of P bytes;
//            the final frame is zero-padded and marked as the last.
//   reader:  header blocks are hashed and skipped, frames are opened in order;
//            a file that stops before its marked last frame is noticed.
//
// Both sides build the hash tree as the blocks go by.
//
// Sealing or opening a frame and hashing its block depend only on that block
// and its number, so both are done a batch of frames at a time on all cores
// (StreamPool). The writer hands sealed batches to a thread of its own that
// calls the sink, so the drive writes one batch while the next is sealed. The
// blocks, their order and the hash tree are the same as one at a time.

#ifndef TAPIR_TAPE_STREAM_HPP
#define TAPIR_TAPE_STREAM_HPP

#include "crypto.hpp"
#include "tape_format.hpp"
#include "tape_keys.hpp"

#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <span>
#include <vector>

namespace tapir::security
{
    // Receives one whole tape block (always BlockBytes(block_factor) bytes).
    // Returns false if the block could not be written.
    using BlockSink = std::function<bool(std::span<const std::byte> block)>;

    // What a finished data file amounts to; goes into the session's statement.
    struct DataFileSummary
    {
        std::uint64_t block_count = 0;   // all blocks, header blocks included
        std::uint64_t header_blocks = 0; // so the first frame is block `header_blocks`
        Hash root{};                     // hash tree root over all blocks
    };

    // Frames per batch for a blocking factor: about 4 MiB of blocks.
    std::size_t DefaultBatchFrames(std::uint32_t block_factor) noexcept;

    class SinkThread; // tape_stream.cpp: calls the sink for sealed batches, in order

    class EncryptedFileWriter
    {
    public:
        // Encodes the header and writes its blocks through `sink` right away,
        // on this thread. The frames' blocks go to `sink` from a thread of the
        // writer's own, in order, one call at a time, until Finish returns or the
        // writer is destroyed. `session` must outlive the writer. `batch_frames`
        // is how many frames are sealed together (0: DefaultBatchFrames). Throws
        // std::runtime_error if the sink refuses a header block.
        EncryptedFileWriter(const SessionHeader &header, const WriteSession &session, BlockSink sink,
                            std::size_t batch_frames = 0);
        // Blocks still waiting for the sink are dropped (the file is unfinished).
        ~EncryptedFileWriter();
        EncryptedFileWriter(const EncryptedFileWriter &) = delete;
        EncryptedFileWriter &operator=(const EncryptedFileWriter &) = delete;

        // The number of the first frame, known as soon as the header is written.
        std::uint64_t header_blocks() const noexcept { return header_blocks_; }
        // Tar-stream bytes each frame carries.
        std::size_t frame_bytes() const noexcept { return frame_bytes_; }

        // Append tar-stream bytes, in pieces of any size. Returns false once the
        // sink is known to have failed, which may be a batch or two after the
        // block it refused; the sink gets nothing more after that.
        bool Write(std::span<const std::byte> data);

        // Seal what is pending, the final frame marked as the last, wait until
        // the sink has had every block, and return the summary. A data file
        // always ends in a last frame, even when the stream was empty. Returns
        // false if the sink failed; the summary is then not valid. Call exactly
        // once.
        bool Finish(DataFileSummary &summary);

    private:
        // Seal the first `frames` frames of plain_, the final one marked last if
        // `last`, add their leaves and queue their blocks for the sink.
        bool SealBatch(std::size_t frames, bool last);
        bool failed() const noexcept;

        const WriteSession &session_;
        std::size_t frame_bytes_;
        std::size_t block_bytes_;
        std::size_t batch_frames_;
        std::uint64_t header_blocks_ = 0;
        std::uint64_t next_block_ = 0;
        std::vector<std::byte> plain_; // the batch being filled: batch_frames_ frames of plaintext
        std::size_t filled_ = 0;       // bytes of plain_ in use
        std::vector<Hash> leaves_;     // reused: the batch's leaf hashes
        MerkleBuilder tree_;
        std::unique_ptr<SinkThread> sink_;
        bool finished_ = false;
    };

    // Reads one data file's blocks in order.
    class EncryptedFileReader
    {
    public:
        // `header_blocks` is how many blocks the header takes (from HeaderLength);
        // `data_key` is the session's key from OpenSession and is copied.
        EncryptedFileReader(const TapeUuid &uuid, std::uint64_t generation, std::uint32_t block_factor,
                            std::uint64_t header_blocks, std::span<const std::byte, kKeySize> data_key);

        std::size_t frame_bytes() const noexcept { return frame_bytes_; }

        enum class Step
        {
            Header,    // a header block: hashed, no plaintext
            Data,      // a frame: `plaintext` holds frame_bytes() bytes of the tar stream
            LastData,  // the same, and it was the file's last frame
            Damaged,   // the block does not open at this position; `plaintext` is wiped
            AfterEnd,  // a block after the last frame: the file is longer than it claims
        };
        // Feed the next block of the file. `plaintext.size()` must be frame_bytes().
        Step Feed(std::span<const std::byte> block, std::span<std::byte> plaintext);

        // Feed the next steps.size() blocks at once, opened on all cores (StreamPool).
        // `blocks` holds them back to back, block_factor * 512 bytes each, and
        // `plaintext` gets one frame per block, back to back. Each step is what
        // Feed would return for that block, except that it stops after a Damaged
        // one: returns how many blocks it took, that one included. The blocks
        // after it are not taken (feed them again, or not); their plaintext is
        // wiped and their steps say nothing.
        std::size_t FeedMany(std::span<const std::byte> blocks, std::span<std::byte> plaintext,
                             std::span<Step> steps);

        // True once the marked last frame has been read: the file is complete.
        bool complete() const noexcept { return complete_; }
        std::uint64_t blocks() const noexcept { return next_block_; }
        // Root over the blocks fed so far, to compare with the statement.
        Hash Root() const { return tree_.Root(); }

    private:
        TapeUuid uuid_;
        std::uint64_t generation_;
        std::size_t block_bytes_;
        std::size_t frame_bytes_;
        std::uint64_t header_blocks_;
        SecureBytes<kKeySize> data_key_;
        std::uint64_t next_block_ = 0;
        MerkleBuilder tree_;
        bool complete_ = false;
    };

} // namespace tapir::security

#endif // TAPIR_TAPE_STREAM_HPP
