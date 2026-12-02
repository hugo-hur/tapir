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

#ifndef TAPIR_TAPE_STREAM_HPP
#define TAPIR_TAPE_STREAM_HPP

#include "crypto.hpp"
#include "tape_format.hpp"
#include "tape_keys.hpp"

#include <cstddef>
#include <cstdint>
#include <functional>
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

    class EncryptedFileWriter
    {
    public:
        // Encodes the header and writes its blocks through `sink` right away.
        // `session` must outlive the writer. Throws std::runtime_error if the
        // sink refuses a header block.
        EncryptedFileWriter(const SessionHeader &header, const WriteSession &session, BlockSink sink);

        // The number of the first frame, known as soon as the header is written.
        std::uint64_t header_blocks() const noexcept { return header_blocks_; }
        // Tar-stream bytes each frame carries.
        std::size_t frame_bytes() const noexcept { return frame_bytes_; }

        // Append tar-stream bytes, in pieces of any size. Returns false once the
        // sink has failed; nothing more is written after that.
        bool Write(std::span<const std::byte> data);

        // Seal what is pending as the last frame and return the summary. A data
        // file always ends in a last frame, even when the stream was empty.
        // Returns false if the sink failed; the summary is then not valid.
        // Call exactly once.
        bool Finish(DataFileSummary &summary);

    private:
        bool Emit(bool last);

        const WriteSession &session_;
        BlockSink sink_;
        std::size_t frame_bytes_;
        std::uint64_t header_blocks_ = 0;
        std::uint64_t next_block_ = 0;
        std::vector<std::byte> pending_; // plaintext of the frame being filled, up to frame_bytes_
        std::vector<std::byte> block_;   // reused output buffer, one tape block
        MerkleBuilder tree_;
        bool failed_ = false;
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
