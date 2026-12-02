// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (C) 2026 Hugo Hurskainen

#include "tape_stream.hpp"

#include <algorithm>
#include <stdexcept>
#include <utility>

namespace tapir::security
{
    // ── writer ───────────────────────────────────────────────────────────────────

    EncryptedFileWriter::EncryptedFileWriter(const SessionHeader &header, const WriteSession &session, BlockSink sink)
        : session_(session), sink_(std::move(sink)), frame_bytes_(FramePlainBytes(header.block_factor))
    {
        if (header.block_factor == 0)
            throw std::invalid_argument("EncryptedFileWriter: the blocking factor must not be zero");
        if (header.session.generation != session.record.generation || header.genesis.uuid != session.uuid)
            throw std::invalid_argument("EncryptedFileWriter: the header was not made for this session");

        const std::size_t block_bytes = BlockBytes(header.block_factor);
        const std::vector<std::byte> head = EncodeHeader(header);
        for (std::size_t off = 0; off < head.size(); off += block_bytes)
        {
            const std::span<const std::byte> block(head.data() + off, block_bytes);
            if (!sink_(block))
                throw std::runtime_error("EncryptedFileWriter: could not write the header blocks");
            tree_.Add(LeafHash(next_block_++, block));
        }
        header_blocks_ = next_block_;
        pending_.reserve(frame_bytes_);
        block_.resize(block_bytes);
    }

    bool EncryptedFileWriter::Emit(bool last)
    {
        pending_.resize(frame_bytes_); // a short final frame is padded with zero bytes
        SealFrame(session_.data_key.span(), session_.uuid, session_.record.generation, next_block_, last, pending_,
                  block_);
        pending_.clear();
        if (!sink_(block_))
        {
            failed_ = true;
            return false;
        }
        tree_.Add(LeafHash(next_block_++, block_));
        return true;
    }

    bool EncryptedFileWriter::Write(std::span<const std::byte> data)
    {
        if (finished_)
            throw std::logic_error("EncryptedFileWriter::Write after Finish");
        while (!failed_ && !data.empty())
        {
            // A full frame is only written once more data arrives, because the
            // frame that turns out to be the last one must be marked as such.
            if (pending_.size() == frame_bytes_ && !Emit(false))
                break;
            const std::size_t n = std::min(data.size(), frame_bytes_ - pending_.size());
            pending_.insert(pending_.end(), data.begin(), data.begin() + static_cast<std::ptrdiff_t>(n));
            data = data.subspan(n);
        }
        return !failed_;
    }

    bool EncryptedFileWriter::Finish(DataFileSummary &summary)
    {
        if (finished_)
            throw std::logic_error("EncryptedFileWriter::Finish called twice");
        finished_ = true;
        if (failed_ || !Emit(true))
            return false;
        summary.block_count = next_block_;
        summary.header_blocks = header_blocks_;
        summary.root = tree_.Root();
        return true;
    }

    // ── reader ───────────────────────────────────────────────────────────────────

    EncryptedFileReader::EncryptedFileReader(const TapeUuid &uuid, std::uint64_t generation, std::uint32_t block_factor,
                                             std::uint64_t header_blocks,
                                             std::span<const std::byte, kKeySize> data_key)
        : uuid_(uuid), generation_(generation), block_bytes_(BlockBytes(block_factor)),
          frame_bytes_(FramePlainBytes(block_factor)), header_blocks_(header_blocks), data_key_(data_key)
    {
        if (block_factor == 0)
            throw std::invalid_argument("EncryptedFileReader: the blocking factor must not be zero");
        if (header_blocks == 0)
            throw std::invalid_argument("EncryptedFileReader: a data file has at least one header block");
    }

    EncryptedFileReader::Step EncryptedFileReader::Feed(std::span<const std::byte> block,
                                                        std::span<std::byte> plaintext)
    {
        if (plaintext.size() != frame_bytes_)
            throw std::invalid_argument("EncryptedFileReader::Feed: the output must be one frame long");
        if (complete_)
        {
            SecureWipe(plaintext);
            return Step::AfterEnd;
        }
        if (block.size() != block_bytes_)
        {
            SecureWipe(plaintext);
            return Step::Damaged; // a short or long block is not a block of this file
        }

        const std::uint64_t k = next_block_;
        if (k < header_blocks_)
        {
            tree_.Add(LeafHash(k, block));
            ++next_block_;
            return Step::Header;
        }
        const FrameKind kind = OpenFrameAny(data_key_.span(), uuid_, generation_, k, block, plaintext);
        if (kind == FrameKind::Damaged)
            return Step::Damaged; // the position does not advance: the caller decides what to do
        tree_.Add(LeafHash(k, block));
        ++next_block_;
        if (kind == FrameKind::LastData)
        {
            complete_ = true;
            return Step::LastData;
        }
        return Step::Data;
    }

} // namespace tapir::security
