// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (C) 2026 Hugo Hurskainen

#include "tape_stream.hpp"

#include "parallel.hpp"

#include <algorithm>
#include <atomic>
#include <condition_variable>
#include <cstring>
#include <deque>
#include <mutex>
#include <stdexcept>
#include <thread>
#include <utility>

namespace tapir::security
{
    std::size_t DefaultBatchFrames(std::uint32_t block_factor) noexcept
    {
        constexpr std::size_t kBatchBytes = std::size_t{4} << 20;
        const std::size_t block = BlockBytes(block_factor == 0 ? 1 : block_factor);
        return std::clamp<std::size_t>(kBatchBytes / block, 1, 1024);
    }

    // ── the sink's thread ────────────────────────────────────────────────────────

    // Calls the sink for each block of the batches pushed to it, in order. At
    // most kBuffers batches exist at a time (one being sealed, the others
    // queued or being written), so Take waits while the sink is behind. Once
    // the sink refuses a block, it is not called again and queued batches are
    // dropped.
    class SinkThread
    {
    public:
        SinkThread(BlockSink sink, std::size_t block_bytes)
            : sink_(std::move(sink)), block_bytes_(block_bytes),
              thread_([this](std::stop_token st) { Loop(st); })
        {
        }

        ~SinkThread()
        {
            thread_.request_stop();
            cv_.notify_all();
        } // jthread joins

        // An empty buffer for the next batch.
        std::vector<std::byte> Take()
        {
            std::unique_lock lock(mutex_);
            cv_.wait(lock, [&] { return !free_.empty() || buffers_ < kBuffers; });
            if (free_.empty())
            {
                ++buffers_;
                return {};
            }
            std::vector<std::byte> buffer = std::move(free_.back());
            free_.pop_back();
            return buffer;
        }

        // Queue `count` blocks, back to back in `buffer`.
        void Push(std::vector<std::byte> buffer, std::size_t count)
        {
            {
                std::lock_guard lock(mutex_);
                queue_.push_back({std::move(buffer), count});
            }
            cv_.notify_all();
        }

        // Wait until every queued block has gone to the sink. False if it failed.
        bool Drain()
        {
            std::unique_lock lock(mutex_);
            cv_.wait(lock, [&] { return queue_.empty() && !writing_; });
            return !failed_.load();
        }

        bool failed() const noexcept { return failed_.load(std::memory_order_relaxed); }

    private:
        static constexpr std::size_t kBuffers = 3;

        struct Batch
        {
            std::vector<std::byte> blocks;
            std::size_t count;
        };

        void Loop(std::stop_token st)
        {
            for (;;)
            {
                Batch batch;
                {
                    std::unique_lock lock(mutex_);
                    if (!cv_.wait(lock, st, [&] { return !queue_.empty(); }))
                        return;
                    batch = std::move(queue_.front());
                    queue_.pop_front();
                    writing_ = true;
                }
                for (std::size_t i = 0; i < batch.count && !failed_.load() && !st.stop_requested(); ++i)
                    if (!sink_(std::span<const std::byte>(batch.blocks).subspan(i * block_bytes_, block_bytes_)))
                        failed_.store(true);
                {
                    std::lock_guard lock(mutex_);
                    writing_ = false;
                    free_.push_back(std::move(batch.blocks));
                }
                cv_.notify_all();
            }
        }

        BlockSink sink_;
        std::size_t block_bytes_;
        std::mutex mutex_;
        std::condition_variable_any cv_;
        std::deque<Batch> queue_;
        std::vector<std::vector<std::byte>> free_;
        std::size_t buffers_ = 0; // handed out by Take so far
        bool writing_ = false;
        std::atomic<bool> failed_{false};
        std::jthread thread_; // last: starts after everything it uses
    };

    // ── writer ───────────────────────────────────────────────────────────────────

    EncryptedFileWriter::EncryptedFileWriter(const SessionHeader &header, const WriteSession &session, BlockSink sink,
                                             std::size_t batch_frames)
        : session_(session), frame_bytes_(FramePlainBytes(header.block_factor)),
          block_bytes_(BlockBytes(header.block_factor)),
          batch_frames_(batch_frames ? batch_frames : DefaultBatchFrames(header.block_factor))
    {
        if (header.block_factor == 0)
            throw std::invalid_argument("EncryptedFileWriter: the blocking factor must not be zero");
        if (header.session.generation != session.record.generation || header.genesis.uuid != session.uuid)
            throw std::invalid_argument("EncryptedFileWriter: the header was not made for this session");

        const std::vector<std::byte> head = EncodeHeader(header);
        for (std::size_t off = 0; off < head.size(); off += block_bytes_)
        {
            const std::span<const std::byte> block(head.data() + off, block_bytes_);
            if (!sink(block))
                throw std::runtime_error("EncryptedFileWriter: could not write the header blocks");
            tree_.Add(LeafHash(next_block_++, block));
        }
        header_blocks_ = next_block_;
        plain_.resize(batch_frames_ * frame_bytes_);
        leaves_.resize(batch_frames_);
        sink_ = std::make_unique<SinkThread>(std::move(sink), block_bytes_);
    }

    EncryptedFileWriter::~EncryptedFileWriter() = default;

    bool EncryptedFileWriter::failed() const noexcept { return sink_->failed(); }

    bool EncryptedFileWriter::SealBatch(std::size_t frames, bool last)
    {
        std::vector<std::byte> out = sink_->Take();
        out.resize(frames * block_bytes_);
        const std::uint64_t k0 = next_block_;
        StreamPool().Run(frames, [&](std::size_t i) {
            const std::span<std::byte> block = std::span(out).subspan(i * block_bytes_, block_bytes_);
            SealFrame(session_.data_key.span(), session_.uuid, session_.record.generation, k0 + i,
                      last && i + 1 == frames, std::span(plain_).subspan(i * frame_bytes_, frame_bytes_), block);
            leaves_[i] = LeafHash(k0 + i, block);
        });
        for (std::size_t i = 0; i < frames; ++i)
            tree_.Add(leaves_[i]);
        next_block_ += frames;
        filled_ = 0;
        sink_->Push(std::move(out), frames);
        return !failed();
    }

    bool EncryptedFileWriter::Write(std::span<const std::byte> data)
    {
        if (finished_)
            throw std::logic_error("EncryptedFileWriter::Write after Finish");
        while (!failed() && !data.empty())
        {
            // A full batch is only sealed once more data arrives, because its
            // final frame may turn out to be the last one and must be marked so.
            if (filled_ == plain_.size() && !SealBatch(batch_frames_, false))
                break;
            const std::size_t n = std::min(data.size(), plain_.size() - filled_);
            std::memcpy(plain_.data() + filled_, data.data(), n);
            filled_ += n;
            data = data.subspan(n);
        }
        return !failed();
    }

    bool EncryptedFileWriter::Finish(DataFileSummary &summary)
    {
        if (finished_)
            throw std::logic_error("EncryptedFileWriter::Finish called twice");
        finished_ = true;
        if (failed())
            return false;
        // The final frame is padded with zero bytes; an empty stream still makes one.
        const std::size_t frames = std::max<std::size_t>(1, (filled_ + frame_bytes_ - 1) / frame_bytes_);
        std::fill(plain_.begin() + static_cast<std::ptrdiff_t>(filled_),
                  plain_.begin() + static_cast<std::ptrdiff_t>(frames * frame_bytes_), std::byte{0});
        SealBatch(frames, true);
        SecureWipe(plain_);
        if (!sink_->Drain())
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

    std::size_t EncryptedFileReader::FeedMany(std::span<const std::byte> blocks, std::span<std::byte> plaintext,
                                              std::span<Step> steps)
    {
        const std::size_t n = steps.size();
        if (blocks.size() != n * block_bytes_ || plaintext.size() != n * frame_bytes_)
            throw std::invalid_argument("EncryptedFileReader::FeedMany: the blocks and the output must fit the steps");
        const auto block_at = [&](std::size_t i) { return blocks.subspan(i * block_bytes_, block_bytes_); };
        const auto frame_at = [&](std::size_t i) { return plaintext.subspan(i * frame_bytes_, frame_bytes_); };

        // Every block opened and hashed as if all before it were taken; whether
        // they are is settled in order below.
        struct Opened
        {
            FrameKind kind = FrameKind::Damaged;
            Hash leaf{};
        };
        std::vector<Opened> opened(n);
        const std::uint64_t k0 = next_block_;
        if (!complete_)
            StreamPool().Run(n, [&](std::size_t i) {
                const std::uint64_t k = k0 + i;
                if (k >= header_blocks_)
                    opened[i].kind = OpenFrameAny(data_key_.span(), uuid_, generation_, k, block_at(i), frame_at(i));
                if (k < header_blocks_ || opened[i].kind != FrameKind::Damaged)
                    opened[i].leaf = LeafHash(k, block_at(i));
            });

        for (std::size_t i = 0; i < n; ++i)
        {
            if (complete_)
            {
                SecureWipe(frame_at(i));
                steps[i] = Step::AfterEnd;
                continue;
            }
            const std::uint64_t k = next_block_;
            if (k < header_blocks_)
            {
                tree_.Add(opened[i].leaf);
                ++next_block_;
                steps[i] = Step::Header;
                continue;
            }
            if (opened[i].kind == FrameKind::Damaged)
            {
                steps[i] = Step::Damaged;
                SecureWipe(plaintext.subspan(i * frame_bytes_)); // this frame and the ones not taken
                return i + 1;
            }
            tree_.Add(opened[i].leaf);
            ++next_block_;
            if (opened[i].kind == FrameKind::LastData)
            {
                complete_ = true;
                steps[i] = Step::LastData;
            }
            else
                steps[i] = Step::Data;
        }
        return n;
    }

} // namespace tapir::security
