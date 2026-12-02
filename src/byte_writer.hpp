// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (C) 2026 Hugo Hurskainen

// byte_writer.hpp — builds the exact byte strings that get hashed or signed.
//
// Everything tapir signs or hashes for the encrypted format is a label followed
// by fixed-size fields, so that a card applet, tapir and an outside verifier all
// produce the same bytes. Rules, kept in one place:
//   * a label is ASCII followed by one zero byte, so no label is a prefix of another;
//   * integers are big-endian and fixed width;
//   * everything else is appended as raw bytes of a fixed, known size;
//   * where a value has an ML-KEM part and a P-521 part, the ML-KEM part comes
//     first, as in the IETF composite ML-KEM serialisation.

#ifndef TAPIR_BYTE_WRITER_HPP
#define TAPIR_BYTE_WRITER_HPP

#include <cstddef>
#include <cstdint>
#include <span>
#include <string_view>
#include <utility>
#include <vector>

namespace tapir::security
{
    class ByteWriter
    {
    public:
        explicit ByteWriter(std::size_t reserve = 0) { buf_.reserve(reserve); }

        ByteWriter &Label(std::string_view label)
        {
            for (const char c : label)
                buf_.push_back(static_cast<std::byte>(c));
            buf_.push_back(std::byte{0});
            return *this;
        }
        ByteWriter &Bytes(std::span<const std::byte> data)
        {
            buf_.insert(buf_.end(), data.begin(), data.end());
            return *this;
        }
        ByteWriter &U8(std::uint8_t v)
        {
            buf_.push_back(static_cast<std::byte>(v));
            return *this;
        }
        ByteWriter &U32(std::uint32_t v)
        {
            for (int shift = 24; shift >= 0; shift -= 8)
                buf_.push_back(static_cast<std::byte>((v >> shift) & 0xffu));
            return *this;
        }
        ByteWriter &U64(std::uint64_t v)
        {
            for (int shift = 56; shift >= 0; shift -= 8)
                buf_.push_back(static_cast<std::byte>((v >> shift) & 0xffu));
            return *this;
        }

        std::span<const std::byte> View() const noexcept { return buf_; }
        std::vector<std::byte> Take() noexcept { return std::move(buf_); }

    private:
        std::vector<std::byte> buf_;
    };
} // namespace tapir::security

#endif // TAPIR_BYTE_WRITER_HPP
