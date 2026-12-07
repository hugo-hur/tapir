// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (C) 2026 Hugo Hurskainen

#include "session_entries.hpp"

#include "json_codec.hpp"
#include "name_form.hpp"

#include <algorithm>
#include <string_view>
#include <utility>

namespace tapir::security
{
    using namespace detail; // the shared JSON helpers (json_codec.hpp)

    namespace
    {
        constexpr int kEntriesVersion = 1;
        constexpr std::size_t kMaxOps = 1u << 26;

        // True for `path` itself and for everything under it as a directory.
        bool IsAtOrUnder(std::string_view candidate, std::string_view path)
        {
            return candidate == path ||
                   (candidate.size() > path.size() && candidate.starts_with(path) && candidate[path.size()] == '/');
        }

        // `raw` with its first `count` components replaced by `prefix`.
        std::string ReplaceComponents(std::string_view raw, std::size_t count, std::string_view prefix)
        {
            std::size_t at = 0;
            for (std::size_t i = 0; i < count && at != std::string_view::npos; ++i)
            {
                at = raw.find('/', at);
                if (at != std::string_view::npos && i + 1 < count)
                    ++at;
            }
            return std::string(prefix) + (at == std::string_view::npos ? std::string() : std::string(raw.substr(at)));
        }

        json OpJson(const EntryOp &op)
        {
            switch (op.kind)
            {
            case EntryOp::Kind::Delete:
                return {{"op", "delete"}, {"path", op.path}};
            case EntryOp::Kind::Rename:
                return {{"op", "rename"}, {"path", op.path}, {"to", op.to}};
            case EntryOp::Kind::File:
                break;
            }
            const FileEntry &f = op.file;
            json j = {{"op", "file"}, {"path", f.path}, {"size", f.size}, {"mtime", f.mtime}};
            // Optional fields are left out when they carry nothing, as in an unencrypted manifest.
            if (f.perm != 0)
                j["perm"] = f.perm;
            if (!f.sha256.empty())
                j["sha256"] = f.sha256;
            if (f.tape_block >= 0)
                j["tape_block"] = f.tape_block;
            if (f.tape_block_offset >= 0)
                j["tape_block_offset"] = f.tape_block_offset;
            return j;
        }

        std::optional<EntryOp> OpFromJson(const json &item)
        {
            bool ok = true;
            const Fields f(&item, ok);
            const std::string_view kind = f.String("op");
            EntryOp op;
            if (kind == "delete")
            {
                op.kind = EntryOp::Kind::Delete;
                op.path = f.String("path");
                ok = ok && UsablePath(op.path);
            }
            else if (kind == "rename")
            {
                op.kind = EntryOp::Kind::Rename;
                op.path = f.String("path");
                op.to = f.String("to");
                ok = ok && UsablePath(op.path) && UsablePath(op.to);
            }
            else if (kind == "file")
            {
                op.kind = EntryOp::Kind::File;
                op.file.path = f.String("path");
                op.file.size = f.Uint<std::uint64_t>("size");
                op.file.mtime = f.Int64("mtime");
                ok = ok && UsablePath(op.file.path);
                if (item.contains("perm"))
                    op.file.perm = f.Uint<std::uint32_t>("perm");
                if (item.contains("sha256"))
                    op.file.sha256 = f.String("sha256");
                if (item.contains("tape_block"))
                    op.file.tape_block = f.Int64("tape_block");
                if (item.contains("tape_block_offset"))
                    op.file.tape_block_offset = f.Int64("tape_block_offset");
            }
            else
                ok = false; // an operation this build does not know: replaying past it would give a wrong archive
            if (!ok)
                return std::nullopt;
            return op;
        }
    } // namespace

    bool UsablePath(std::string_view path)
    {
        if (path.empty() || path.front() == '/' || path.back() == '/')
            return false;
        // A NUL would end the name where the C library sees it: "..\0x" passes a
        // comparison with ".." and then opens the parent directory. Other control
        // characters are refused too, so that a name prints as what it is.
        for (const char c : path)
            if (static_cast<unsigned char>(c) < 0x20 || c == '\x7f')
                return false;
        std::size_t start = 0;
        while (start <= path.size())
        {
            const std::size_t end = std::min(path.find('/', start), path.size());
            const std::string_view part = path.substr(start, end - start);
            if (part.empty() || part == "." || part == "..")
                return false;
            start = end + 1;
        }
        return true;
    }

    std::vector<std::byte> EntriesToBytes(const SessionEntries &entries)
    {
        json ops = json::array();
        for (const EntryOp &op : entries.ops)
            ops.push_back(OpJson(op));
        const std::string text = json{{"version", kEntriesVersion}, {"ops", std::move(ops)}}.dump();
        const auto bytes = AsBytes(text);
        return std::vector<std::byte>(bytes.begin(), bytes.end());
    }

    std::optional<SessionEntries> EntriesFromBytes(std::span<const std::byte> bytes)
    {
        const char *begin = reinterpret_cast<const char *>(bytes.data());
        const json root = json::parse(begin, begin + bytes.size(), nullptr, /*allow_exceptions=*/false);
        if (root.is_discarded())
            return std::nullopt;
        bool ok = true;
        const Fields f(&root, ok);
        if (f.Uint<std::uint32_t>("version") != static_cast<std::uint32_t>(kEntriesVersion))
            return std::nullopt;
        const json *ops = f.Find("ops");
        if (!ok || !ops || !ops->is_array() || ops->size() > kMaxOps)
            return std::nullopt;

        SessionEntries entries;
        entries.ops.reserve(ops->size());
        for (const json &item : *ops)
        {
            auto op = OpFromJson(item);
            if (!op)
                return std::nullopt;
            entries.ops.push_back(std::move(*op));
        }
        return entries;
    }

    void ApplyEntries(Listing &listing, const SessionEntries &entries, const Statement &statement)
    {
        for (const EntryOp &op : entries.ops)
        {
            switch (op.kind)
            {
            case EntryOp::Kind::File:
                listing[NameForm(op.file.path)] =
                    ListedFile{op.file, {}, statement.generation, statement.data_tape_file, statement.block_factor};
                break;

            case EntryOp::Kind::Delete:
            {
                const std::string form = NameForm(op.path);
                std::erase_if(listing, [&](const auto &item) { return IsAtOrUnder(item.first, form); });
                break;
            }

            case EntryOp::Kind::Rename:
            {
                if (op.path == op.to)
                    break;
                const std::string from = NameForm(op.path), to = NameForm(op.to);
                // NFC keeps every "/", so the source's form and its spelling in
                // each listed path have the same number of components.
                const std::size_t count = static_cast<std::size_t>(std::count(from.begin(), from.end(), '/')) + 1;
                // Whatever was at the destination is replaced, as rename(2) does;
                // a rename to another spelling of the same name only respells it.
                if (from != to)
                    std::erase_if(listing, [&](const auto &item) { return IsAtOrUnder(item.first, to); });
                std::vector<std::pair<std::string, ListedFile>> moved;
                for (auto it = listing.begin(); it != listing.end();)
                {
                    if (IsAtOrUnder(it->first, from))
                    {
                        std::string renamed = to + it->first.substr(from.size());
                        ListedFile file = std::move(it->second);
                        if (file.tape_member.empty())
                            file.tape_member = file.file.path; // the name its tar header still carries
                        file.file.path = ReplaceComponents(file.file.path, count, op.to);
                        moved.emplace_back(std::move(renamed), std::move(file));
                        it = listing.erase(it);
                    }
                    else
                        ++it;
                }
                for (auto &[path, file] : moved)
                    listing.insert_or_assign(std::move(path), std::move(file));
                break;
            }
            }
        }
    }

} // namespace tapir::security
