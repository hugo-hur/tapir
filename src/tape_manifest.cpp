// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (C) 2026 Hugo Hurskainen

#include "tape_manifest.hpp"

#include "byte_writer.hpp"
#include "json_codec.hpp"
#include "name_form.hpp"

#include <algorithm>
#include <limits>
#include <stdexcept>
#include <utility>

namespace tapir::security
{
    using namespace detail; // the shared JSON helpers (json_codec.hpp)

    namespace
    {
        // Upper bounds for what a manifest may claim; the JSON text itself is the real limit.
        constexpr std::size_t kMaxGroups = 1u << 20;
        constexpr std::size_t kMaxTagsPerGroup = 1u << 24;
        constexpr std::size_t kEntriesOverhead = kGcmNonceSize + kGcmTagSize;

        std::vector<std::byte> EntriesAad(const TapeUuid &uuid, std::uint64_t generation)
        {
            ByteWriter w(48);
            w.Label("tapir/v2/index").Bytes(uuid).U64(generation);
            return w.Take();
        }

        void SortUnique(std::vector<NameTag> &tags)
        {
            std::sort(tags.begin(), tags.end());
            tags.erase(std::unique(tags.begin(), tags.end()), tags.end());
        }

        // The hash the next statement must name as `prev`.
        Hash TipOf(const EncryptedManifest &manifest)
        {
            return manifest.groups.empty() ? GenesisHash(manifest.genesis)
                                           : StatementHash(manifest.groups.back().statement);
        }

        json TagsJson(const std::vector<NameTag> &tags)
        {
            json out = json::array();
            for (const NameTag &tag : tags)
                out.push_back(ToBase64(tag));
            return out;
        }

        std::vector<NameTag> TagsFromJson(const Fields &f, const char *key, bool &ok)
        {
            std::vector<NameTag> tags;
            const json *list = f.Find(key);
            if (!list || !list->is_array() || list->size() > kMaxTagsPerGroup)
            {
                ok = false;
                return tags;
            }
            tags.reserve(list->size());
            for (const json &item : *list)
            {
                const auto bytes = item.is_string() ? FromBase64(item.get_ref<const std::string &>()) : std::nullopt;
                if (!bytes || bytes->size() != kNameTagSize)
                {
                    ok = false;
                    return tags;
                }
                NameTag tag;
                std::copy(bytes->begin(), bytes->end(), tag.begin());
                tags.push_back(tag);
            }
            return tags;
        }

        json GroupJson(const SessionGroup &g)
        {
            const Statement &s = g.statement;
            // Not stored, because a reader derives them: the tape's UUID and tape-start
            // hash (from the genesis) and the encapsulation hash (from C and E).
            return {
                {"statement",
                 {{"gen", s.generation},
                  {"data_tape_file", s.data_tape_file},
                  {"manifest_tape_file", g.manifest_tape_file},
                  {"block_factor", s.block_factor},
                  {"block_count", s.block_count},
                  {"root", ToHex(s.root)},
                  {"entries_sha256", ToHex(s.entries_hash)},
                  {"tags_sha256", ToHex(s.tags_hash)},
                  {"claimed_time", s.claimed_time},
                  {"prev", ToHex(s.prev)}}},
                {"start_signature", SignatureJson(g.start_signature)},
                {"C", ToBase64(g.C)},
                {"E", ToBase64(g.E)},
                {"name_tags", TagsJson(g.name_tags)},
                {"deleted_tags", TagsJson(g.deleted_tags)},
                {"entries_ct", ToBase64(g.entries_ct)},
            };
        }

        SessionGroup GroupFromJson(const json &item, const TapeUuid &uuid, const Hash &genesis_hash, bool &ok)
        {
            SessionGroup g;
            const Fields f(&item, ok);
            const Fields sf = f.Object("statement");
            Statement &s = g.statement;
            s.uuid = uuid;
            s.genesis_hash = genesis_hash;
            s.generation = sf.Uint<std::uint64_t>("gen");
            s.data_tape_file = sf.Uint<std::uint32_t>("data_tape_file");
            g.manifest_tape_file = sf.Uint<std::uint32_t>("manifest_tape_file");
            s.block_factor = sf.Uint<std::uint32_t>("block_factor");
            s.block_count = sf.Uint<std::uint64_t>("block_count");
            sf.Hex("root", s.root);
            sf.Hex("entries_sha256", s.entries_hash);
            sf.Hex("tags_sha256", s.tags_hash);
            s.claimed_time = sf.Int64("claimed_time");
            sf.Hex("prev", s.prev);
            g.start_signature = SignatureFromJson(f.Object("start_signature"));

            f.Base64("C", g.C);
            f.Base64("E", g.E);
            s.encapsulation_hash = Sha256OfParts({g.C, g.E});
            g.name_tags = TagsFromJson(f, "name_tags", ok);
            g.deleted_tags = TagsFromJson(f, "deleted_tags", ok);
            g.entries_ct = f.Base64Var("entries_ct", std::numeric_limits<std::size_t>::max());
            if (g.entries_ct.size() < kEntriesOverhead)
                ok = false;
            return g;
        }
    } // namespace

    // ── name tags ────────────────────────────────────────────────────────────────

    NameTag MakeNameTag(std::span<const std::byte, kKeySize> name_key, NameKind kind, std::string_view path)
    {
        const std::string form = NameForm(path);
        ByteWriter w(1 + form.size());
        w.U8(static_cast<std::uint8_t>(kind)).Bytes(AsBytes(form));
        const Hash mac = HmacSha256(name_key, w.View());
        NameTag tag;
        std::copy_n(mac.begin(), kNameTagSize, tag.begin());
        return tag;
    }

    Hash TagsHash(std::span<const NameTag> name_tags, std::span<const NameTag> deleted_tags)
    {
        std::vector<NameTag> added(name_tags.begin(), name_tags.end());
        std::vector<NameTag> deleted(deleted_tags.begin(), deleted_tags.end());
        std::sort(added.begin(), added.end());
        std::sort(deleted.begin(), deleted.end());

        ByteWriter w(32 + (added.size() + deleted.size()) * kNameTagSize);
        w.Label("tapir/v2/tags").U32(static_cast<std::uint32_t>(added.size()));
        for (const NameTag &tag : added)
            w.Bytes(tag);
        w.U32(static_cast<std::uint32_t>(deleted.size()));
        for (const NameTag &tag : deleted)
            w.Bytes(tag);
        return Sha256Of(w.View());
    }

    // ── the encrypted file list ──────────────────────────────────────────────────

    std::vector<std::byte> SealEntries(std::span<const std::byte, kKeySize> index_key, const TapeUuid &uuid,
                                       std::uint64_t generation, std::span<const std::byte> entries)
    {
        std::vector<std::byte> out(kEntriesOverhead + entries.size());
        const std::span<std::byte> all(out);
        const auto nonce = all.first<kGcmNonceSize>();
        RandomBytes(nonce);
        AesGcmSeal(index_key, nonce, EntriesAad(uuid, generation), entries, all.subspan(kGcmNonceSize));
        return out;
    }

    std::optional<std::vector<std::byte>> OpenEntries(std::span<const std::byte, kKeySize> index_key,
                                                      const TapeUuid &uuid, std::uint64_t generation,
                                                      std::span<const std::byte> entries_ct)
    {
        if (entries_ct.size() < kEntriesOverhead)
            return std::nullopt;
        std::vector<std::byte> out(entries_ct.size() - kEntriesOverhead);
        if (!AesGcmOpen(index_key, entries_ct.first<kGcmNonceSize>(), EntriesAad(uuid, generation),
                        entries_ct.subspan(kGcmNonceSize), out))
            return std::nullopt;
        return out;
    }

    // ── building a manifest ──────────────────────────────────────────────────────

    SessionGroup MakeGroup(const WriteSession &session, Statement statement, std::uint32_t manifest_tape_file,
                           std::vector<NameTag> name_tags, std::vector<NameTag> deleted_tags,
                           std::span<const std::byte> entries)
    {
        SessionGroup group;
        group.start_signature = session.record.start_signature;
        group.manifest_tape_file = manifest_tape_file;
        group.C = session.record.C;
        group.E = session.record.E;
        group.name_tags = std::move(name_tags);
        group.deleted_tags = std::move(deleted_tags);
        SortUnique(group.name_tags);
        SortUnique(group.deleted_tags);
        group.entries_ct = SealEntries(session.index_key.span(), session.uuid, session.record.generation, entries);

        // The session decides these; the caller supplied the rest.
        statement.uuid = session.uuid;
        statement.generation = session.record.generation;
        statement.prev = session.record.prev;
        statement.data_tape_file = session.data_tape_file; // as fixed by the card's start signature
        statement.block_factor = session.block_factor;
        statement.encapsulation_hash = EncapsulationHash(session.record);
        statement.entries_hash = Sha256Of(group.entries_ct);
        statement.tags_hash = TagsHash(group.name_tags, group.deleted_tags);
        group.statement = statement;
        return group;
    }

    void CheckAppend(const EncryptedManifest &previous, const WriteSession &session, const SessionGroup &group)
    {
        if (previous.final_signature)
            throw std::invalid_argument("AppendSession: the tape has been finished");
        const Statement &s = group.statement;
        if (session.uuid != previous.genesis.uuid || s.uuid != previous.genesis.uuid)
            throw std::invalid_argument("AppendSession: the session belongs to another tape");
        if (s.generation != session.record.generation || s.prev != session.record.prev)
            throw std::invalid_argument("AppendSession: the group was not made by this session");
        if (s.prev != TipOf(previous))
            throw std::invalid_argument("AppendSession: the session does not continue from this manifest");
    }

    EncryptedManifest AppendSession(const EncryptedManifest &previous, const WriteSession &session,
                                    SessionGroup group, CardSignature statement_signature)
    {
        CheckAppend(previous, session, group);
        EncryptedManifest next;
        next.genesis = previous.genesis;
        next.groups = previous.groups; // copied unchanged: appending never rewrites an earlier session
        next.newest_signature = std::move(statement_signature);
        next.groups.push_back(std::move(group));
        return next;
    }

    SessionRecord SessionRecordOf(const SessionGroup &group)
    {
        SessionRecord record;
        record.generation = group.statement.generation;
        record.prev = group.statement.prev;
        record.start_signature = group.start_signature;
        record.C = group.C;
        record.E = group.E;
        return record;
    }

    TapeChain ChainOf(const EncryptedManifest &manifest)
    {
        TapeChain chain;
        chain.genesis = manifest.genesis;
        chain.statements.reserve(manifest.groups.size());
        chain.start_signatures.reserve(manifest.groups.size());
        for (const SessionGroup &group : manifest.groups)
        {
            chain.statements.push_back(group.statement);
            chain.start_signatures.push_back(group.start_signature);
        }
        if (!manifest.groups.empty())
            chain.newest_signature = manifest.newest_signature;
        chain.final_signature = manifest.final_signature;
        return chain;
    }

    // ── checking a manifest ──────────────────────────────────────────────────────

    ManifestResult VerifyManifest(const EncryptedManifest &manifest)
    {
        // Each group's contents against its own statement: plain hashing.
        for (std::size_t i = 0; i < manifest.groups.size(); ++i)
        {
            const SessionGroup &g = manifest.groups[i];
            if (Sha256Of(g.entries_ct) != g.statement.entries_hash)
                return ManifestResult{ManifestStatus::BadEntriesHash, i, {}};
            if (TagsHash(g.name_tags, g.deleted_tags) != g.statement.tags_hash)
                return ManifestResult{ManifestStatus::BadTagsHash, i, {}};
            if (Sha256OfParts({g.C, g.E}) != g.statement.encapsulation_hash)
                return ManifestResult{ManifestStatus::BadEncapsulation, i, {}};
        }
        // Then the statements themselves: the chain and its signatures.
        const ChainResult chain = VerifyChain(ChainOf(manifest));
        if (!chain)
            return ManifestResult{ManifestStatus::BadChain, chain.statement, chain};
        return ManifestResult{};
    }

    std::set<NameTag> LiveTags(const EncryptedManifest &manifest)
    {
        std::set<NameTag> live;
        for (const SessionGroup &group : manifest.groups)
        {
            for (const NameTag &tag : group.deleted_tags)
                live.erase(tag);
            live.insert(group.name_tags.begin(), group.name_tags.end());
        }
        return live;
    }

    // ── JSON ─────────────────────────────────────────────────────────────────────

    std::string ManifestToJson(const EncryptedManifest &manifest)
    {
        json groups = json::array();
        for (const SessionGroup &group : manifest.groups)
            groups.push_back(GroupJson(group));

        json root = {
            {"format_version", kEncryptedManifestVersion},
            {"volume_uuid", UuidToString(manifest.genesis.uuid)},
            {"genesis", GenesisJson(manifest.genesis)},
            {"groups", std::move(groups)},
        };
        if (!manifest.groups.empty())
            root["newest_signature"] = SignatureJson(manifest.newest_signature);
        if (manifest.final_signature)
            root["final"] = SignatureJson(*manifest.final_signature);
        return root.dump();
    }

    std::optional<EncryptedManifest> ManifestFromJson(std::string_view text)
    {
        const json root = json::parse(text.begin(), text.end(), nullptr, /*allow_exceptions=*/false);
        if (root.is_discarded())
            return std::nullopt;

        bool ok = true;
        const Fields f(&root, ok);
        if (f.Uint<std::uint32_t>("format_version") != static_cast<std::uint32_t>(kEncryptedManifestVersion))
            return std::nullopt;

        EncryptedManifest m;
        m.genesis = GenesisFromFields(f.Object("genesis"), ok);
        if (UuidFromString(f.String("volume_uuid")) != std::optional<TapeUuid>(m.genesis.uuid))
            ok = false; // the outer UUID is what unencrypted tools read; it must be the signed one
        if (!ok)
            return std::nullopt;

        const json *groups = f.Find("groups");
        if (!groups || !groups->is_array() || groups->size() > kMaxGroups)
            return std::nullopt;
        const Hash genesis_hash = GenesisHash(m.genesis);
        m.groups.reserve(groups->size());
        for (const json &item : *groups)
            m.groups.push_back(GroupFromJson(item, m.genesis.uuid, genesis_hash, ok));

        if (!m.groups.empty())
            m.newest_signature = SignatureFromJson(f.Object("newest_signature"));
        if (root.contains("final"))
            m.final_signature = SignatureFromJson(f.Object("final"));

        if (!ok)
            return std::nullopt;
        return m;
    }

    bool LooksLikeEncryptedManifest(std::string_view text)
    {
        const json root = json::parse(text.begin(), text.end(), nullptr, /*allow_exceptions=*/false);
        if (root.is_discarded() || !root.is_object())
            return false;
        const auto version = root.find("format_version");
        return version != root.end() && version->is_number_integer() &&
               version->get<std::int64_t>() == kEncryptedManifestVersion;
    }

} // namespace tapir::security
