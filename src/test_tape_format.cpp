// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (C) 2026 Hugo Hurskainen

// test_tape_format.cpp — the encrypted data-file format (tape_format.hpp):
// frames, the hash tree, header blocks, statements and the chain of a tape.
// Builds a small tape in memory with the issuer applet in the card simulator and
// software opening cards, verifies it the public way, restores it with an
// opening card, and checks that damage and tampering are caught at the right
// place. No tape and no card reader needed.
// Run via: make check

#include "card.hpp"
#include "test_sim_card.hpp"
#include "crypto.hpp"
#include "tape_format.hpp"
#include "tape_keys.hpp"
#include "tape_stream.hpp"
#include "parallel.hpp"

#include <algorithm>
#include <array>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <optional>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <thread>
#include <utility>
#include <vector>

using namespace tapir::security;
using tapir::StreamPool;
using tapir::WorkerPool;
using tapir::security::testing::SimIssuerCard;
using tapir::security::testing::CertifyIssuer;

static int g_pass = 0, g_fail = 0;

#define CHECK(expr)                                                              \
    do {                                                                         \
        if (expr) { ++g_pass; }                                                  \
        else { ++g_fail;                                                         \
               std::fprintf(stderr, "FAIL: %s  (%s:%d)\n",                      \
                            #expr, __FILE__, __LINE__); }                        \
    } while (0)

#define CHECK_THROWS(expr)                                                       \
    do {                                                                         \
        try { (void)(expr);                                                      \
              ++g_fail;                                                          \
              std::fprintf(stderr, "FAIL (no throw): %s  (%s:%d)\n",            \
                           #expr, __FILE__, __LINE__); }                         \
        catch (const std::exception &) { ++g_pass; }                            \
    } while (0)

// ── helpers ───────────────────────────────────────────────────────────────────

static constexpr std::string_view kAdminPin = "admin-4711";
static constexpr std::string_view kClientPin = "client-0815";

static Hash hash_of(std::string_view s) { return Sha256Of(AsBytes(s)); }

static std::vector<std::byte> pattern(std::size_t n, unsigned seed)
{
    std::vector<std::byte> v(n);
    for (std::size_t i = 0; i < n; ++i)
        v[i] = static_cast<std::byte>((i * 31 + seed * 7 + (i >> 8)) & 0xff);
    return v;
}

static bool all_zero(std::span<const std::byte> s)
{
    return std::all_of(s.begin(), s.end(), [](std::byte b) { return b == std::byte{0}; });
}

static std::vector<std::byte> text_bytes(std::string_view s)
{
    const auto b = AsBytes(s);
    return std::vector<std::byte>(b.begin(), b.end());
}

// The hash tree computed the slow, obvious way: level by level, an odd node moves up.
static Hash naive_root(std::vector<Hash> level)
{
    while (level.size() > 1)
    {
        std::vector<Hash> next;
        for (std::size_t i = 0; i + 1 < level.size(); i += 2)
        {
            std::vector<std::byte> buf{std::byte{0x01}};
            buf.insert(buf.end(), level[i].begin(), level[i].end());
            buf.insert(buf.end(), level[i + 1].begin(), level[i + 1].end());
            next.push_back(Sha256Of(buf));
        }
        if (level.size() % 2 == 1)
            next.push_back(level.back());
        level = std::move(next);
    }
    return level.front();
}

// One data file as it would lie on tape: header blocks, then frames.
struct DataFile
{
    std::vector<std::vector<std::byte>> blocks;
    std::size_t header_blocks = 0;
    Hash root{};
};

// What the writer does for one session's data file.
static DataFile write_data_file(const SessionHeader &header, const WriteSession &session,
                                std::span<const std::byte> tar_stream)
{
    const std::size_t B = BlockBytes(header.block_factor), P = FramePlainBytes(header.block_factor);
    DataFile file;
    MerkleBuilder tree;

    const std::vector<std::byte> head = EncodeHeader(header);
    for (std::size_t off = 0; off < head.size(); off += B)
        file.blocks.emplace_back(head.begin() + static_cast<std::ptrdiff_t>(off),
                                 head.begin() + static_cast<std::ptrdiff_t>(off + B));
    file.header_blocks = file.blocks.size();

    for (std::size_t off = 0; off < tar_stream.size(); off += P)
    {
        std::vector<std::byte> plain(P); // the last frame is zero-padded
        const std::size_t n = std::min(P, tar_stream.size() - off);
        std::copy_n(tar_stream.begin() + static_cast<std::ptrdiff_t>(off), n, plain.begin());
        const bool last = off + P >= tar_stream.size();
        std::vector<std::byte> block(B);
        SealFrame(session.data_key.span(), session.uuid, session.record.generation, file.blocks.size(), last, plain,
                  block);
        file.blocks.push_back(std::move(block));
    }
    for (std::size_t k = 0; k < file.blocks.size(); ++k)
        tree.Add(LeafHash(k, file.blocks[k]));
    file.root = tree.Root();
    return file;
}

static Statement make_statement(const TapeGenesis &genesis, const WriteSession &session, const SessionHeader &header,
                                const DataFile &file, std::int64_t when)
{
    Statement s;
    s.uuid = genesis.uuid;
    s.generation = session.record.generation;
    s.data_tape_file = header.data_tape_file;
    s.block_factor = header.block_factor;
    s.block_count = file.blocks.size();
    s.encapsulation_hash = EncapsulationHash(session.record);
    s.root = file.root;
    s.entries_hash = hash_of("encrypted file list");
    s.tags_hash = hash_of("name tags");
    s.genesis_hash = GenesisHash(genesis);
    s.claimed_time = when;
    s.prev = session.record.prev;
    return s;
}

// ── tests without cards ───────────────────────────────────────────────────────

static void test_uuid_text()
{
    std::puts("-- UUID text form");
    TapeUuid u;
    for (std::size_t i = 0; i < u.size(); ++i)
        u[i] = static_cast<std::byte>(0x10 + i * 0x0f); // not a version-4 pattern: bytes must survive as they are
    const std::string text = UuidToString(u);
    CHECK(text.size() == 36 && text[8] == '-' && text[13] == '-' && text[18] == '-' && text[23] == '-');
    CHECK(text.substr(0, 8) == "101f2e3d");
    const auto back = UuidFromString(text);
    CHECK(back && *back == u);
    CHECK(UuidFromString("F47AC10B-58CC-4372-A567-0E02B2C3D479") == UuidFromString("f47ac10b-58cc-4372-a567-0e02b2c3d479"));
    CHECK(!UuidFromString(""));
    CHECK(!UuidFromString("f47ac10b58cc4372a5670e02b2c3d479"));
    CHECK(!UuidFromString("f47ac10b-58cc-4372-a567-0e02b2c3d47g"));
}

static void test_frames()
{
    std::puts("-- frames: one tape block each, bound to tape, session, position and end");
    constexpr std::uint32_t bf = 20; // tar's classic 10 KiB block
    CHECK(BlockBytes(bf) == 10240 && FramePlainBytes(bf) == 10224);
    CHECK(BlockBytes(256) == 131072);

    SecureBytes<kKeySize> key;
    RandomBytes(key.span());
    TapeUuid uuid;
    RandomBytes(uuid);
    const std::uint64_t gen = 3;

    const std::vector<std::byte> plain = pattern(FramePlainBytes(bf), 1);
    std::vector<std::byte> block(BlockBytes(bf)), out(plain.size());
    SealFrame(key.span(), uuid, gen, 5, false, plain, block);
    CHECK(OpenFrame(key.span(), uuid, gen, 5, false, block, out) && out == plain);
    // The ciphertext is not the plaintext, and the same data at another place looks different.
    CHECK(!std::equal(plain.begin(), plain.end(), block.begin()));
    std::vector<std::byte> block6(block.size());
    SealFrame(key.span(), uuid, gen, 6, false, plain, block6);
    CHECK(block6 != block);

    // Opening needs every binding to match; a refused frame leaves no plaintext behind.
    const auto refused = [&](const TapeUuid &u, std::uint64_t g, std::uint64_t k, bool last,
                             std::span<const std::byte> b) {
        std::vector<std::byte> o = pattern(plain.size(), 9);
        return !OpenFrame(key.span(), u, g, k, last, b, o) && all_zero(o);
    };
    CHECK(refused(uuid, gen, 6, false, block));     // moved to another block number
    CHECK(refused(uuid, gen + 1, 5, false, block)); // replayed into another session
    CHECK(refused(uuid, gen, 5, true, block));      // passed off as the last frame
    TapeUuid other = uuid;
    other[3] ^= std::byte{0x01};
    CHECK(refused(other, gen, 5, false, block)); // another tape
    std::vector<std::byte> damaged = block;
    damaged[4000] ^= std::byte{0x01};
    CHECK(refused(uuid, gen, 5, false, damaged)); // a flipped bit in the data
    damaged = block;
    damaged.back() ^= std::byte{0x01};
    CHECK(refused(uuid, gen, 5, false, damaged)); // a flipped bit in the tag
    SecureBytes<kKeySize> wrong_key;
    RandomBytes(wrong_key.span());
    CHECK(!OpenFrame(wrong_key.span(), uuid, gen, 5, false, block, out) && all_zero(out));

    // Wrong sizes and block 0.
    CHECK_THROWS(SealFrame(key.span(), uuid, gen, 0, false, plain, block));
    std::vector<std::byte> short_block(block.size() - 1);
    CHECK_THROWS(SealFrame(key.span(), uuid, gen, 5, false, plain, short_block));
    CHECK(!OpenFrame(key.span(), uuid, gen, 0, false, block, out));
    CHECK(!OpenFrame(key.span(), uuid, gen, 5, false, std::span(block).first(block.size() - 1), out));
    CHECK(!OpenFrame(key.span(), uuid, gen, 5, false, std::span(block).first(8), out));

    // Recovery without a manifest: the frame itself says whether it is the last one.
    std::vector<std::byte> last_block(block.size());
    SealFrame(key.span(), uuid, gen, 7, true, plain, last_block);
    CHECK(OpenFrameAny(key.span(), uuid, gen, 5, block, out) == FrameKind::Data && out == plain);
    CHECK(OpenFrameAny(key.span(), uuid, gen, 7, last_block, out) == FrameKind::LastData && out == plain);
    CHECK(OpenFrameAny(key.span(), uuid, gen, 8, last_block, out) == FrameKind::Damaged && all_zero(out));
}

// A SHA-256 value written as 64 hex digits.
static Hash hex_hash(std::string_view hex)
{
    Hash out{};
    const auto digit = [](char c) { return c <= '9' ? c - '0' : c - 'a' + 10; };
    for (std::size_t i = 0; i < out.size() && 2 * i + 1 < hex.size(); ++i)
        out[i] = static_cast<std::byte>(digit(hex[2 * i]) * 16 + digit(hex[2 * i + 1]));
    return out;
}

// The tree is the one of RFC 6962. These are the test values of the Certificate
// Transparency reference implementation (eight inputs, the root after each one,
// and inclusion proofs), also reproduced with an independent implementation of
// the RFC's recursive definition.
static void test_rfc6962()
{
    std::puts("-- hash tree: the Certificate Transparency (RFC 6962) test values");
    const std::vector<std::vector<std::byte>> inputs = [] {
        std::vector<std::vector<std::byte>> v;
        for (const std::vector<int> &bytes : std::vector<std::vector<int>>{
                 {}, {0x00}, {0x10}, {0x20, 0x21}, {0x30, 0x31}, {0x40, 0x41, 0x42, 0x43},
                 {0x50, 0x51, 0x52, 0x53, 0x54, 0x55, 0x56, 0x57},
                 {0x60, 0x61, 0x62, 0x63, 0x64, 0x65, 0x66, 0x67, 0x68, 0x69, 0x6a, 0x6b, 0x6c, 0x6d, 0x6e, 0x6f}})
        {
            std::vector<std::byte> one;
            for (const int b : bytes)
                one.push_back(static_cast<std::byte>(b));
            v.push_back(std::move(one));
        }
        return v;
    }();
    const std::array<std::string_view, 8> roots{
        "6e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a30617afa01d",
        "fac54203e7cc696cf0dfcb42c92a1d9dbaf70ad9e621f4bd8d98662f00e3c125",
        "aeb6bcfe274b70a14fb067a5e5578264db0fa9b51af5e0ba159158f329e06e77",
        "d37ee418976dd95753c1c73862b9398fa2a2cf9b4ff0fdfe8b30cd95209614b7",
        "4e3bbb1f7b478dcfe71fb631631519a3bca12c9aefca1612bfce4c13a86264d4",
        "76e67dadbcdf1e10e1b74ddc608abd2f98dfb16fbce75277b5232a127f2087ef",
        "ddb89be403809e325750d3d263cd78929c2942b7942a34b77e122c9594a74c8c",
        "5dc9da79a70659a9ad559cb701ded9a2ab9d823aad2f4960cfe370eff4604328",
    };

    // The RFC's leaf hash is H(0x00 ‖ data); ours is that with data = k ‖ block.
    std::vector<Hash> leaves;
    MerkleBuilder tree;
    for (std::size_t n = 0; n < inputs.size(); ++n)
    {
        std::vector<std::byte> prefixed{std::byte{0x00}};
        prefixed.insert(prefixed.end(), inputs[n].begin(), inputs[n].end());
        leaves.push_back(Sha256Of(prefixed));
        tree.Add(leaves.back());
        CHECK(tree.Root() == hex_hash(roots[n]));
    }
    {
        // A leaf of ours, taken apart: the block number is simply the first 8 bytes of the entry.
        const std::vector<std::byte> block = pattern(100, 7);
        std::vector<std::byte> entry(9); // the 0x00 prefix, then k = 5 as 8 bytes, big-endian
        entry[8] = std::byte{5};
        entry.insert(entry.end(), block.begin(), block.end());
        CHECK(LeafHash(5, block) == Sha256Of(entry));
    }

    // Inclusion proofs for (leaf, tree size), lowest hash first.
    struct Proof
    {
        std::uint64_t index, size;
        std::vector<std::string_view> path;
    };
    const std::vector<Proof> proofs{
        {0, 1, {}},
        {0, 8,
         {"96a296d224f285c67bee93c30f8a309157f0daa35dc5b87e410b78630a09cfc7",
          "5f083f0a1a33ca076a95279832580db3e0ef4584bdff1f54c8a360f50de3031e",
          "6b47aaf29ee3c2af9af889bc1fb9254dabd31177f16232dd6aab035ca39bf6e4"}},
        {5, 8,
         {"bc1a0643b12e4d2d7c77918f44e0f4f79a838b6cf9ec5b5c283e1f4d88599e6b",
          "ca854ea128ed050b41b35ffc1b87b8eb2bde461e9e3b5596ece6b9d5975a0ae0",
          "d37ee418976dd95753c1c73862b9398fa2a2cf9b4ff0fdfe8b30cd95209614b7"}},
        {2, 3, {"fac54203e7cc696cf0dfcb42c92a1d9dbaf70ad9e621f4bd8d98662f00e3c125"}},
        {1, 5,
         {"6e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a30617afa01d",
          "5f083f0a1a33ca076a95279832580db3e0ef4584bdff1f54c8a360f50de3031e",
          "bc1a0643b12e4d2d7c77918f44e0f4f79a838b6cf9ec5b5c283e1f4d88599e6b"}},
        {4, 5, {"d37ee418976dd95753c1c73862b9398fa2a2cf9b4ff0fdfe8b30cd95209614b7"}},
        {6, 7,
         {"0ebc5d3437fbe2db158b9f126a1d118e308181031d0a949f8dededebc558ef6a",
          "d37ee418976dd95753c1c73862b9398fa2a2cf9b4ff0fdfe8b30cd95209614b7"}},
    };
    for (const Proof &proof : proofs)
    {
        std::vector<Hash> want;
        for (const std::string_view h : proof.path)
            want.push_back(hex_hash(h));
        const std::span<const Hash> in_tree = std::span(leaves).first(proof.size);
        CHECK(MerkleInclusionPath(in_tree, proof.index) == want);
        CHECK(VerifyMerkleInclusion(leaves[proof.index], proof.index, proof.size, want, hex_hash(roots[proof.size - 1])));
    }
    CHECK_THROWS(MerkleInclusionPath(std::span(leaves).first(3), 3));

    // Every leaf of every size up to 70, and nothing else, passes.
    std::puts("-- hash tree: inclusion proofs accept the right block and nothing else");
    std::vector<Hash> many;
    bool all_pass = true, none_wrong = true;
    for (std::uint64_t n = 1; n <= 70; ++n)
    {
        const std::array<std::byte, 1> content{static_cast<std::byte>(n)};
        many.push_back(LeafHash(n - 1, content));
        const Hash root = naive_root(many);
        for (std::uint64_t i = 0; i < n; ++i)
        {
            const std::vector<Hash> path = MerkleInclusionPath(many, i);
            all_pass = all_pass && VerifyMerkleInclusion(many[i], i, n, path, root);
            all_pass = all_pass && (std::uint64_t{1} << path.size()) < 2 * n; // never longer than the tree is high
            // Another position, another leaf, a changed, shortened or lengthened path.
            // (Not: another tree size. A proof is only as good as the size it is
            // checked against, which is why the statement signs the block count
            // together with the root.)
            none_wrong = none_wrong && !VerifyMerkleInclusion(many[i], (i + 1) % n == i ? i + 1 : (i + 1) % n, n, path, root);
            none_wrong = none_wrong && !VerifyMerkleInclusion(many[i], n, n, path, root);
            if (n > 1)
            {
                none_wrong = none_wrong && !VerifyMerkleInclusion(many[(i + 1) % n], i, n, path, root);
                std::vector<Hash> bent = path;
                bent.back()[3] ^= std::byte{0x01};
                none_wrong = none_wrong && !VerifyMerkleInclusion(many[i], i, n, bent, root);
                bent = path;
                bent.pop_back();
                none_wrong = none_wrong && !VerifyMerkleInclusion(many[i], i, n, bent, root);
            }
            std::vector<Hash> longer = path;
            longer.push_back(root);
            none_wrong = none_wrong && !VerifyMerkleInclusion(many[i], i, n, longer, root);
            Hash other_root = root;
            other_root[0] ^= std::byte{0x01};
            none_wrong = none_wrong && !VerifyMerkleInclusion(many[i], i, n, path, other_root);
        }
    }
    CHECK(all_pass);
    CHECK(none_wrong);
}

static void test_hash_tree()
{
    std::puts("-- hash tree: streaming builder equals the level-by-level definition");
    const std::vector<std::byte> block = pattern(4096, 2);
    const Hash leaf0 = LeafHash(0, block);
    CHECK(leaf0 != LeafHash(1, block)); // the block number is part of the leaf
    std::vector<std::byte> other = block;
    other[100] ^= std::byte{0x01};
    CHECK(leaf0 != LeafHash(0, other));
    {
        // leaf = H(0x00 ‖ k as 8 bytes ‖ block)
        std::vector<std::byte> buf(9);
        buf[8] = std::byte{0x02};
        buf.insert(buf.end(), block.begin(), block.end());
        CHECK(LeafHash(2, block) == Sha256Of(buf));
    }

    MerkleBuilder empty;
    CHECK_THROWS(empty.Root());

    std::vector<Hash> leaves;
    MerkleBuilder tree;
    bool all_equal = true;
    for (std::uint64_t n = 1; n <= 70; ++n)
    {
        const std::array<std::byte, 1> content{static_cast<std::byte>(n)};
        leaves.push_back(LeafHash(n - 1, content));
        tree.Add(leaves.back());
        all_equal = all_equal && tree.count() == n && tree.Root() == naive_root(leaves);
    }
    CHECK(all_equal);
    {
        MerkleBuilder one;
        one.Add(leaves[0]);
        CHECK(one.Root() == leaves[0]); // a single block is its own root
    }

    // Changing, dropping or swapping any block changes the root.
    const Hash root = naive_root(leaves);
    auto changed = leaves;
    changed[37][0] ^= std::byte{0x01};
    CHECK(naive_root(changed) != root);
    changed = leaves;
    changed.pop_back();
    CHECK(naive_root(changed) != root);
    changed = leaves;
    std::swap(changed[2], changed[3]);
    CHECK(naive_root(changed) != root);
}

static void test_statement_bytes()
{
    std::puts("-- statement: fixed binary form, every field counts; the card adds tape, number and prev");
    Statement s;
    s.uuid.fill(std::byte{0x11});
    s.generation = 7;
    s.data_tape_file = 13;
    s.block_factor = 256;
    s.block_count = 41235;
    s.encapsulation_hash = hash_of("enc");
    s.root = hash_of("root");
    s.entries_hash = hash_of("entries");
    s.tags_hash = hash_of("tags");
    s.genesis_hash = hash_of("genesis");
    s.claimed_time = 1796212800; // 2026-12-02 12:00:00 UTC
    s.prev = hash_of("prev");

    const auto bytes = StatementBodyBytes(s);
    const std::string_view label = "tapir/v2/statement-body";
    CHECK(bytes.size() == label.size() + 1 + 4 + 4 + 8 + 5 * 32 + 8);
    CHECK(bytes[label.size()] == std::byte{0} && bytes[label.size() + 4] == std::byte{13});
    CHECK(StatementBodyHash(s) == Sha256Of(bytes));
    CHECK(StatementHash(s) == StatementHashOf(s.uuid, s.generation, s.prev, StatementBodyHash(s)));
    // The body leaves out exactly what the card fills in from its own record.
    {
        Statement t = s;
        t.uuid[0] ^= std::byte{1};
        t.generation += 1;
        t.prev[0] ^= std::byte{1};
        CHECK(StatementBodyHash(t) == StatementBodyHash(s));
    }

    const Hash h = StatementHash(s);
    const auto differs = [&](auto &&change) {
        Statement t = s;
        change(t);
        return StatementHash(t) != h;
    };
    CHECK(differs([](Statement &t) { t.uuid[0] ^= std::byte{1}; }));
    CHECK(differs([](Statement &t) { t.generation += 1; }));
    CHECK(differs([](Statement &t) { t.data_tape_file += 1; }));
    CHECK(differs([](Statement &t) { t.block_factor += 1; }));
    CHECK(differs([](Statement &t) { t.block_count += 1; }));
    CHECK(differs([](Statement &t) { t.encapsulation_hash[0] ^= std::byte{1}; }));
    CHECK(differs([](Statement &t) { t.root[31] ^= std::byte{1}; }));
    CHECK(differs([](Statement &t) { t.entries_hash[0] ^= std::byte{1}; }));
    CHECK(differs([](Statement &t) { t.tags_hash[0] ^= std::byte{1}; }));
    CHECK(differs([](Statement &t) { t.genesis_hash[0] ^= std::byte{1}; }));
    CHECK(differs([](Statement &t) { t.claimed_time += 1; }));
    CHECK(differs([](Statement &t) { t.prev[0] ^= std::byte{1}; }));
    // Fields of equal width cannot be traded against each other.
    CHECK(differs([](Statement &t) { std::swap(t.data_tape_file, t.block_factor); }));
    CHECK(differs([](Statement &t) { std::swap(t.root, t.entries_hash); }));
}

// ── a whole tape, in memory ───────────────────────────────────────────────────

// ── the stream, a batch at a time ─────────────────────────────────────────────

static void test_worker_pool()
{
    std::puts("-- worker pool: every piece once, on any number of helpers; an exception reaches the caller");
    for (const unsigned helpers : {0u, 1u, 3u})
    {
        WorkerPool pool(helpers);
        bool each_once = true;
        for (const std::size_t n : {std::size_t{0}, std::size_t{1}, std::size_t{2}, std::size_t{5}, std::size_t{1000}})
        {
            std::vector<std::atomic<int>> hits(n);
            pool.Run(n, [&](std::size_t i) { hits[i].fetch_add(1); });
            each_once = each_once && std::all_of(hits.begin(), hits.end(), [](const auto &h) { return h.load() == 1; });
        }
        CHECK(each_once);
        std::string what;
        try
        {
            pool.Run(100, [](std::size_t i) {
                if (i == 37)
                    throw std::runtime_error("piece 37");
            });
        }
        catch (const std::runtime_error &e)
        {
            what = e.what();
        }
        CHECK(what == "piece 37");
        std::atomic<int> after{0};
        pool.Run(10, [&](std::size_t) { after.fetch_add(1); });
        CHECK(after.load() == 10); // still usable
    }
    // Threads sharing a pool take turns.
    WorkerPool pool(2);
    std::atomic<long> sum{0};
    {
        std::vector<std::jthread> users;
        for (int t = 0; t < 4; ++t)
            users.emplace_back([&] {
                for (int r = 0; r < 50; ++r)
                    pool.Run(64, [&](std::size_t i) { sum.fetch_add(static_cast<long>(i)); });
            });
    }
    CHECK(sum.load() == 4L * 50 * (63 * 64 / 2));
    CHECK(StreamPool().helpers() <= 15);
}

// EncryptedFileWriter and EncryptedFileReader::FeedMany against the frame by
// frame reference (write_data_file, Feed): the same blocks, root and plaintext
// whatever the batch size and however the stream comes in pieces.
static void test_stream(const SessionHeader &header, const WriteSession &session)
{
    const std::size_t P = FramePlainBytes(header.block_factor);
    const auto sink_into = [](std::vector<std::vector<std::byte>> &blocks) {
        return [&blocks](std::span<const std::byte> b) {
            blocks.emplace_back(b.begin(), b.end());
            return true;
        };
    };

    std::puts("-- stream: the writer's batches give the blocks frame by frame gives");
    {
        const std::vector<std::size_t> sizes{0,         1,         P - 1,     P,         P + 1,         2 * P,
                                             3 * P,     3 * P + 1, 7 * P - 1, 7 * P,     7 * P + 1,     20 * P + 5};
        std::size_t runs = 0, same = 0;
        for (const std::size_t size : sizes)
        {
            const std::vector<std::byte> tar = pattern(size, static_cast<unsigned>(size % 251));
            // An empty stream still ends in a last frame: one frame of zero bytes.
            const DataFile ref = write_data_file(header, session, size ? tar : std::vector<std::byte>(P));
            for (const std::size_t batch : {1, 2, 3, 7, 0})
            {
                std::vector<std::vector<std::byte>> got;
                bool ok = true;
                DataFileSummary sum;
                {
                    EncryptedFileWriter w(header, session, sink_into(got), batch);
                    std::size_t off = 0, piece = 1; // pieces of changing sizes: frame edges fall anywhere
                    while (off < tar.size())
                    {
                        const std::size_t n = std::min(piece, tar.size() - off);
                        ok = w.Write(std::span(tar).subspan(off, n)) && ok;
                        off += n;
                        piece = piece * 3 + 7 > 2 * P ? 1 : piece * 3 + 7;
                    }
                    ok = w.Finish(sum) && ok;
                }
                ++runs;
                if (ok && got == ref.blocks && sum.block_count == ref.blocks.size() &&
                    sum.header_blocks == ref.header_blocks && sum.root == ref.root)
                    ++same;
                else
                    std::fprintf(stderr, "   differs: stream of %zu bytes, batch %zu\n", size, batch);
            }
        }
        CHECK(runs == same);
        std::printf("   %zu stream sizes x 5 batch sizes\n", sizes.size());
    }

    std::puts("-- stream: a sink that fails is not called again, and the file does not finish");
    {
        const std::vector<std::byte> tar = pattern(20 * P, 9);
        const DataFile ref = write_data_file(header, session, tar);
        const std::size_t h = ref.header_blocks;
        bool held = true;
        for (const std::size_t fail_at : {h, h + 1, h + 4, ref.blocks.size() - 1})
            for (const std::size_t batch : {1, 3, 0})
            {
                std::size_t calls = 0;
                EncryptedFileWriter w(
                    header, session, [&](std::span<const std::byte>) { return calls++ != fail_at; }, batch);
                for (std::size_t off = 0; off < tar.size(); off += P)
                    (void)w.Write(std::span(tar).subspan(off, P));
                DataFileSummary sum;
                const bool finished = w.Finish(sum);
                if (finished || calls != fail_at + 1)
                {
                    held = false;
                    std::fprintf(stderr, "   sink failing at block %zu, batch %zu: finished=%d calls=%zu\n", fail_at,
                                 batch, finished, calls);
                }
            }
        CHECK(held);
        bool threw = false;
        try
        {
            EncryptedFileWriter w(header, session, [](std::span<const std::byte>) { return false; });
        }
        catch (const std::runtime_error &)
        {
            threw = true;
        }
        CHECK(threw); // a header block refused
        // A writer dropped before Finish stops; what reached the sink is a prefix.
        std::vector<std::vector<std::byte>> got;
        {
            EncryptedFileWriter w(header, session, sink_into(got), 2);
            (void)w.Write(std::span(tar).first(9 * P + 3));
        }
        CHECK(got.size() <= ref.blocks.size() && std::equal(got.begin(), got.end(), ref.blocks.begin()));
    }

    std::puts("-- stream: FeedMany gives what Feed gives: header blocks, a damaged block, blocks after the end");
    {
        DataFile good = write_data_file(header, session, pattern(9 * P + 17, 4));
        good.blocks.push_back(good.blocks.back()); // a block after the last frame
        DataFile damaged = good;
        damaged.blocks[good.header_blocks + 5][100] ^= std::byte{0x01};
        std::size_t runs = 0, same = 0;
        for (const DataFile *f : {&good, &damaged})
            for (const std::size_t chunk : {1, 2, 3, 4, 6, 100})
            {
                using Step = EncryptedFileReader::Step;
                EncryptedFileReader one(session.uuid, session.record.generation, header.block_factor, f->header_blocks,
                                        session.data_key.span());
                std::vector<Step> want;
                std::vector<std::byte> want_plain;
                for (const auto &block : f->blocks)
                {
                    std::vector<std::byte> plain(P);
                    const Step step = one.Feed(block, plain);
                    want.push_back(step);
                    if (step == Step::Data || step == Step::LastData)
                        want_plain.insert(want_plain.end(), plain.begin(), plain.end());
                    if (step == Step::Damaged)
                        break;
                }

                EncryptedFileReader many(session.uuid, session.record.generation, header.block_factor,
                                         f->header_blocks, session.data_key.span());
                std::vector<Step> got;
                std::vector<std::byte> got_plain;
                bool wiped = true;
                for (std::size_t k = 0; k < f->blocks.size();)
                {
                    const std::size_t n = std::min(chunk, f->blocks.size() - k);
                    std::vector<std::byte> blocks;
                    for (std::size_t i = 0; i < n; ++i)
                        blocks.insert(blocks.end(), f->blocks[k + i].begin(), f->blocks[k + i].end());
                    std::vector<std::byte> plain(n * P, std::byte{0x55});
                    std::vector<Step> steps(n);
                    const std::size_t taken = many.FeedMany(blocks, plain, steps);
                    for (std::size_t i = 0; i < taken; ++i)
                    {
                        got.push_back(steps[i]);
                        if (steps[i] == Step::Data || steps[i] == Step::LastData)
                            got_plain.insert(got_plain.end(), plain.begin() + static_cast<std::ptrdiff_t>(i * P),
                                             plain.begin() + static_cast<std::ptrdiff_t>((i + 1) * P));
                    }
                    if (steps[taken - 1] == Step::Damaged)
                    {
                        wiped = all_zero(std::span(plain).subspan((taken - 1) * P));
                        break;
                    }
                    k += n;
                }
                ++runs;
                if (got == want && got_plain == want_plain && wiped && many.blocks() == one.blocks() &&
                    many.complete() == one.complete() && many.Root() == one.Root())
                    ++same;
                else
                    std::fprintf(stderr, "   differs: %s file, %zu blocks at a time\n",
                                 f == &good ? "good" : "damaged", chunk);
            }
        CHECK(runs == same);
        CHECK(std::count(damaged.blocks.begin(), damaged.blocks.end(), damaged.blocks[good.header_blocks + 5]) == 1);
    }
}

static void test_tape()
{
    // The client's cards, the provider's issuer card.
    std::vector<SoftOpeningCard> cards;
    cards.reserve(2);
    cards.emplace_back(kClientPin, 8);
    cards.emplace_back(kClientPin, 8);
    const std::vector<OpeningKey> key_list{cards[0].PublicKey(), cards[1].PublicKey()};
    SimIssuerCard issuer(kAdminPin, 16);
    issuer.Login(kAdminPin);
    issuer.GenerateKeys();
    issuer.LoadKeyList(key_list);
    CertifyIssuer(issuer, kAdminPin);
    issuer.Logout();

    constexpr std::uint32_t bf = 20;
    const std::size_t B = BlockBytes(bf), P = FramePlainBytes(bf);

    // ·· tape start, session 1 ··
    std::puts("-- header blocks: written, read back, verified");
    const TapeGenesis genesis = StartTape(issuer);
    WriteSession s1 = BeginWriteSession(issuer, genesis, GenesisHash(genesis), 1, bf);
    const SessionHeader header1 = MakeHeader(genesis, s1);
    CHECK(VerifyHeader(header1) == HeaderStatus::Ok);
    // The tape file and the blocking factor come from the session: they were fixed by the start signature.
    CHECK(header1.data_tape_file == 1 && header1.block_factor == bf);

    const std::vector<std::byte> tar1 = pattern(2 * P + 1234, 3); // two full frames and a partial one
    const DataFile file1 = write_data_file(header1, s1, tar1);
    CHECK(file1.header_blocks >= 1 && file1.blocks.size() == file1.header_blocks + 3);
    CHECK(std::all_of(file1.blocks.begin(), file1.blocks.end(), [&](const auto &b) { return b.size() == B; }));
    std::printf("   header: %zu blocks of %zu bytes\n", file1.header_blocks, B);
    test_stream(header1, s1);

    // The header in a large block: usually one block is enough.
    {
        SessionHeader big = header1;
        big.block_factor = 2048; // 1 MiB blocks (encoding only: the start signature is for factor 20)
        const auto encoded = EncodeHeader(big);
        CHECK(encoded.size() == BlockBytes(2048));
        CHECK(all_zero(std::span(encoded).subspan(*HeaderLength(encoded))));
        CHECK(VerifyHeader(big) == HeaderStatus::BadSessionStart);
    }

    // A reader starts with block 0 alone and learns how much more to read.
    std::vector<std::byte> head_bytes;
    {
        const auto length = HeaderLength(file1.blocks[0]);
        CHECK(length.has_value());
        const std::size_t need = length ? (*length + B - 1) / B : 0;
        CHECK(need == file1.header_blocks);
        for (std::size_t k = 0; k < need; ++k)
            head_bytes.insert(head_bytes.end(), file1.blocks[k].begin(), file1.blocks[k].end());
        CHECK(!DecodeHeader(file1.blocks[0]).has_value() || need == 1); // one block alone is not enough here
    }
    const std::optional<SessionHeader> read1 = DecodeHeader(head_bytes);
    CHECK(read1.has_value());
    if (read1)
    {
        CHECK(read1->genesis.uuid == genesis.uuid);
        CHECK(read1->genesis.issuer == genesis.issuer);
        CHECK(read1->genesis.key_list_hash == genesis.key_list_hash);
        CHECK(read1->genesis.keys.wraps == genesis.keys.wraps);
        CHECK(read1->genesis.keys.tape_pub.mlkem == genesis.keys.tape_pub.mlkem);
        CHECK(read1->genesis.keys.tape_pub.p384 == genesis.keys.tape_pub.p384);
        CHECK(read1->genesis.signature == genesis.signature);
        CHECK(read1->session.generation == 1 && read1->session.prev == s1.record.prev);
        CHECK(read1->session.start_signature == s1.record.start_signature);
        CHECK(read1->session.C == s1.record.C && read1->session.E == s1.record.E);
        CHECK(read1->data_tape_file == 1 && read1->block_factor == bf);
        CHECK(VerifyHeader(*read1) == HeaderStatus::Ok);
        // Encoding is deterministic: the same header gives the same blocks.
        CHECK(EncodeHeader(*read1) == head_bytes);
    }

    // The tape-start record alone, as the manifest will embed it.
    {
        const std::string text = GenesisToJson(genesis);
        const auto back = GenesisFromJson(text);
        CHECK(back && VerifyGenesis(*back) && GenesisHash(*back) == GenesisHash(genesis));
        CHECK(!GenesisFromJson("{}"));
        CHECK(!GenesisFromJson("not json"));
        CHECK(!GenesisFromJson(text.substr(0, text.size() / 2)));
        std::string other_scheme = text;
        const auto at = other_scheme.find("/v1");
        other_scheme.replace(at, 3, "/v9");
        CHECK(!GenesisFromJson(other_scheme)); // a scheme this build does not know
    }

    // The start signature covers every field of the header; the tape-start signature covers the rest.
    std::puts("-- header blocks: tampering and damage");
    {
        SessionHeader h = header1;
        h.data_tape_file = 3;
        CHECK(VerifyHeader(h) == HeaderStatus::BadSessionStart);
        h = header1;
        h.block_factor = 40;
        CHECK(VerifyHeader(h) == HeaderStatus::BadSessionStart);
        h = header1;
        std::copy(genesis.keys.wraps[0].E.begin(), genesis.keys.wraps[0].E.end(),
                  h.session.E.begin()); // another valid point: the session would derive other keys
        CHECK(VerifyHeader(h) == HeaderStatus::BadSessionStart);
        h = header1;
        h.session.C[5] ^= std::byte{0x01};
        CHECK(VerifyHeader(h) == HeaderStatus::BadSessionStart);
        h = header1;
        h.session.prev[0] ^= std::byte{0x01};
        CHECK(VerifyHeader(h) == HeaderStatus::BadSessionStart);
        h = header1;
        h.session.generation = 2;
        CHECK(VerifyHeader(h) == HeaderStatus::BadSessionStart);
        h = header1;
        h.genesis.keys.wraps[1].sealed[9] ^= std::byte{0x01};
        CHECK(VerifyHeader(h) == HeaderStatus::BadGenesis);
        h = header1;
        std::swap(h.genesis.keys.wraps[0], h.genesis.keys.wraps[1]);
        CHECK(VerifyHeader(h) == HeaderStatus::BadGenesis);
    }
    {
        CHECK(!HeaderLength(pattern(B, 5)));
        CHECK(!HeaderLength(std::vector<std::byte>(B)));
        CHECK(!HeaderLength(text_bytes("tapir-session-v2\n{}")));       // no length
        CHECK(!HeaderLength(text_bytes("tapir-session-v2 012\n{}")));   // leading zero
        CHECK(!HeaderLength(text_bytes("tapir-session-v2 99999999999\n"))); // absurd length
        CHECK(!HeaderLength(text_bytes("tapir-session-v1 2\n{}")));
        CHECK(HeaderLength(text_bytes("tapir-session-v2 2\n{}")) == std::size_t{21});
        CHECK(!DecodeHeader(text_bytes("tapir-session-v2 2\n{}")));     // well-formed line, empty record
        CHECK(!DecodeHeader(text_bytes("tapir-session-v2 5\n{}")));     // claims more than there is
        CHECK(!DecodeHeader(std::span(head_bytes).first(head_bytes.size() / 2)));

        // A flipped character inside the JSON: either it no longer parses, or a
        // field has the wrong form, or a signature fails. Never accepted.
        std::size_t accepted = 0;
        for (std::size_t at = 40; at < *HeaderLength(head_bytes); at += 9973) // 40: well past the first line
        {
            std::vector<std::byte> bad = head_bytes;
            bad[at] ^= std::byte{0x02};
            const auto h = DecodeHeader(bad);
            if (h && VerifyHeader(*h) == HeaderStatus::Ok)
                ++accepted;
        }
        CHECK(accepted == 0);
    }

    // ·· statements and the chain ··
    std::puts("-- chain: one signature on the newest statement covers the tape");
    const Statement st1 = make_statement(genesis, s1, header1, file1, 1796212800);
    const CardSignature sig1 = EndWriteSession(issuer, s1, StatementBodyHash(st1));

    TapeChain chain; // as the manifest after session 1 would hold it
    chain.genesis = genesis;
    CHECK(VerifyChain(chain).status == ChainStatus::Ok); // a freshly started tape
    chain.statements = {st1};
    CHECK(VerifyChain(chain).status == ChainStatus::MissingSignature); // no start signature, no statement signature
    chain.start_signatures = {s1.record.start_signature};
    CHECK(VerifyChain(chain).status == ChainStatus::MissingSignature); // no statement signature
    chain.newest_signature = sig1;
    CHECK(VerifyChain(chain).status == ChainStatus::Ok);

    // Session 2 continues from statement 1.
    WriteSession s2 = BeginWriteSession(issuer, genesis, StatementHash(st1), 3, bf);
    const SessionHeader header2 = MakeHeader(genesis, s2);
    const std::vector<std::byte> tar2 = pattern(P, 4); // exactly one full frame
    const DataFile file2 = write_data_file(header2, s2, tar2);
    CHECK(file2.blocks.size() == file2.header_blocks + 1);
    const Statement st2 = make_statement(genesis, s2, header2, file2, 1796299200);
    const CardSignature sig2 = EndWriteSession(issuer, s2, StatementBodyHash(st2));

    TapeChain chain2 = chain; // the manifest after session 2
    chain2.statements = {st1, st2};
    chain2.start_signatures = {s1.record.start_signature, s2.record.start_signature};
    chain2.newest_signature = sig2;
    CHECK(VerifyChain(chain2).status == ChainStatus::Ok);
    CHECK(static_cast<bool>(VerifyChain(chain2)));

    const auto verdict = [](TapeChain c) { return VerifyChain(c); };
    {
        // An old statement changed after the fact: the link to it breaks.
        TapeChain c = chain2;
        c.statements[0].block_count += 1;
        CHECK(verdict(c).status == ChainStatus::BrokenLink && verdict(c).statement == 1);
        c = chain2;
        c.statements[0].claimed_time -= 86400;
        CHECK(verdict(c).status == ChainStatus::BrokenLink && verdict(c).statement == 1);
        // A session dropped from the middle or from the start, or the order swapped.
        c = chain2;
        c.statements = {st2};
        CHECK(verdict(c).status == ChainStatus::BrokenLink && verdict(c).statement == 0);
        c = chain2;
        c.statements = {st2, st1};
        CHECK(verdict(c).status == ChainStatus::BrokenLink && verdict(c).statement == 0);
        // The newest statement changed: its signature no longer fits.
        c = chain2;
        c.statements[1].root[0] ^= std::byte{0x01};
        CHECK(verdict(c).status == ChainStatus::BadStatementSignature && verdict(c).statement == 1);
        c = chain2;
        c.statements[1].entries_hash[0] ^= std::byte{0x01};
        CHECK(verdict(c).status == ChainStatus::BadStatementSignature);
        // The newest session cut off but its signature kept: that is no signature on statement 1.
        c = chain2;
        c.statements = {st1};
        c.start_signatures = {s1.record.start_signature};
        CHECK(verdict(c).status == ChainStatus::BadStatementSignature && verdict(c).statement == 0);
        // Session 1's signature under two statements, or no signature at all.
        c = chain2;
        c.newest_signature = sig1;
        CHECK(verdict(c).status == ChainStatus::BadStatementSignature && verdict(c).statement == 1);
        c = chain2;
        c.newest_signature.reset();
        CHECK(verdict(c).status == ChainStatus::MissingSignature);
        // The card's other signatures do not pass as a statement signature.
        c = chain2;
        c.newest_signature = s2.record.start_signature;
        CHECK(verdict(c).status == ChainStatus::BadStatementSignature);
        c = chain2;
        c.newest_signature = genesis.signature;
        CHECK(verdict(c).status == ChainStatus::BadStatementSignature);
        // The statement names another session number than the card started and signed.
        c = chain2;
        c.statements[1].generation = 7;
        CHECK(verdict(c).status == ChainStatus::BadStartSignature && verdict(c).statement == 1);
        // Every session's start signature is checked against its statement.
        c = chain2;
        c.start_signatures.pop_back();
        CHECK(verdict(c).status == ChainStatus::MissingSignature && verdict(c).statement == 1);
        c = chain2;
        std::swap(c.start_signatures[0], c.start_signatures[1]);
        CHECK(verdict(c).status == ChainStatus::BadStartSignature && verdict(c).statement == 0);
        c = chain2;
        c.start_signatures[1] = sig1; // a statement signature is no start signature
        CHECK(verdict(c).status == ChainStatus::BadStartSignature && verdict(c).statement == 1);
        c = chain2;
        c.statements[1].data_tape_file += 1; // not the tape file the session was started for
        CHECK(verdict(c).status == ChainStatus::BadStartSignature && verdict(c).statement == 1);
        c = chain2;
        c.statements[1].block_factor += 1;
        CHECK(verdict(c).status == ChainStatus::BadStartSignature && verdict(c).statement == 1);
        c = chain2;
        c.statements[1].encapsulation_hash[0] ^= std::byte{0x01}; // not the session's encapsulation
        CHECK(verdict(c).status == ChainStatus::BadStartSignature && verdict(c).statement == 1);
        // A statement of another tape, or built on another tape start.
        c = chain2;
        c.statements[0].uuid[0] ^= std::byte{0x01};
        CHECK(verdict(c).status == ChainStatus::WrongTape && verdict(c).statement == 0);
        c = chain2;
        c.statements[1].genesis_hash[0] ^= std::byte{0x01};
        CHECK(verdict(c).status == ChainStatus::WrongTape && verdict(c).statement == 1);
        // Generation numbers must increase, even where the link itself is intact.
        c = chain2;
        c.statements[1].generation = 1;
        CHECK(verdict(c).status == ChainStatus::BadOrder && verdict(c).statement == 1);
        // The tape start itself.
        c = chain2;
        c.genesis.key_list_hash[0] ^= std::byte{0x01};
        CHECK(verdict(c).status == ChainStatus::BadGenesis);
    }

    {
        // Skipping a session (security review 2026-12-03): a statement that claims
        // to follow statement 1, signed by the card in a session it started from
        // statement 2. The card linked its signature to statement 2, and the
        // session's start signature says statement 2 as well.
        WriteSession s3 = BeginWriteSession(issuer, genesis, StatementHash(st2), 4, bf);
        Statement forged = st2;
        forged.generation = s3.record.generation;
        forged.prev = StatementHash(st1);
        forged.data_tape_file = 4;
        forged.encapsulation_hash = EncapsulationHash(s3.record);
        const CardSignature sig3 = issuer.EndSession(genesis.uuid, s3.record.generation, StatementBodyHash(forged));
        TapeChain c = chain2;
        c.statements = {st1, forged};
        c.start_signatures = {s1.record.start_signature, s3.record.start_signature};
        c.newest_signature = sig3;
        CHECK(verdict(c).status == ChainStatus::BadStartSignature && verdict(c).statement == 1);
        CHECK(!VerifyStatementSignature(genesis.issuer, genesis.uuid, forged.generation, StatementHash(forged), sig3));
    }

    // ·· finish ·· (one step back: the card still accepts statement 2)
    const CardSignature final_sig = issuer.Finish(genesis.uuid, StatementHash(st2));
    chain2.final_signature = final_sig;
    CHECK(VerifyChain(chain2).status == ChainStatus::Ok);
    {
        TapeChain c = chain;                // the tape as it was after session 1 ...
        c.final_signature = final_sig;      // ... presented as the finished tape
        CHECK(VerifyChain(c).status == ChainStatus::BadFinal);
        c = chain2;
        c.final_signature = sig2; // some other signature of the card
        CHECK(VerifyChain(c).status == ChainStatus::BadFinal);
    }

    // ·· restore ··
    std::puts("-- restore: header from tape, one opening card, frames back to the tar stream");
    if (!read1)
        return;
    cards[1].Login(kClientPin);
    UnwrapResult opened = UnwrapTapeKey(cards[1], read1->genesis.keys);
    cards[1].Logout();
    CHECK(opened.status == UnwrapStatus::Ok);
    if (!opened.tape_secret)
        return;

    const auto read_file = [&](const DataFile &file, const SessionHeader &header, const Statement &statement,
                               std::size_t tar_size) {
        const SessionReadKeys keys =
            OpenSession(*opened.tape_secret, header.genesis.keys.tape_pub, header.genesis.uuid, header.session);
        std::vector<std::byte> tar;
        MerkleBuilder tree;
        bool ok = true, saw_last = false;
        for (std::size_t k = 0; k < file.blocks.size(); ++k)
        {
            tree.Add(LeafHash(k, file.blocks[k]));
            if (k < file.header_blocks)
                continue;
            std::vector<std::byte> plain(P);
            const bool last = (k + 1 == statement.block_count);
            ok = ok && OpenFrame(keys.data_key.span(), header.genesis.uuid, header.session.generation, k, last,
                                 file.blocks[k], plain);
            saw_last = saw_last || last;
            tar.insert(tar.end(), plain.begin(), plain.end());
        }
        ok = ok && saw_last && tree.Root() == statement.root && file.blocks.size() == statement.block_count;
        ok = ok && tar.size() >= tar_size && all_zero(std::span(tar).subspan(tar_size));
        tar.resize(std::min(tar.size(), tar_size));
        return std::pair{ok, std::move(tar)};
    };
    {
        const auto [ok, tar] = read_file(file1, *read1, st1, tar1.size());
        CHECK(ok && tar == tar1);
    }
    {
        const auto [ok, tar] = read_file(file2, header2, st2, tar2.size());
        CHECK(ok && tar == tar2);
    }

    // What damage on tape looks like to the reader.
    std::puts("-- damage on tape: caught by the frame and by the root");
    {
        const SessionReadKeys keys = OpenSession(*opened.tape_secret, genesis.keys.tape_pub, genesis.uuid, s1.record);
        std::vector<std::byte> plain(P);
        const std::size_t first = file1.header_blocks;

        // A file cut short: its new last block was not written as the last one.
        CHECK(OpenFrameAny(keys.data_key.span(), genesis.uuid, 1, first + 1, file1.blocks[first + 1], plain) ==
              FrameKind::Data);
        CHECK(OpenFrameAny(keys.data_key.span(), genesis.uuid, 1, first + 2, file1.blocks[first + 2], plain) ==
              FrameKind::LastData);
        // Two blocks swapped: each fails at its new place.
        CHECK(!OpenFrame(keys.data_key.span(), genesis.uuid, 1, first, false, file1.blocks[first + 1], plain));
        // A frame of session 2 spliced into session 1's file.
        CHECK(!OpenFrame(keys.data_key.span(), genesis.uuid, 1, first, false, file2.blocks[file2.header_blocks],
                         plain));

        // A changed header block changes the root even though no frame notices.
        DataFile bent = file1;
        bent.blocks[0].back() ^= std::byte{0x01}; // inside the zero padding
        MerkleBuilder tree;
        for (std::size_t k = 0; k < bent.blocks.size(); ++k)
            tree.Add(LeafHash(k, bent.blocks[k]));
        CHECK(tree.Root() != st1.root);
    }
}

int main()
{
    tapir::security::testing::RequireCardSim("test_tape_format");
    std::puts("== encrypted data-file format ==");
    test_uuid_text();
    test_frames();
    test_hash_tree();
    test_rfc6962();
    test_statement_bytes();
    test_worker_pool();
    test_tape();
    std::printf("\n%d passed, %d failed\n", g_pass, g_fail);
    return g_fail == 0 ? 0 : 1;
}
