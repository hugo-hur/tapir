// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (C) 2026 Hugo Hurskainen

// test_tape_format.cpp — the encrypted data-file format (tape_format.hpp):
// frames, the hash tree, header blocks, statements and the chain of a tape.
// Builds a small tape in memory with the software cards, verifies it the public
// way, restores it with an opening card, and checks that damage and tampering
// are caught at the right place. No tape and no card reader needed.
// Run via: make check

#include "card.hpp"
#include "crypto.hpp"
#include "tape_format.hpp"
#include "tape_keys.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <optional>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

using namespace tapir::security;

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
    std::puts("-- statement: fixed binary form, every field counts");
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

    const auto bytes = StatementBytes(s);
    const std::string_view label = "tapir/v2/session";
    CHECK(bytes.size() == label.size() + 1 + 16 + 8 + 4 + 4 + 8 + 5 * 32 + 8 + 32);
    CHECK(bytes[label.size()] == std::byte{0} && bytes[label.size() + 1] == std::byte{0x11});
    CHECK(StatementHash(s) == Sha256Of(bytes));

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

static void test_tape()
{
    // The client's cards, the provider's issuer card.
    std::vector<SoftOpeningCard> cards;
    cards.reserve(2);
    cards.emplace_back(kClientPin, 8);
    cards.emplace_back(kClientPin, 8);
    const std::vector<OpeningKey> key_list{cards[0].PublicKey(), cards[1].PublicKey()};
    SoftIssuerCard issuer(kAdminPin, 16);
    issuer.Login(kAdminPin);
    issuer.GenerateKeys();
    issuer.LoadKeyList(key_list);
    issuer.Logout();

    constexpr std::uint32_t bf = 20;
    const std::size_t B = BlockBytes(bf), P = FramePlainBytes(bf);

    // ·· tape start, session 1 ··
    std::puts("-- header blocks: written, read back, verified");
    const TapeGenesis genesis = StartTape(issuer);
    WriteSession s1 = BeginWriteSession(issuer, genesis.uuid, genesis.keys.tape_pub, GenesisHash(genesis));
    const SessionHeader header1 = MakeHeader(genesis, s1, 1, bf);
    CHECK(VerifyHeader(header1) == HeaderStatus::Ok);
    // The signed fields: uuid, generation, tape file, blocking factor and two hashes; the label is added once.
    CHECK(HeaderMessage(genesis.uuid, 1, 1, bf, EncapsulationHash(s1.record), GenesisHash(genesis)).size() ==
          16 + 8 + 4 + 4 + 32 + 32);

    const std::vector<std::byte> tar1 = pattern(2 * P + 1234, 3); // two full frames and a partial one
    const DataFile file1 = write_data_file(header1, s1, tar1);
    CHECK(file1.header_blocks >= 1 && file1.blocks.size() == file1.header_blocks + 3);
    CHECK(std::all_of(file1.blocks.begin(), file1.blocks.end(), [&](const auto &b) { return b.size() == B; }));
    std::printf("   header: %zu blocks of %zu bytes\n", file1.header_blocks, B);

    // The header in a large block: usually one block is enough.
    {
        SessionHeader big = header1;
        big.block_factor = 2048; // 1 MiB blocks (encoding only: the signature is for factor 20)
        const auto encoded = EncodeHeader(big);
        CHECK(encoded.size() == BlockBytes(2048));
        CHECK(all_zero(std::span(encoded).subspan(*HeaderLength(encoded))));
        CHECK(VerifyHeader(big) == HeaderStatus::BadSignature);
    }
    CHECK_THROWS(MakeHeader(genesis, s1, 1, 0));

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
        CHECK(read1->session.signer_pub == s1.record.signer_pub);
        CHECK(read1->session.certificate == s1.record.certificate);
        CHECK(read1->session.C == s1.record.C && read1->session.E == s1.record.E);
        CHECK(read1->data_tape_file == 1 && read1->block_factor == bf);
        CHECK(read1->signature == header1.signature);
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

    // Each signature in the header protects its own part.
    std::puts("-- header blocks: tampering and damage");
    {
        SessionHeader h = header1;
        h.data_tape_file = 3;
        CHECK(VerifyHeader(h) == HeaderStatus::BadSignature);
        h = header1;
        h.block_factor = 40;
        CHECK(VerifyHeader(h) == HeaderStatus::BadSignature);
        h = header1;
        std::copy(genesis.keys.wraps[0].E.begin(), genesis.keys.wraps[0].E.end(),
                  h.session.E.begin()); // another valid point: the session would derive other keys
        CHECK(VerifyHeader(h) == HeaderStatus::BadSignature);
        h = header1;
        h.session.C[5] ^= std::byte{0x01};
        CHECK(VerifyHeader(h) == HeaderStatus::BadSignature);
        h = header1;
        h.session.prev[0] ^= std::byte{0x01};
        CHECK(VerifyHeader(h) == HeaderStatus::BadSessionCertificate);
        h = header1;
        h.session.generation = 2;
        CHECK(VerifyHeader(h) == HeaderStatus::BadSessionCertificate);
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
    const std::vector<std::byte> sig1 = SignStatement(s1, StatementHash(st1));

    TapeChain chain; // as the manifest after session 1 would hold it
    chain.genesis = genesis;
    CHECK(VerifyChain(chain).status == ChainStatus::Ok); // a freshly started tape
    chain.statements = {st1};
    CHECK(VerifyChain(chain).status == ChainStatus::MissingSession);
    chain.newest = s1.record;
    chain.newest_signature = sig1;
    CHECK(VerifyChain(chain).status == ChainStatus::Ok);

    // Session 2 continues from statement 1.
    WriteSession s2 = BeginWriteSession(issuer, genesis.uuid, genesis.keys.tape_pub, StatementHash(st1));
    const SessionHeader header2 = MakeHeader(genesis, s2, 3, bf);
    const std::vector<std::byte> tar2 = pattern(P, 4); // exactly one full frame
    const DataFile file2 = write_data_file(header2, s2, tar2);
    CHECK(file2.blocks.size() == file2.header_blocks + 1);
    const Statement st2 = make_statement(genesis, s2, header2, file2, 1796299200);
    const std::vector<std::byte> sig2 = SignStatement(s2, StatementHash(st2));

    TapeChain chain2 = chain; // the manifest after session 2
    chain2.statements = {st1, st2};
    chain2.newest = s2.record;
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
        // The newest session cut off: the old manifest's signature material no longer matches.
        c = chain2;
        c.newest = s1.record;
        c.newest_signature = sig1;
        CHECK(verdict(c).status == ChainStatus::SessionMismatch && verdict(c).statement == 1);
        c = chain2;
        c.newest_signature = sig1;
        CHECK(verdict(c).status == ChainStatus::BadStatementSignature);
        c = chain2;
        c.newest.reset();
        CHECK(verdict(c).status == ChainStatus::MissingSession);
        // The statement names another encapsulation than the session used.
        c = chain2;
        c.newest->C[0] ^= std::byte{0x01};
        CHECK(verdict(c).status == ChainStatus::SessionMismatch);
        // A session key the card never certified.
        c = chain2;
        c.newest->signer_pub[0] ^= std::byte{0x01};
        CHECK(verdict(c).status == ChainStatus::BadSessionCertificate);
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

    // ·· finish ··
    const CardSignature final_sig = issuer.Finish(genesis.uuid, StatementHash(st2));
    chain2.final_signature = final_sig;
    CHECK(VerifyChain(chain2).status == ChainStatus::Ok);
    {
        TapeChain c = chain;                // the tape as it was after session 1 ...
        c.final_signature = final_sig;      // ... presented as the finished tape
        CHECK(VerifyChain(c).status == ChainStatus::BadFinal);
        c = chain2;
        c.final_signature = s2.record.certificate; // some other signature of the card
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
    std::puts("== encrypted data-file format ==");
    test_uuid_text();
    test_frames();
    test_hash_tree();
    test_statement_bytes();
    test_tape();
    std::printf("\n%d passed, %d failed\n", g_pass, g_fail);
    return g_fail == 0 ? 0 : 1;
}
