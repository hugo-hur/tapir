// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (C) 2026 Hugo Hurskainen

#include "crypto.hpp"

#include <openssl/bn.h>
#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/ec.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/obj_mac.h>
#include <openssl/param_build.h>
#include <openssl/params.h>
#include <openssl/rand.h>

#include <algorithm>
#include <climits>
#include <memory>
#include <new>

namespace tapir::security
{
    namespace
    {
        // ── casts at the OpenSSL boundary (the only reinterpret_casts in this file) ──
        inline unsigned char *U8(std::byte *p) noexcept { return reinterpret_cast<unsigned char *>(p); }
        inline const unsigned char *U8(const std::byte *p) noexcept { return reinterpret_cast<const unsigned char *>(p); }

        // ── owning OpenSSL handles ───────────────────────────────────────────────────
        struct PkeyDeleter
        {
            void operator()(EVP_PKEY *p) const noexcept { EVP_PKEY_free(p); }
        };
        struct PkeyCtxDeleter
        {
            void operator()(EVP_PKEY_CTX *p) const noexcept { EVP_PKEY_CTX_free(p); }
        };
        struct CipherCtxDeleter
        {
            void operator()(EVP_CIPHER_CTX *p) const noexcept { EVP_CIPHER_CTX_free(p); }
        };
        struct MdCtxDeleter
        {
            void operator()(EVP_MD_CTX *p) const noexcept { EVP_MD_CTX_free(p); }
        };
        struct ParamBldDeleter
        {
            void operator()(OSSL_PARAM_BLD *p) const noexcept { OSSL_PARAM_BLD_free(p); }
        };
        struct ParamDeleter
        {
            void operator()(OSSL_PARAM *p) const noexcept { OSSL_PARAM_free(p); }
        };
        struct BnDeleter
        {
            void operator()(BIGNUM *p) const noexcept { BN_clear_free(p); }
        };
        struct BnCtxDeleter
        {
            void operator()(BN_CTX *p) const noexcept { BN_CTX_free(p); }
        };
        struct EcGroupDeleter
        {
            void operator()(EC_GROUP *p) const noexcept { EC_GROUP_free(p); }
        };
        struct EcPointDeleter
        {
            void operator()(EC_POINT *p) const noexcept { EC_POINT_clear_free(p); }
        };
        using PkeyPtr = std::unique_ptr<EVP_PKEY, PkeyDeleter>;
        using PkeyCtxPtr = std::unique_ptr<EVP_PKEY_CTX, PkeyCtxDeleter>;
        using CipherCtxPtr = std::unique_ptr<EVP_CIPHER_CTX, CipherCtxDeleter>;
        using MdCtxPtr = std::unique_ptr<EVP_MD_CTX, MdCtxDeleter>;
        using ParamBldPtr = std::unique_ptr<OSSL_PARAM_BLD, ParamBldDeleter>;
        using ParamPtr = std::unique_ptr<OSSL_PARAM, ParamDeleter>;
        using BnPtr = std::unique_ptr<BIGNUM, BnDeleter>;
        using BnCtxPtr = std::unique_ptr<BN_CTX, BnCtxDeleter>;
        using EcGroupPtr = std::unique_ptr<EC_GROUP, EcGroupDeleter>;
        using EcPointPtr = std::unique_ptr<EC_POINT, EcPointDeleter>;

        inline constexpr char kMlKemName[] = "ML-KEM-1024";
        inline constexpr char kSlhDsaName[] = "SLH-DSA-SHA2-256s";
        inline constexpr char kP521Group[] = "P-521";
        // The Label of id-MLKEM1024-ECDH-P521-SHA3-256 in draft-ietf-lamps-pq-composite-kem-23.
        inline constexpr std::string_view kCompositeLabel = "MLKEM1024-P521";

        // Throw with OpenSSL's own explanation attached, and leave its error queue empty.
        [[noreturn]] void Fail(const char *what)
        {
            const unsigned long e = ERR_get_error();
            ERR_clear_error();
            std::string msg(what);
            if (e != 0)
            {
                char buf[256];
                ERR_error_string_n(e, buf, sizeof buf);
                msg += ": ";
                msg += buf;
            }
            throw CryptoError(msg);
        }

        inline void Require(bool ok, const char *what)
        {
            if (!ok)
                Fail(what);
        }

        // Start OpenSSL's secure heap once. If the system refuses (no mlock rights),
        // OpenSSL falls back to the ordinary heap; buffers are still wiped on free.
        void EnsureSecureHeap() noexcept
        {
            static const int started = []
            {
                return CRYPTO_secure_malloc_initialized() ? 1 : CRYPTO_secure_malloc_init(std::size_t{1} << 18, 32);
            }();
            (void)started;
        }

        // ── key import helpers ───────────────────────────────────────────────────────

        PkeyPtr FromParams(const char *alg, int selection, OSSL_PARAM *params, const char *what)
        {
            PkeyCtxPtr ctx(EVP_PKEY_CTX_new_from_name(nullptr, alg, nullptr));
            Require(ctx != nullptr, what);
            Require(EVP_PKEY_fromdata_init(ctx.get()) == 1, what);
            EVP_PKEY *raw = nullptr;
            Require(EVP_PKEY_fromdata(ctx.get(), &raw, selection, params) == 1 && raw != nullptr, what);
            return PkeyPtr(raw);
        }

        // An octet-string parameter that points at caller-owned bytes (OpenSSL only reads them).
        OSSL_PARAM OctetParam(const char *name, std::span<const std::byte> bytes)
        {
            return OSSL_PARAM_construct_octet_string(name, const_cast<std::byte *>(bytes.data()), bytes.size());
        }

        PkeyPtr P521Secret(std::span<const std::byte, kP521SecretSize> secret)
        {
            BnPtr d(BN_secure_new());
            Require(d != nullptr && BN_bin2bn(U8(secret.data()), static_cast<int>(secret.size()), d.get()) != nullptr,
                    "P-521 secret key import failed");
            ParamBldPtr bld(OSSL_PARAM_BLD_new());
            Require(bld != nullptr &&
                        OSSL_PARAM_BLD_push_utf8_string(bld.get(), OSSL_PKEY_PARAM_GROUP_NAME, kP521Group, 0) == 1 &&
                        OSSL_PARAM_BLD_push_BN(bld.get(), OSSL_PKEY_PARAM_PRIV_KEY, d.get()) == 1,
                    "P-521 secret key import failed");
            ParamPtr params(OSSL_PARAM_BLD_to_param(bld.get()));
            Require(params != nullptr, "P-521 secret key import failed");
            return FromParams("EC", EVP_PKEY_KEYPAIR, params.get(), "P-521 secret key import failed");
        }

        PkeyPtr P521Peer(std::span<const std::byte, kP521PublicSize> pub)
        {
            char group[] = "P-521";
            OSSL_PARAM params[] = {OSSL_PARAM_construct_utf8_string(OSSL_PKEY_PARAM_GROUP_NAME, group, 0),
                                   OctetParam(OSSL_PKEY_PARAM_PUB_KEY, pub), OSSL_PARAM_construct_end()};
            return FromParams("EC", EVP_PKEY_PUBLIC_KEY, params, "P-521 public key is not a valid point");
        }

        PkeyPtr MlKemSecret(std::span<const std::byte, kMlKemSeedSize> seed)
        {
            OSSL_PARAM params[] = {OctetParam(OSSL_PKEY_PARAM_ML_KEM_SEED, seed), OSSL_PARAM_construct_end()};
            return FromParams(kMlKemName, EVP_PKEY_KEYPAIR, params, "ML-KEM seed import failed");
        }

        PkeyPtr MlKemPeer(std::span<const std::byte, kMlKemPublicSize> pub)
        {
            OSSL_PARAM params[] = {OctetParam(OSSL_PKEY_PARAM_PUB_KEY, pub), OSSL_PARAM_construct_end()};
            return FromParams(kMlKemName, EVP_PKEY_PUBLIC_KEY, params, "ML-KEM public key import failed");
        }

        // Read a fixed-size octet-string parameter (a public or private key) out of a key.
        void ExportOctets(EVP_PKEY *key, const char *name, std::span<std::byte> out, const char *what)
        {
            std::size_t len = 0;
            Require(EVP_PKEY_get_octet_string_param(key, name, U8(out.data()), out.size(), &len) == 1 &&
                        len == out.size(),
                    what);
        }

        // Run a key agreement and require exactly out.size() bytes of shared secret.
        void Derive(EVP_PKEY *mine, EVP_PKEY *peer, std::span<std::byte> out, const char *what)
        {
            PkeyCtxPtr ctx(EVP_PKEY_CTX_new_from_pkey(nullptr, mine, nullptr));
            Require(ctx != nullptr && EVP_PKEY_derive_init(ctx.get()) == 1, what);
            // The final 1 makes OpenSSL validate the peer's public key first.
            Require(EVP_PKEY_derive_set_peer_ex(ctx.get(), peer, 1) == 1, what);
            std::size_t len = out.size();
            Require(EVP_PKEY_derive(ctx.get(), U8(out.data()), &len) == 1 && len == out.size(), what);
        }
    } // namespace

    // ── secure memory ────────────────────────────────────────────────────────────

    std::byte *detail::SecureAlloc(std::size_t n)
    {
        EnsureSecureHeap();
        auto *p = static_cast<std::byte *>(OPENSSL_secure_zalloc(n));
        if (p == nullptr)
            throw std::bad_alloc();
        return p;
    }

    void detail::SecureFree(std::byte *p, std::size_t n) noexcept
    {
        if (p != nullptr)
            OPENSSL_secure_clear_free(p, n);
    }

    void SecureWipe(std::span<std::byte> buf) noexcept
    {
        if (!buf.empty())
            OPENSSL_cleanse(buf.data(), buf.size());
    }

    bool ConstantTimeEqual(std::span<const std::byte> a, std::span<const std::byte> b) noexcept
    {
        if (a.size() != b.size())
            return false;
        return a.empty() || CRYPTO_memcmp(a.data(), b.data(), a.size()) == 0;
    }

    // ── randomness, hashing, HMAC ────────────────────────────────────────────────

    void RandomBytes(std::span<std::byte> out)
    {
        Require(out.size() <= static_cast<std::size_t>(INT_MAX), "RandomBytes: request too large");
        if (out.empty())
            return;
        Require(RAND_bytes(U8(out.data()), static_cast<int>(out.size())) == 1, "the random generator failed");
    }

    std::array<std::byte, kHashSize> Sha256Of(std::span<const std::byte> data)
    {
        std::array<std::byte, kHashSize> out;
        unsigned int len = 0;
        // EVP_Digest accepts a null pointer only together with a zero length.
        const std::byte none{};
        Require(EVP_Digest(data.empty() ? &none : data.data(), data.size(), U8(out.data()), &len, EVP_sha256(),
                           nullptr) == 1 &&
                    len == out.size(),
                "SHA-256 failed");
        return out;
    }

    std::array<std::byte, kHashSize> Sha256OfParts(std::initializer_list<std::span<const std::byte>> parts)
    {
        MdCtxPtr md(EVP_MD_CTX_new());
        Require(md && EVP_DigestInit_ex(md.get(), EVP_sha256(), nullptr) == 1, "SHA-256 init failed");
        for (const std::span<const std::byte> part : parts)
            if (!part.empty())
                Require(EVP_DigestUpdate(md.get(), part.data(), part.size()) == 1, "SHA-256 update failed");
        std::array<std::byte, kHashSize> out;
        unsigned int len = 0;
        Require(EVP_DigestFinal_ex(md.get(), U8(out.data()), &len) == 1 && len == out.size(), "SHA-256 failed");
        return out;
    }

    void HmacSha256(std::span<const std::byte> key, std::span<const std::byte> msg,
                    std::span<std::byte, kHashSize> out)
    {
        const std::byte none{};
        std::size_t len = 0;
        Require(EVP_Q_mac(nullptr, "HMAC", nullptr, "SHA256", nullptr, key.empty() ? &none : key.data(), key.size(),
                          U8(msg.empty() ? &none : msg.data()), msg.size(), U8(out.data()), out.size(),
                          &len) != nullptr &&
                    len == out.size(),
                "HMAC-SHA-256 failed");
    }

    std::array<std::byte, kHashSize> HmacSha256(std::span<const std::byte> key, std::span<const std::byte> msg)
    {
        std::array<std::byte, kHashSize> out;
        HmacSha256(key, msg, std::span<std::byte, kHashSize>(out));
        return out;
    }

    SecureBytes<kKeySize> DeriveKey(std::span<const std::byte> parent, std::string_view label,
                                    std::span<const std::byte> context)
    {
        // label ‖ context is public, so an ordinary buffer is fine.
        std::vector<std::byte> msg;
        msg.reserve(label.size() + context.size());
        const auto label_bytes = AsBytes(label);
        msg.insert(msg.end(), label_bytes.begin(), label_bytes.end());
        msg.insert(msg.end(), context.begin(), context.end());

        SecureBytes<kKeySize> out;
        HmacSha256(parent, msg, out.span());
        return out;
    }

    // ── AES-256-GCM ──────────────────────────────────────────────────────────────

    void AesGcmSeal(std::span<const std::byte, kKeySize> key, std::span<const std::byte, kGcmNonceSize> nonce,
                    std::span<const std::byte> aad, std::span<const std::byte> plaintext, std::span<std::byte> out)
    {
        Require(out.size() == plaintext.size() + kGcmTagSize, "AesGcmSeal: output must be plaintext size + 16");
        Require(plaintext.size() <= static_cast<std::size_t>(INT_MAX) && aad.size() <= static_cast<std::size_t>(INT_MAX),
                "AesGcmSeal: input too large for one frame");

        CipherCtxPtr ctx(EVP_CIPHER_CTX_new());
        Require(ctx != nullptr && EVP_EncryptInit_ex2(ctx.get(), EVP_aes_256_gcm(), U8(key.data()), U8(nonce.data()),
                                                      nullptr) == 1,
                "AES-256-GCM setup failed");
        int len = 0;
        if (!aad.empty())
            Require(EVP_EncryptUpdate(ctx.get(), nullptr, &len, U8(aad.data()), static_cast<int>(aad.size())) == 1,
                    "AES-256-GCM encryption failed");
        if (!plaintext.empty())
            Require(EVP_EncryptUpdate(ctx.get(), U8(out.data()), &len, U8(plaintext.data()),
                                      static_cast<int>(plaintext.size())) == 1 &&
                        static_cast<std::size_t>(len) == plaintext.size(),
                    "AES-256-GCM encryption failed");
        int tail = 0;
        Require(EVP_EncryptFinal_ex(ctx.get(), U8(out.data() + plaintext.size()), &tail) == 1 && tail == 0,
                "AES-256-GCM encryption failed");
        Require(EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_AEAD_GET_TAG, static_cast<int>(kGcmTagSize),
                                    out.data() + plaintext.size()) == 1,
                "AES-256-GCM encryption failed");
    }

    bool AesGcmOpen(std::span<const std::byte, kKeySize> key, std::span<const std::byte, kGcmNonceSize> nonce,
                    std::span<const std::byte> aad, std::span<const std::byte> sealed, std::span<std::byte> out)
    {
        Require(sealed.size() >= kGcmTagSize && out.size() == sealed.size() - kGcmTagSize,
                "AesGcmOpen: output must be sealed size - 16");
        Require(sealed.size() <= static_cast<std::size_t>(INT_MAX) && aad.size() <= static_cast<std::size_t>(INT_MAX),
                "AesGcmOpen: input too large for one frame");
        const std::size_t ct_len = out.size();

        CipherCtxPtr ctx(EVP_CIPHER_CTX_new());
        Require(ctx != nullptr && EVP_DecryptInit_ex2(ctx.get(), EVP_aes_256_gcm(), U8(key.data()), U8(nonce.data()),
                                                      nullptr) == 1,
                "AES-256-GCM setup failed");
        int len = 0;
        if (!aad.empty())
            Require(EVP_DecryptUpdate(ctx.get(), nullptr, &len, U8(aad.data()), static_cast<int>(aad.size())) == 1,
                    "AES-256-GCM decryption failed");
        if (ct_len != 0)
            Require(EVP_DecryptUpdate(ctx.get(), U8(out.data()), &len, U8(sealed.data()), static_cast<int>(ct_len)) ==
                            1 &&
                        static_cast<std::size_t>(len) == ct_len,
                    "AES-256-GCM decryption failed");

        // OpenSSL takes the expected tag through a non-const pointer but only reads it.
        std::array<std::byte, kGcmTagSize> tag;
        std::copy_n(sealed.data() + ct_len, kGcmTagSize, tag.begin());
        Require(EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_AEAD_SET_TAG, static_cast<int>(kGcmTagSize), tag.data()) == 1,
                "AES-256-GCM decryption failed");

        int tail = 0;
        if (EVP_DecryptFinal_ex(ctx.get(), U8(out.data() + ct_len), &tail) != 1)
        {
            // Wrong key, nonce, aad, ciphertext or tag. Never hand back unauthenticated bytes.
            ERR_clear_error();
            SecureWipe(out);
            return false;
        }
        return true;
    }

    // ── P-521 ────────────────────────────────────────────────────────────────────

    P521KeyPair P521Generate()
    {
        PkeyPtr key(EVP_PKEY_Q_keygen(nullptr, nullptr, "EC", kP521Group));
        Require(key != nullptr, "P-521 key generation failed");

        BIGNUM *raw = nullptr;
        Require(EVP_PKEY_get_bn_param(key.get(), OSSL_PKEY_PARAM_PRIV_KEY, &raw) == 1 && raw != nullptr,
                "P-521 secret key export failed");
        const BnPtr d(raw);

        P521KeyPair kp;
        Require(BN_bn2binpad(d.get(), U8(kp.secret.data()), static_cast<int>(kp.secret.size())) ==
                    static_cast<int>(kp.secret.size()),
                "P-521 secret key export failed");
        // For EC keys this parameter is the encoded point; the default encoding is uncompressed.
        ExportOctets(key.get(), OSSL_PKEY_PARAM_PUB_KEY, kp.pub, "P-521 public key export failed");
        return kp;
    }

    std::array<std::byte, kP521PublicSize> P521Public(std::span<const std::byte, kP521SecretSize> secret)
    {
        const char *what = "P-521 public key computation failed";
        const EcGroupPtr group(EC_GROUP_new_by_curve_name(NID_secp521r1));
        const BnCtxPtr bn_ctx(BN_CTX_secure_new());
        const BnPtr d(BN_secure_new());
        Require(group != nullptr && bn_ctx != nullptr && d != nullptr, what);
        Require(BN_bin2bn(U8(secret.data()), static_cast<int>(secret.size()), d.get()) != nullptr, what);
        BN_set_flags(d.get(), BN_FLG_CONSTTIME); // the scalar is secret

        // A valid secret is in [1, order - 1]; anything else has no public point.
        const BIGNUM *order = EC_GROUP_get0_order(group.get());
        Require(order != nullptr && !BN_is_zero(d.get()) && BN_cmp(d.get(), order) < 0,
                "P-521 secret key is out of range");

        const EcPointPtr point(EC_POINT_new(group.get()));
        Require(point != nullptr && EC_POINT_mul(group.get(), point.get(), d.get(), nullptr, nullptr, bn_ctx.get()) == 1,
                what);
        std::array<std::byte, kP521PublicSize> pub;
        Require(EC_POINT_point2oct(group.get(), point.get(), POINT_CONVERSION_UNCOMPRESSED, U8(pub.data()), pub.size(),
                                   bn_ctx.get()) == pub.size(),
                what);
        return pub;
    }

    SecureBytes<kP521SharedSize> P521Shared(std::span<const std::byte, kP521SecretSize> secret,
                                            std::span<const std::byte, kP521PublicSize> peer_pub)
    {
        const PkeyPtr mine = P521Secret(secret);
        const PkeyPtr peer = P521Peer(peer_pub);
        SecureBytes<kP521SharedSize> shared;
        Derive(mine.get(), peer.get(), shared.span(), "P-521 key agreement failed");
        return shared;
    }

    // ── ML-KEM-1024 ──────────────────────────────────────────────────────────────

    std::array<std::byte, kMlKemPublicSize> MlKemPublic(std::span<const std::byte, kMlKemSeedSize> seed)
    {
        const PkeyPtr key = MlKemSecret(seed);
        std::array<std::byte, kMlKemPublicSize> pub;
        ExportOctets(key.get(), OSSL_PKEY_PARAM_PUB_KEY, pub, "ML-KEM public key export failed");
        return pub;
    }

    MlKemKeyPair MlKemGenerate()
    {
        MlKemKeyPair kp;
        RandomBytes(kp.seed.span()); // FIPS 203: the key pair is a function of the 64-byte seed
        kp.pub = MlKemPublic(kp.seed.span());
        return kp;
    }

    MlKemEncapsulation MlKemEncaps(std::span<const std::byte, kMlKemPublicSize> pub)
    {
        const PkeyPtr peer = MlKemPeer(pub);
        PkeyCtxPtr ctx(EVP_PKEY_CTX_new_from_pkey(nullptr, peer.get(), nullptr));
        Require(ctx != nullptr && EVP_PKEY_encapsulate_init(ctx.get(), nullptr) == 1, "ML-KEM encapsulation failed");

        MlKemEncapsulation enc;
        std::size_t ct_len = enc.ciphertext.size();
        std::size_t ss_len = enc.shared.size();
        Require(EVP_PKEY_encapsulate(ctx.get(), U8(enc.ciphertext.data()), &ct_len, U8(enc.shared.data()), &ss_len) ==
                        1 &&
                    ct_len == enc.ciphertext.size() && ss_len == enc.shared.size(),
                "ML-KEM encapsulation failed");
        return enc;
    }

    SecureBytes<kMlKemSharedSize> MlKemDecaps(std::span<const std::byte, kMlKemSeedSize> seed,
                                              std::span<const std::byte, kMlKemCiphertextSize> ciphertext)
    {
        const PkeyPtr key = MlKemSecret(seed);
        PkeyCtxPtr ctx(EVP_PKEY_CTX_new_from_pkey(nullptr, key.get(), nullptr));
        Require(ctx != nullptr && EVP_PKEY_decapsulate_init(ctx.get(), nullptr) == 1, "ML-KEM decapsulation failed");

        SecureBytes<kMlKemSharedSize> shared;
        std::size_t ss_len = shared.size();
        Require(EVP_PKEY_decapsulate(ctx.get(), U8(shared.data()), &ss_len, U8(ciphertext.data()),
                                     ciphertext.size()) == 1 &&
                    ss_len == shared.size(),
                "ML-KEM decapsulation failed");
        return shared;
    }

    // ── hybrid: P-521 + ML-KEM-1024 (IETF composite ML-KEM) ──────────────────────

    HybridPublicKey HybridPublic(const HybridSecretKey &secret)
    {
        return HybridPublicKey{P521Public(secret.p521.span()), MlKemPublic(secret.mlkem_seed.span())};
    }

    HybridKeyPair HybridGenerate()
    {
        P521KeyPair ec = P521Generate();
        MlKemKeyPair kem = MlKemGenerate();
        return HybridKeyPair{HybridSecretKey{std::move(ec.secret), std::move(kem.seed)},
                             HybridPublicKey{ec.pub, kem.pub}};
    }

    SecureBytes<kKeySize> HybridCombine(std::span<const std::byte, kMlKemSharedSize> ss_mlkem,
                                        std::span<const std::byte, kP521SharedSize> ss_p521,
                                        std::span<const std::byte, kP521PublicSize> E,
                                        std::span<const std::byte, kP521PublicSize> recipient_p521_pub)
    {
        // ss = SHA3-256(mlkemSS ‖ tradSS ‖ tradCT ‖ tradPK ‖ Label). The input holds both
        // shared secrets, so it is assembled in secure memory and wiped when freed.
        const auto label = AsBytes(kCompositeLabel);
        const std::size_t len = ss_mlkem.size() + ss_p521.size() + E.size() + recipient_p521_pub.size() + label.size();
        std::byte *const input = detail::SecureAlloc(len);
        std::byte *at = input;
        const auto append = [&at](std::span<const std::byte> part) { at = std::copy(part.begin(), part.end(), at); };
        append(ss_mlkem);
        append(ss_p521);
        append(E);
        append(recipient_p521_pub);
        append(label);

        SecureBytes<kKeySize> ss;
        unsigned int out_len = 0;
        const bool ok = EVP_Digest(input, len, U8(ss.data()), &out_len, EVP_sha3_256(), nullptr) == 1 &&
                        out_len == ss.size();
        detail::SecureFree(input, len);
        Require(ok, "SHA3-256 failed");
        return ss;
    }

    HybridEncapsulation HybridEncaps(const HybridPublicKey &recipient)
    {
        const P521KeyPair eph = P521Generate();
        const auto ss_ec = P521Shared(eph.secret.span(), recipient.p521);
        MlKemEncapsulation kem = MlKemEncaps(recipient.mlkem);

        return HybridEncapsulation{eph.pub, kem.ciphertext,
                                   HybridCombine(kem.shared.span(), ss_ec.span(), eph.pub, recipient.p521)};
    }

    SecureBytes<kKeySize> HybridDecaps(const HybridSecretKey &secret, const HybridPublicKey &pub,
                                       std::span<const std::byte, kP521PublicSize> E,
                                       std::span<const std::byte, kMlKemCiphertextSize> C)
    {
        const auto ss_ec = P521Shared(secret.p521.span(), E);
        const auto ss_pq = MlKemDecaps(secret.mlkem_seed.span(), C);
        return HybridCombine(ss_pq.span(), ss_ec.span(), E, pub.p521);
    }

    // ── SLH-DSA-SHA2-256s ────────────────────────────────────────────────────────

    SlhDsaKeyPair SlhDsaGenerate()
    {
        PkeyPtr key(EVP_PKEY_Q_keygen(nullptr, nullptr, kSlhDsaName));
        Require(key != nullptr, "SLH-DSA key generation failed");
        SlhDsaKeyPair kp;
        ExportOctets(key.get(), OSSL_PKEY_PARAM_PRIV_KEY, kp.secret.span(), "SLH-DSA secret key export failed");
        ExportOctets(key.get(), OSSL_PKEY_PARAM_PUB_KEY, kp.pub, "SLH-DSA public key export failed");
        return kp;
    }

    std::vector<std::byte> SlhDsaSign(std::span<const std::byte, kSlhDsaSecretSize> secret,
                                      std::span<const std::byte> message)
    {
        OSSL_PARAM params[] = {OctetParam(OSSL_PKEY_PARAM_PRIV_KEY, secret), OSSL_PARAM_construct_end()};
        const PkeyPtr key = FromParams(kSlhDsaName, EVP_PKEY_KEYPAIR, params, "SLH-DSA secret key import failed");

        MdCtxPtr md(EVP_MD_CTX_new());
        // No digest name: SLH-DSA hashes the message itself.
        Require(md != nullptr &&
                    EVP_DigestSignInit_ex(md.get(), nullptr, nullptr, nullptr, nullptr, key.get(), nullptr) == 1,
                "SLH-DSA signing failed");
        std::vector<std::byte> sig(kSlhDsaSignatureSize);
        std::size_t len = sig.size();
        const std::byte none{};
        Require(EVP_DigestSign(md.get(), U8(sig.data()), &len, U8(message.empty() ? &none : message.data()),
                               message.size()) == 1 &&
                    len == sig.size(),
                "SLH-DSA signing failed");
        return sig;
    }

    bool SlhDsaVerify(std::span<const std::byte, kSlhDsaPublicSize> pub, std::span<const std::byte> message,
                      std::span<const std::byte> signature)
    {
        if (signature.size() != kSlhDsaSignatureSize)
            return false;
        OSSL_PARAM params[] = {OctetParam(OSSL_PKEY_PARAM_PUB_KEY, pub), OSSL_PARAM_construct_end()};
        const PkeyPtr key = FromParams(kSlhDsaName, EVP_PKEY_PUBLIC_KEY, params, "SLH-DSA public key import failed");

        MdCtxPtr md(EVP_MD_CTX_new());
        Require(md != nullptr &&
                    EVP_DigestVerifyInit_ex(md.get(), nullptr, nullptr, nullptr, nullptr, key.get(), nullptr) == 1,
                "SLH-DSA verification setup failed");
        const std::byte none{};
        const int rc = EVP_DigestVerify(md.get(), U8(signature.data()), signature.size(),
                                        U8(message.empty() ? &none : message.data()), message.size());
        if (rc != 1)
            ERR_clear_error(); // a wrong signature is an answer, not an error
        return rc == 1;
    }

} // namespace tapir::security
