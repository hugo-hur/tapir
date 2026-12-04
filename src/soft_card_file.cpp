// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (C) 2026 Hugo Hurskainen

#include "soft_card_file.hpp"

#include "json_codec.hpp"
#include "raii.hpp"

#include <fcntl.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <unistd.h>

#include <algorithm>
#include <cerrno>
#include <cstring>
#include <fstream>
#include <iterator>
#include <utility>

namespace tapir::security
{
    using namespace detail; // the shared JSON helpers (json_codec.hpp)

    namespace
    {
        constexpr std::string_view kSoftPrefix = "soft:";
        constexpr int kStateVersion = 2; // 2: a tape also records its open session and newest statement
        constexpr const char *kWarning =
            "DEVELOPMENT ONLY: this file is a software stand-in for a smart card and holds its secret keys in plain text";

        [[noreturn]] void Malformed(const char *what)
        {
            throw std::runtime_error(std::string("software card file: ") + what);
        }

        json KeyJson(const OpeningKey &key)
        {
            return {{"suite", key.suite}, {"mlkem", ToBase64(key.mlkem)}, {"trad", ToBase64(key.trad)}};
        }

        // ── files ────────────────────────────────────────────────────────────────────

        std::string ReadWholeFile(const std::string &path)
        {
            std::ifstream in(path, std::ios::binary);
            if (!in)
                throw CardOpenError("cannot read card file " + path + ": " + std::strerror(errno));
            return std::string((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
        }

        bool WriteAll(int fd, std::string_view data)
        {
            while (!data.empty())
            {
                const ssize_t n = ::write(fd, data.data(), data.size());
                if (n < 0)
                {
                    if (errno == EINTR)
                        continue;
                    return false;
                }
                data.remove_prefix(static_cast<std::size_t>(n));
            }
            return true;
        }

        // Replace `path` with `content` so that after a crash the file is either
        // the old state or the new one, never a mixture, and the new state is on
        // disk before this returns.
        void WriteDurably(const std::string &path, std::string_view content)
        {
            const std::string tmp = path + ".tmp";
            {
                Fd fd(::open(tmp.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600));
                if (!fd.valid() || !WriteAll(fd.get(), content) || ::fsync(fd.get()) != 0)
                    throw CardError(CardStatus::InvalidArgument,
                                    "software card: cannot save " + path + ": " + std::strerror(errno));
            }
            if (::rename(tmp.c_str(), path.c_str()) != 0)
                throw CardError(CardStatus::InvalidArgument,
                                "software card: cannot save " + path + ": " + std::strerror(errno));
            // The rename itself must survive a crash too.
            const std::size_t slash = path.find_last_of('/');
            const std::string dir = slash == std::string::npos ? "." : (slash == 0 ? "/" : path.substr(0, slash));
            Fd dfd(::open(dir.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC));
            if (dfd.valid())
                ::fsync(dfd.get());
        }

        // One program at a time, as one reader holds a card. The lock lives on a
        // side file, because saving replaces the card file itself.
        Fd LockCard(const std::string &path)
        {
            // Not for a card that is not there: that would leave a stray lock file behind.
            if (::access(path.c_str(), R_OK) != 0)
                throw CardOpenError("cannot read card file " + path + ": " + std::strerror(errno));
            const std::string lock_path = path + ".lock";
            Fd fd(::open(lock_path.c_str(), O_RDWR | O_CREAT | O_CLOEXEC, 0600));
            if (!fd.valid())
                throw CardOpenError("cannot lock card file " + path + ": " + std::strerror(errno));
            if (::flock(fd.get(), LOCK_EX | LOCK_NB) != 0)
                throw CardOpenError("card file " + path + " is in use by another program");
            return fd;
        }

        std::string PathOf(std::string_view spec)
        {
            if (!IsSoftCardSpec(spec) || spec.size() == kSoftPrefix.size())
                throw CardOpenError("unknown kind of card '" + std::string(spec) +
                                    "' (this build knows only soft:<path>)");
            return std::string(spec.substr(kSoftPrefix.size()));
        }

        // ── the opening card as a file ───────────────────────────────────────────────────
        //
        // Each command runs on the in-memory card and the new state is saved
        // before the result leaves this object. A refused command is saved as
        // well: a wrong PIN has used up a try.

        class FileOpeningCard final : public OpeningCard
        {
        public:
            FileOpeningCard(std::string path, Fd lock, SoftOpeningCard card)
                : path_(std::move(path)), lock_(std::move(lock)), card_(std::move(card))
            {
            }

            OpeningKey PublicKey() override { return card_.PublicKey(); }
            std::uint32_t UnwrapsRemaining() override { return card_.UnwrapsRemaining(); }
            void Login(std::string_view pin) override
            {
                Saved([&] {
                    card_.Login(pin);
                    return 0;
                });
            }
            void Logout() override { card_.Logout(); }
            SecureBytes<kP384SharedSize> P384Agree(std::span<const std::byte, kP384PublicSize> point) override
            {
                return card_.P384Agree(point); // changes nothing on the card
            }
            SecureBytes<kMlKemSharedSize>
            MlKemDecaps(std::span<const std::byte, kMlKemCiphertextSize> ciphertext) override
            {
                return Saved([&] { return card_.MlKemDecaps(ciphertext); });
            }

        private:
            template <typename F>
            auto Saved(F &&command) -> decltype(command())
            {
                try
                {
                    auto result = command();
                    WriteDurably(path_, card_.ExportState());
                    return result;
                }
                catch (const CardError &)
                {
                    WriteDurably(path_, card_.ExportState());
                    throw;
                }
            }

            std::string path_;
            Fd lock_;
            SoftOpeningCard card_;
        };

        // Create the file exclusively, so an existing card is never replaced.
        void CreateExclusive(const std::string &path, const std::string &state)
        {
            Fd fd(::open(path.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600));
            if (!fd.valid())
                throw CardOpenError("cannot create card file " + path + ": " + std::strerror(errno));
            if (!WriteAll(fd.get(), state) || ::fsync(fd.get()) != 0)
                throw CardOpenError("cannot write card file " + path + ": " + std::strerror(errno));
        }

        std::string KindOf(const std::string &state)
        {
            const json root = json::parse(state.begin(), state.end(), nullptr, /*allow_exceptions=*/false);
            if (root.is_discarded() || !root.is_object() || !root.contains("tapir_soft_card"))
                return {};
            const auto kind = root.find("kind");
            return kind != root.end() && kind->is_string() ? kind->get<std::string>() : std::string();
        }
    } // namespace

    // ── state of the software cards as JSON ──────────────────────────────────────

    std::string SoftOpeningCard::ExportState() const
    {
        return json{
            {"tapir_soft_card", kStateVersion},
            {"kind", "opening"},
            {"warning", kWarning},
            {"pin_sha256", ToHex(pin_.pin_hash())},
            {"pin_tries", pin_.tries_left()},
            {"unwraps_left", unwraps_left_},
            {"p384_secret", ToBase64(keys_.secret.p384.span())},
            {"mlkem_seed", ToBase64(keys_.secret.mlkem_seed.span())},
        }.dump(1);
    }

    SoftOpeningCard SoftOpeningCard::ImportState(std::string_view state)
    {
        const json root = json::parse(state.begin(), state.end(), nullptr, /*allow_exceptions=*/false);
        if (root.is_discarded())
            Malformed("not JSON");
        bool ok = true;
        const Fields f(&root, ok);
        if (f.Uint<std::uint32_t>("tapir_soft_card") != static_cast<std::uint32_t>(kStateVersion) ||
            f.String("kind") != "opening")
            Malformed("not an opening card");

        Hash pin_hash{};
        f.Hex("pin_sha256", pin_hash);
        SoftOpeningCard card("restored", f.Uint<std::uint32_t>("unwraps_left")); // its fresh key pair is replaced below
        card.pin_ = CardPin::Restore(pin_hash, f.Uint<std::uint8_t>("pin_tries"));
        f.Base64("p384_secret", card.keys_.secret.p384.span());
        f.Base64("mlkem_seed", card.keys_.secret.mlkem_seed.span());
        if (!ok)
            Malformed("a field is missing or malformed");
        try
        {
            card.keys_.pub = HybridPublic(card.keys_.secret);
        }
        catch (const CryptoError &)
        {
            Malformed("the stored private key is not valid");
        }
        return card;
    }

    // ── opening and creating ─────────────────────────────────────────────────────

    bool IsSoftCardSpec(std::string_view spec) noexcept { return spec.starts_with(kSoftPrefix); }

    std::unique_ptr<IssuerCard> OpenIssuerCard(std::string_view spec)
    {
        // There is no software issuer card: tapir never signs with LMS itself, and
        // the tests run the issuer applet in a card simulator. A real card will be
        // reached through a PC/SC reader, which this build cannot do yet.
        if (IsSoftCardSpec(spec))
            throw CardOpenError("'" + std::string(spec) +
                                "': there are no software issuer cards; the issuer card is the applet on a "
                                "smart card, and this build cannot reach a card reader yet");
        throw CardOpenError("unknown kind of card '" + std::string(spec) +
                            "' (this build has no issuer card it can reach yet)");
    }

    std::unique_ptr<OpeningCard> OpenOpeningCard(std::string_view spec)
    {
        const std::string path = PathOf(spec);
        Fd lock = LockCard(path);
        const std::string state = ReadWholeFile(path);
        if (KindOf(state) != "opening")
            throw CardOpenError(path + " is not an opening card file");
        try
        {
            return std::make_unique<FileOpeningCard>(path, std::move(lock), SoftOpeningCard::ImportState(state));
        }
        catch (const std::runtime_error &e)
        {
            throw CardOpenError(path + ": " + e.what());
        }
    }

    void CreateSoftOpeningCard(const std::string &path, std::string_view pin, std::uint32_t unwrap_limit)
    {
        if (pin.empty())
            throw CardOpenError("a card PIN must not be empty");
        const SoftOpeningCard card(pin, unwrap_limit);
        CreateExclusive(path, card.ExportState());
    }

} // namespace tapir::security
