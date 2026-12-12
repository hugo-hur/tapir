// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (C) 2026 Hugo Hurskainen

// test_sim_card.hpp — the issuer card for the tests: tapir's real issuer applet,
// running in the jCardSim card simulator (card/sim/SimHost.java), one Java
// process per card. The card exists only while its object lives; nothing of it
// is written to a file.
//
// `make check` builds the applet and the host when configure found Java,
// jCardSim and JavacardPQC (--with-jcardsim, --with-javacard-pqc), and passes
// TAPIR_JAVA and TAPIR_SIM_CLASSPATH to the tests. Without them a test that
// needs an issuer card skips (exit 77): see RequireCardSim().

#ifndef TAPIR_TEST_SIM_CARD_HPP
#define TAPIR_TEST_SIM_CARD_HPP

#include "card_apdu.hpp"

#include <cerrno>
#include <csignal>
#include <fcntl.h>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <memory>
#include <stdexcept>
#include <string>
#include <string_view>
#include <sys/wait.h>
#include <unistd.h>
#include <vector>

namespace tapir::security::testing
{
    inline bool CardSimAvailable()
    {
        const char *java = std::getenv("TAPIR_JAVA");
        const char *cp = std::getenv("TAPIR_SIM_CLASSPATH");
        return java && *java && cp && *cp;
    }

    // Exits with 77 (skipped) when the simulator is not there.
    inline void RequireCardSim(const char *test)
    {
        if (!CardSimAvailable())
        {
            std::printf("%s: SKIP, no issuer applet in a card simulator "
                        "(configure --with-jcardsim=JAR --with-javacard-pqc=DIR)\n",
                        test);
            std::exit(77);
        }
    }

    // One simulator process; commands and answers as lines of hex on its pipes.
    class SimTransport final : public ApduTransport
    {
    public:
        SimTransport()
        {
            const char *java = std::getenv("TAPIR_JAVA");
            const char *cp = std::getenv("TAPIR_SIM_CLASSPATH");
            if (!java || !cp)
                throw std::runtime_error("card simulator: TAPIR_JAVA and TAPIR_SIM_CLASSPATH are not set");
            int to_child[2];
            int from_child[2];
            // Close-on-exec: another card's simulator must not inherit these ends,
            // or this one would never see its input close.
            if (::pipe2(to_child, O_CLOEXEC) != 0 || ::pipe2(from_child, O_CLOEXEC) != 0)
                throw std::runtime_error("card simulator: pipe failed");
            pid_ = ::fork();
            if (pid_ < 0)
                throw std::runtime_error("card simulator: fork failed");
            if (pid_ == 0)
            {
                ::dup2(to_child[0], 0);
                ::dup2(from_child[1], 1);
                ::close(to_child[0]);
                ::close(to_child[1]);
                ::close(from_child[0]);
                ::close(from_child[1]);
                ::execl(java, java, "-Xshare:auto", "-XX:TieredStopAtLevel=1", "-cp", cp, "SimHost",
                        static_cast<char *>(nullptr));
                std::_Exit(127);
            }
            ::close(to_child[0]);
            ::close(from_child[1]);
            to_ = to_child[1];
            from_ = ::fdopen(from_child[0], "r");
        }

        ~SimTransport() override
        {
            if (to_ >= 0)
                ::close(to_); // the host ends at the end of its input
            if (from_)
                std::fclose(from_);
            if (pid_ > 0)
            {
                int status = 0;
                while (::waitpid(pid_, &status, 0) < 0 && errno == EINTR)
                {
                }
            }
        }

        SimTransport(const SimTransport &) = delete;
        SimTransport &operator=(const SimTransport &) = delete;

        // Installs the applet (role 0 issuer, 1 master). Throws std::invalid_argument
        // if it refuses the parameters.
        void Install(std::string_view pin, std::uint32_t supply, std::uint8_t role = 0)
        {
            const std::uint8_t height = supply <= 32 ? 5 : 10;
            std::vector<std::byte> data{std::byte{height}, std::byte{4}, static_cast<std::byte>(supply >> 8),
                                        static_cast<std::byte>(supply & 0xff),
                                        static_cast<std::byte>(pin.size())};
            for (const char c : pin)
                data.push_back(static_cast<std::byte>(c));
            if (role != 0)
                data.push_back(std::byte{role});
            const std::string answer = Line("install " + Hex(data));
            if (answer != "ok")
                throw std::invalid_argument("card simulator: install refused (" + answer + ")");
        }

        std::vector<std::byte> Transmit(std::span<const std::byte> command) override
        {
            const std::string answer = Line(Hex(command));
            if (answer.rfind("error", 0) == 0 || answer.size() % 2 != 0)
                throw std::runtime_error("card simulator: " + answer);
            std::vector<std::byte> out(answer.size() / 2);
            for (std::size_t i = 0; i < out.size(); ++i)
                out[i] = static_cast<std::byte>(std::stoul(answer.substr(2 * i, 2), nullptr, 16));
            // A command with Le and no data (case 2) must not get more than Le bytes.
            const auto le = command.size() == 5 ? std::to_integer<std::size_t>(command[4]) : 0;
            if (le != 0 && out.size() >= 2 && out.size() - 2 > le)
                throw std::runtime_error("card simulator: answer longer than Le");
            return out;
        }

    private:
        static std::string Hex(std::span<const std::byte> b)
        {
            static const char digits[] = "0123456789abcdef";
            std::string s;
            s.reserve(2 * b.size());
            for (const std::byte x : b)
            {
                s.push_back(digits[std::to_integer<unsigned>(x) >> 4]);
                s.push_back(digits[std::to_integer<unsigned>(x) & 15]);
            }
            return s;
        }

        std::string Line(const std::string &out)
        {
            const std::string line = out + "\n";
            for (std::size_t done = 0; done < line.size();)
            {
                const ssize_t n = ::write(to_, line.data() + done, line.size() - done);
                if (n < 0 && errno == EINTR)
                    continue;
                if (n <= 0)
                    throw std::runtime_error("card simulator: it is not running");
                done += static_cast<std::size_t>(n);
            }
            std::string in;
            for (int c; (c = std::fgetc(from_)) != '\n';)
            {
                if (c == EOF)
                    throw std::runtime_error("card simulator: it stopped");
                in.push_back(static_cast<char>(c));
            }
            return in;
        }

        pid_t pid_ = -1;
        int to_ = -1;
        FILE *from_ = nullptr;
    };

    // An issuer card as it comes from personalisation: PIN set, no keys, no key
    // list. `supply` is the number of signatures it will make (LMS height 5 up
    // to 32 signatures, height 10 above that; Winternitz width 4).
    class SimIssuerCard final : public ApduIssuerCard
    {
    public:
        SimIssuerCard(std::string_view admin_pin, std::uint32_t supply)
            : ApduIssuerCard(Installed(admin_pin, supply))
        {
        }

    private:
        static std::unique_ptr<ApduTransport> Installed(std::string_view admin_pin, std::uint32_t supply)
        {
            // A dead simulator must not end the test with SIGPIPE.
            std::signal(SIGPIPE, SIG_IGN);
            auto t = std::make_unique<SimTransport>();
            t->Install(admin_pin, supply);
            return t;
        }
    };

    // The same applet in the master role: it only certifies issuer cards.
    class SimMasterCard final : public ApduMasterCard
    {
    public:
        SimMasterCard(std::string_view admin_pin, std::uint32_t supply)
            : ApduMasterCard(Installed(admin_pin, supply))
        {
        }

    private:
        static std::unique_ptr<ApduTransport> Installed(std::string_view admin_pin, std::uint32_t supply)
        {
            std::signal(SIGPIPE, SIG_IGN);
            auto t = std::make_unique<SimTransport>();
            t->Install(admin_pin, supply, 1);
            return t;
        }
    };

    inline constexpr std::string_view kTestMasterPin = "master-2718";

    // The provider's master card for a test program: made once, keys generated.
    inline MasterCard &TestMaster()
    {
        static SimMasterCard master = []
        {
            SimMasterCard m(kTestMasterPin, 32);
            m.Login(kTestMasterPin);
            m.GenerateKeys();
            return m;
        }();
        return master;
    }

    // Has `master` certify an issuer card for the key list it holds, and stores
    // the certificate on the card (which needs the card's PIN).
    inline IssuerCertificate CertifyIssuer(IssuerCard &issuer, std::string_view admin_pin,
                                           MasterCard &master = TestMaster())
    {
        const IssuerCertificate cert = master.Certify(issuer.PublicKey(), KeyListHash(issuer.KeyList()));
        issuer.Login(admin_pin);
        issuer.LoadCertificate(IssuerCertificateBytes(cert));
        return cert;
    }

} // namespace tapir::security::testing

#endif // TAPIR_TEST_SIM_CARD_HPP
