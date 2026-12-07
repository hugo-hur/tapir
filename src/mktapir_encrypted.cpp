// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (C) 2026 Hugo Hurskainen

#include "mktapir_encrypted.hpp"

#include "card.hpp"
#include "encrypted_append.hpp"
#include "encrypted_restore.hpp"
#include "raii.hpp"
#include "soft_card_file.hpp"
#include "tape_format.hpp"
#include "tape_manifest.hpp"
#include "tar_io.hpp"
#include "trust.hpp"

#include <archive.h>
#include <archive_entry.h>

#include <sys/stat.h>
#include <termios.h>
#include <unistd.h>

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <iostream>
#include <memory>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>

namespace tapir::mk
{
    using namespace security;

    namespace
    {
        std::string Hex(std::span<const std::byte> bytes)
        {
            static constexpr char digits[] = "0123456789abcdef";
            std::string out;
            for (const std::byte b : bytes)
            {
                out += digits[std::to_integer<unsigned>(b) >> 4];
                out += digits[std::to_integer<unsigned>(b) & 0xf];
            }
            return out;
        }

        void WarnIfSoftCard(const std::string &spec)
        {
            if (IsSoftCardSpec(spec))
                std::fprintf(stderr,
                             "mktapir: WARNING: %s is a software card. Its keys are in a plain file;\n"
                             "         it is for development and tests, not for real archives.\n",
                             spec.c_str());
        }

        // A PIN never comes from the command line, where other users can see it:
        // from the named environment variable, or typed without echo.
        std::optional<std::string> ReadPin(const char *env_name, const char *prompt)
        {
            if (const char *env = std::getenv(env_name); env && *env)
                return std::string(env);
            if (!::isatty(STDIN_FILENO))
            {
                std::fprintf(stderr, "mktapir: no PIN: set %s or run from a terminal\n", env_name);
                return std::nullopt;
            }
            std::fprintf(stderr, "%s: ", prompt);
            termios old_settings{};
            const bool have_tty = ::tcgetattr(STDIN_FILENO, &old_settings) == 0;
            if (have_tty)
            {
                termios quiet = old_settings;
                quiet.c_lflag &= ~static_cast<tcflag_t>(ECHO);
                ::tcsetattr(STDIN_FILENO, TCSAFLUSH, &quiet);
            }
            std::string pin;
            std::getline(std::cin, pin);
            if (have_tty)
                ::tcsetattr(STDIN_FILENO, TCSAFLUSH, &old_settings);
            std::fputc('\n', stderr);
            if (pin.empty())
            {
                std::fprintf(stderr, "mktapir: an empty PIN is not allowed\n");
                return std::nullopt;
            }
            return pin;
        }

        bool ParseCount(const char *text, std::uint32_t &out)
        {
            char *end = nullptr;
            const unsigned long v = std::strtoul(text, &end, 10);
            if (!text[0] || *end || v == 0 || v > 0xfffffffful)
                return false;
            out = static_cast<std::uint32_t>(v);
            return true;
        }

        void CardUsage()
        {
            std::fprintf(stderr,
                         "usage: mktapir card <command>\n"
                         "  new-opening <file> [--unwraps N]\n"
                         "      Make a software opening card file (development only). Its PIN is read\n"
                         "      from TAPIR_CARD_PIN or typed. N: lifetime number of unwraps (default 100).\n"
                         "  load-keys <issuer-card> <opening-card>...\n"
                         "      Load the public keys of the given opening cards into the issuer card.\n"
                         "      Needs the administration PIN. Works once: the list cannot be changed\n"
                         "      afterwards, so name every opening card of the client here.\n"
                         "  show <card>\n"
                         "      Print what a card says about itself. No PIN needed.\n"
                         "An opening card is named as soft:<path> (a software card file). The issuer\n"
                         "card is the applet on a smart card; this build cannot reach a card reader\n"
                         "yet, so the commands that need it stop with an error.\n");
        }

        int CardNewOpening(int argc, char **argv)
        {
            if (argc < 1)
            {
                CardUsage();
                return 2;
            }
            const std::string path = argv[0];
            std::uint32_t count = 100;
            const char *flag = "--unwraps";
            for (int i = 1; i < argc; ++i)
            {
                if (std::strcmp(argv[i], flag) == 0 && i + 1 < argc && ParseCount(argv[i + 1], count))
                    ++i;
                else
                {
                    std::fprintf(stderr, "mktapir: unknown or malformed option: %s\n", argv[i]);
                    return 2;
                }
            }
            const auto pin = ReadPin("TAPIR_CARD_PIN", "PIN for the new opening card");
            if (!pin)
                return 1;
            CreateSoftOpeningCard(path, *pin, count);
            WarnIfSoftCard("soft:" + path);
            std::fprintf(stderr, "mktapir: made opening card soft:%s (unwraps %u)\n", path.c_str(), count);
            return 0;
        }

        int CardLoadKeys(int argc, char **argv)
        {
            if (argc < 2)
            {
                CardUsage();
                return 2;
            }
            std::vector<OpeningKey> key_list;
            for (int i = 1; i < argc; ++i)
            {
                const OpeningKey key = OpenOpeningCard(argv[i])->PublicKey(); // no PIN needed
                if (!SupportedOpeningKey(key))
                    std::fprintf(stderr,
                                 "mktapir: WARNING: %s is a card of the kind '%s', which this build cannot\n"
                                 "         wrap a tape to. With it in the list no tape can be started.\n",
                                 argv[i], key.suite.c_str());
                key_list.push_back(key);
            }
            const std::unique_ptr<IssuerCard> issuer = OpenIssuerCard(argv[0]);
            const auto pin = ReadPin("TAPIR_CARD_ADMIN_PIN", "Administration PIN of the issuer card");
            if (!pin)
                return 1;
            issuer->Login(*pin);
            issuer->LoadKeyList(key_list);
            issuer->Logout();
            std::fprintf(stderr, "mktapir: %s now holds %zu opening-card key(s):\n", argv[0], key_list.size());
            for (const OpeningKey &key : key_list)
                std::fprintf(stderr, "    %s  %s\n", key.suite.c_str(), Hex(OpeningKeyHash(key)).c_str());
            return 0;
        }

        int CardShow(int argc, char **argv)
        {
            if (argc != 1)
            {
                CardUsage();
                return 2;
            }
            const std::string spec = argv[0];
            // A software card file is always an opening card; anything else would be
            // an issuer card in a reader.
            if (!IsSoftCardSpec(spec))
            {
                const std::unique_ptr<IssuerCard> card = OpenIssuerCard(spec);
                const IssuerPublicKey key = card->PublicKey();
                std::printf("issuer card %s\n", spec.c_str());
                std::printf("  fingerprint        %s\n", Hex(IssuerFingerprint(key)).c_str());
                std::printf("  signature scheme   %u\n", static_cast<unsigned>(key.scheme));
                std::printf("  signatures left    %u\n", card->Remaining());
                std::printf("  held back          %u (to end open sessions and close open tapes)\n",
                            card->HeldBack());
                const auto key_list = card->KeyList();
                std::printf("  key list           %zu opening card(s)\n", key_list.size());
                for (const OpeningKey &k : key_list)
                    std::printf("    %s  %s%s\n", k.suite.c_str(), Hex(OpeningKeyHash(k)).c_str(),
                                SupportedOpeningKey(k) ? "" : "  (unsupported kind)");
                const auto ledger = card->Ledger();
                std::printf("  tapes started      %zu\n", ledger.size());
                for (const IssuerCard::LedgerEntry &t : ledger)
                    std::printf("    %s  %llu session(s)%s\n", UuidToString(t.uuid).c_str(),
                                static_cast<unsigned long long>(t.sessions), t.finished ? "  finished" : "");
                return 0;
            }
            const std::unique_ptr<OpeningCard> card = OpenOpeningCard(spec);
            const OpeningKey key = card->PublicKey();
            std::printf("opening card %s\n", spec.c_str());
            std::printf("  kind               %s%s\n", key.suite.c_str(),
                        SupportedOpeningKey(key) ? "" : "  (unsupported by this build)");
            std::printf("  key                %s\n", Hex(OpeningKeyHash(key)).c_str());
            std::printf("  unwraps left       %u\n", card->UnwrapsRemaining());
            return 0;
        }

        // The regular files of a tar on disk, by member name, without reading their data.
        bool ListTarMembers(const std::string &tarpath, std::vector<std::string> &names)
        {
            ArchiveReadPtr in(archive_read_new());
            archive_read_support_filter_all(in.get());
            archive_read_support_format_all(in.get());
            if (archive_read_open_filename(in.get(), tarpath.c_str(), 1 << 16) != ARCHIVE_OK)
                return false;
            struct archive_entry *entry = nullptr;
            int r;
            while ((r = archive_read_next_header(in.get(), &entry)) == ARCHIVE_OK || r == ARCHIVE_WARN)
            {
                if (archive_entry_filetype(entry) == AE_IFREG && archive_entry_hardlink(entry) == nullptr)
                {
                    // As tar_io reads names: UTF-8 if libarchive has it, else the bytes
                    // (under the C locale archive_entry_pathname alone gives NULL for
                    // a non-ASCII name, and the name would be missed).
                    const char *name = archive_entry_pathname_utf8(entry);
                    if (!name)
                        name = archive_entry_pathname(entry);
                    if (name)
                        names.push_back(tar_member_name(name));
                }
                archive_read_data_skip(in.get());
            }
            return r == ARCHIVE_EOF;
        }

        // Keep a signed manifest that could not be written to tape: the card has
        // signed it and will not sign the same thing again. Returns the file name,
        // or empty if it could not be saved either.
        std::string SaveRescueCopy(const char *prefix, const std::string &manifest_json)
        {
            const std::string name = std::string(prefix) + std::to_string(std::time(nullptr)) + ".json";
            std::FILE *out = std::fopen(name.c_str(), "wxb");
            const bool saved = out && std::fwrite(manifest_json.data(), 1, manifest_json.size(), out) ==
                                          manifest_json.size();
            if (out && std::fclose(out) != 0)
                return {};
            return saved ? name : std::string();
        }

        std::string UtcTime(std::int64_t t)
        {
            const std::time_t tt = static_cast<std::time_t>(t);
            std::tm tm{};
            char buf[32] = "?";
            if (::gmtime_r(&tt, &tm))
                std::strftime(buf, sizeof buf, "%Y-%m-%d %H:%M", &tm);
            return buf;
        }

        void ReportCardSupply(IssuerCard &card)
        {
            const std::uint32_t left = card.Remaining();
            const std::uint32_t held = card.HeldBack();
            // The card keeps left >= held; the subtraction is guarded all the same.
            const std::uint32_t free = left > held ? left - held : 0;
            std::fprintf(stderr, "mktapir: the issuer card has %u signature(s) left, %u of them held back "
                                 "to end open sessions and close open tapes\n", left, held);
            if (free < 32)
                std::fprintf(stderr, "mktapir: WARNING: the card's signing key is nearly used up: %u signature(s) "
                                     "are free. An append needs two, a new tape two (its start, and one "
                                     "held back for its closing)\n", free);
        }
    } // namespace

    int card_command(int argc, char **argv)
    {
        if (argc < 1)
        {
            CardUsage();
            return 2;
        }
        const std::string command = argv[0];
        try
        {
            if (command == "new-opening")
                return CardNewOpening(argc - 1, argv + 1);
            if (command == "load-keys")
                return CardLoadKeys(argc - 1, argv + 1);
            if (command == "show")
                return CardShow(argc - 1, argv + 1);
        }
        catch (const CardOpenError &e)
        {
            std::fprintf(stderr, "mktapir: %s\n", e.what());
            return 1;
        }
        catch (const CardError &e)
        {
            std::fprintf(stderr, "mktapir: %s\n", e.what());
            return 1;
        }
        CardUsage();
        return 2;
    }

    bool is_encrypted_manifest(const std::string &manifest_json) { return LooksLikeEncryptedManifest(manifest_json); }

    int encrypted_start(Tape &tape, const std::string &card_spec, std::string &manifest_json)
    {
        try
        {
            WarnIfSoftCard(card_spec);
            const std::unique_ptr<IssuerCard> card = OpenIssuerCard(card_spec);
            // The card signs the tape start before anything is on tape. If the
            // write below fails, the card has a tape in its ledger that does not
            // exist; that is harmless, and it cannot be the other way round.
            manifest_json = StartEncryptedTape(*card);
            const auto manifest = ManifestFromJson(manifest_json);

            int tape_file = 0;
            if (!tape.create_from_start(0, nullptr, [&](int) { return manifest_json; }, tape_file))
            {
                std::fprintf(stderr, "mktapir: failed to write the tape-start manifest\n");
                return 1;
            }
            std::fprintf(stderr, "mktapir: started encrypted tape, volume %s\n",
                         manifest ? UuidToString(manifest->genesis.uuid).c_str() : "?");
            if (manifest)
            {
                std::fprintf(stderr, "mktapir: issuer fingerprint %s\n",
                             Hex(IssuerFingerprint(manifest->genesis.issuer)).c_str());
                std::fprintf(stderr, "mktapir: it can be opened by %zu card(s):\n", manifest->genesis.keys.wraps.size());
                for (const KeyWrap &wrap : manifest->genesis.keys.wraps)
                    std::fprintf(stderr, "    %s  %s\n", wrap.suite.c_str(), Hex(wrap.recipient).c_str());
            }
            ReportCardSupply(*card);
            return 0;
        }
        catch (const CardOpenError &e)
        {
            std::fprintf(stderr, "mktapir: %s\n", e.what());
        }
        catch (const AppendError &e)
        {
            std::fprintf(stderr, "mktapir: %s\n", e.what());
        }
        return 1;
    }

    int encrypted_append(Tape &tape, const std::string &manifest_json, const std::string &card_spec,
                         const AppendSource &source, int block_factor, bool verbose, bool replace)
    {
        try
        {
            WarnIfSoftCard(card_spec);
            const std::unique_ptr<IssuerCard> card = OpenIssuerCard(card_spec);
            EncryptedAppend run(manifest_json, *card);
            std::fprintf(stderr, "mktapir: encrypted tape, volume %s, %zu session(s) so far; history verified\n",
                         UuidToString(run.manifest().genesis.uuid).c_str(), run.sessions_on_tape());

            // Which names are about to be added. Only regular files count: a
            // directory in the list becomes a header in the tar, not a file.
            std::vector<std::string> names;
            if (!source.tarpath.empty())
            {
                if (!ListTarMembers(source.tarpath, names))
                {
                    std::fprintf(stderr, "mktapir: cannot read tar %s\n", source.tarpath.c_str());
                    return 1;
                }
            }
            else
                for (const std::string &path : source.paths)
                {
                    struct stat st{};
                    if (::stat(path.c_str(), &st) == 0 && S_ISREG(st.st_mode))
                        names.push_back(path);
                }
            if (names.empty())
            {
                std::fprintf(stderr, "mktapir: nothing to add: no regular file in %s\n", source.description.c_str());
                return 1;
            }
            if (!replace)
                run.CheckNames(names); // costs no card signature; refuses before anything is written

            const auto on_member = [&](const std::string &name, int64_t block, int64_t offset, const std::string &sha,
                                       uint64_t size, time_t mtime, mode_t mode) {
                run.AddMember(name, block, offset, sha, size, mtime, mode);
                if (verbose)
                    std::fprintf(stderr, "    %s  %llu  %s\n", name.c_str(), static_cast<unsigned long long>(size),
                                 sha.c_str());
            };

            ArchiveReadPtr in;
            if (!source.tarpath.empty())
            {
                in.reset(archive_read_new());
                archive_read_support_filter_all(in.get());
                archive_read_support_format_all(in.get());
                if (archive_read_open_filename(in.get(), source.tarpath.c_str(), 1 << 16) != ARCHIVE_OK)
                {
                    std::fprintf(stderr, "mktapir: cannot open tar %s\n", source.tarpath.c_str());
                    return 1;
                }
            }

            int data_tape_file = 0;
            bool began = false;
            std::string signed_manifest; // set once the card has signed the session's statement
            const bool ok = tape.append_blocks(
                [&](int fd, int tape_file) {
                    // From here on a card signature is spent, whatever happens to the write.
                    run.Begin(static_cast<std::uint32_t>(tape_file), static_cast<std::uint32_t>(block_factor));
                    began = true;
                    return run.WriteDataFile(fd, [&](struct archive *out) {
                        return in ? tar_copy_members_with_blocks(in.get(), out, run.stream_block_bytes(), on_member)
                                  : tar_create_from_paths_with_blocks(source.paths, out, run.stream_block_bytes(),
                                                                      on_member);
                    });
                },
                [&](int tape_file) {
                    signed_manifest =
                        run.Finish(static_cast<std::uint32_t>(tape_file) + 1, static_cast<std::int64_t>(std::time(nullptr)));
                    return signed_manifest;
                },
                data_tape_file);
            if (!ok && !signed_manifest.empty())
            {
                // The data file is on tape and the card has signed its statement; only
                // the manifest did not get written. Keep the signed copy: the card will
                // not sign this session again, and without it the files of the data
                // file are listed nowhere.
                const std::string rescue = SaveRescueCopy("tapir-session-manifest-", signed_manifest);
                std::fprintf(stderr,
                             "mktapir: append failed: the data file is tape file %d and the card has signed\n"
                             "         the session, but its manifest could not be written.\n",
                             data_tape_file);
                if (!rescue.empty())
                    std::fprintf(stderr,
                                 "mktapir: the signed manifest was saved as %s; keep it. It lists the\n"
                                 "         files of tape file %d. (No command writes it back to tape yet.)\n",
                                 rescue.c_str(), data_tape_file);
                else
                    std::fprintf(stderr, "mktapir: it could not be saved to a file either.\n");
                ReportCardSupply(*card);
                return 1;
            }
            if (!ok)
            {
                std::fprintf(stderr, "mktapir: append failed\n");
                if (began)
                    std::fprintf(stderr,
                                 "mktapir: the session was started, so one card signature is used up and tape\n"
                                 "         file %d may hold an unfinished data file. The tape's manifest is\n"
                                 "         unchanged; run the append again to add the files.\n",
                                 data_tape_file);
                ReportCardSupply(*card);
                return 1;
            }
            std::fprintf(stderr, "mktapir: wrote %zu file(s) from %s as encrypted tape file %d; session %zu closed\n",
                         run.members(), source.description.c_str(), data_tape_file, run.sessions_on_tape());
            ReportCardSupply(*card);
            return 0;
        }
        catch (const CardOpenError &e)
        {
            std::fprintf(stderr, "mktapir: %s\n", e.what());
        }
        catch (const AppendError &e)
        {
            std::fprintf(stderr, "mktapir: %s\n", e.what());
        }
        return 1;
    }

    int encrypted_finish(Tape &tape, const std::string &manifest_json, const std::string &card_spec)
    {
        try
        {
            WarnIfSoftCard(card_spec);
            const std::unique_ptr<IssuerCard> card = OpenIssuerCard(card_spec);
            const std::string final_manifest = FinishEncryptedTape(manifest_json, *card);
            int tape_file = 0;
            if (!tape.append_blocks(nullptr, [&](int) { return final_manifest; }, tape_file))
            {
                // The card has closed the tape and will not sign for it again, so the
                // signed manifest in hand is the only copy there will ever be. Keep it.
                const std::string rescue = SaveRescueCopy("tapir-final-manifest-", final_manifest);
                std::fprintf(stderr,
                             "mktapir: failed to write the final manifest. The card has already closed this\n"
                             "         tape and will not sign for it again.\n");
                if (!rescue.empty())
                    std::fprintf(stderr, "mktapir: the signed final manifest was saved as %s; keep it.\n",
                                 rescue.c_str());
                else
                    std::fprintf(stderr, "mktapir: it could not be saved to a file either.\n");
                return 1;
            }
            std::fprintf(stderr, "mktapir: tape finished; final manifest written as tape file %d\n", tape_file);
            ReportCardSupply(*card);
            return 0;
        }
        catch (const CardOpenError &e)
        {
            std::fprintf(stderr, "mktapir: %s\n", e.what());
        }
        catch (const AppendError &e)
        {
            std::fprintf(stderr, "mktapir: %s\n", e.what());
        }
        return 1;
    }

    int encrypted_read(Tape &tape, const std::string &manifest_json, const ReadRequest &request)
    {
        try
        {
            // ·· what to trust: decided before the card is touched ··
            std::ifstream in(request.trust_file, std::ios::binary);
            if (!in)
            {
                std::fprintf(stderr, "mktapir: cannot read the trust file %s\n", request.trust_file.c_str());
                return 1;
            }
            const std::string text((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
            std::string error;
            const auto policy = ParseTrustFile(text, error);
            if (!policy)
            {
                std::fprintf(stderr, "mktapir: %s: %s\n", request.trust_file.c_str(), error.c_str());
                return 1;
            }
            EncryptedRestore restore(manifest_json, *policy);
            const EncryptedManifest &m = restore.manifest();
            std::fprintf(stderr, "mktapir: encrypted tape, volume %s, %zu session(s)%s; history verified\n",
                         UuidToString(m.genesis.uuid).c_str(), m.groups.size(),
                         m.final_signature ? ", finished" : "");
            std::fprintf(stderr, "mktapir: written by writer card %s; trusted by %s\n",
                         Hex(IssuerFingerprint(m.genesis.issuer)).c_str(), request.trust_file.c_str());
            if (m.genesis.certificate)
                std::fprintf(stderr, "mktapir: the writer card is certified by master card %s\n",
                             Hex(IssuerFingerprint(m.genesis.certificate->master)).c_str());
            if (!m.groups.empty())
                std::fprintf(stderr, "mktapir: newest session %llu written %s UTC (by the writer's clock)\n",
                             static_cast<unsigned long long>(m.groups.back().statement.generation),
                             UtcTime(m.groups.back().statement.claimed_time).c_str());

            // ·· the opening card ··
            WarnIfSoftCard(request.card_spec);
            const std::unique_ptr<OpeningCard> card = OpenOpeningCard(request.card_spec);
            const auto pin = ReadPin("TAPIR_CARD_PIN", "PIN of the opening card");
            if (!pin)
                return 1;
            card->Login(*pin);
            restore.Unlock(*card);
            card->Logout();
            std::fprintf(stderr, "mktapir: tape opened; the card has %u unwrap(s) left\n", card->UnwrapsRemaining());

            if (request.list_only)
            {
                std::uint64_t bytes = 0;
                for (const auto &[path, file] : restore.listing())
                {
                    std::printf("%04o %14llu  %s  %s\n", static_cast<unsigned>(file.file.perm),
                                static_cast<unsigned long long>(file.file.size), UtcTime(file.file.mtime).c_str(),
                                file.file.path.c_str()); // as written, not the key's NFC form
                    bytes += file.file.size;
                }
                std::fprintf(stderr, "mktapir: %zu file(s), %llu byte(s)\n", restore.listing().size(),
                             static_cast<unsigned long long>(bytes));
                return 0;
            }

            // ·· restore, data file by data file in tape order ··
            const std::vector<RestorePlan> plans = restore.Plan(request.paths);
            std::error_code ec;
            std::filesystem::create_directories(request.destination, ec);
            RestoreOptions options;
            options.destination = request.destination;
            options.overwrite = request.overwrite;
            if (request.verbose)
                options.on_restored = [](const ListedFile &f) {
                    std::fprintf(stderr, "    %s  %llu\n", f.file.path.c_str(),
                                 static_cast<unsigned long long>(f.file.size));
                };
            std::size_t wanted = 0, restored = 0, problems = 0;
            for (const RestorePlan &plan : plans)
            {
                wanted += plan.files.size();
                std::fprintf(stderr, "mktapir: tape file %u: %zu file(s)\n", plan.data_tape_file, plan.files.size());
                RestoreReport report;
                if (!tape.read_tape_file(static_cast<int>(plan.data_tape_file), [&](int fd) {
                        report = restore.RestoreDataFile(plan, fd, options);
                        return true;
                    }))
                {
                    std::fprintf(stderr, "mktapir: tape file %u cannot be read; its %zu file(s) are not restored\n",
                                 plan.data_tape_file, plan.files.size());
                    problems += plan.files.size();
                    continue;
                }
                restored += report.restored;
                problems += report.problems.size();
                for (const std::string &p : report.problems)
                    std::fprintf(stderr, "mktapir: %s\n", p.c_str());
            }
            std::fprintf(stderr, "mktapir: restored %zu of %zu file(s) into %s\n", restored, wanted,
                         request.destination.c_str());
            return problems == 0 && restored == wanted ? 0 : 1;
        }
        catch (const RestoreError &e)
        {
            std::fprintf(stderr, "mktapir: %s\n", e.what());
        }
        catch (const CardOpenError &e)
        {
            std::fprintf(stderr, "mktapir: %s\n", e.what());
        }
        catch (const CardError &e)
        {
            std::fprintf(stderr, "mktapir: the opening card refused: %s\n", e.what());
        }
        return 1;
    }

} // namespace tapir::mk
