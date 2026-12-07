# Shared static library (like LTFS's libltfs) used by all the executables.
noinst_LIBRARIES = libtapir.a
libtapir_a_SOURCES = index.cpp tar_io.cpp tape.cpp security.cpp cli.cpp \
                     writer.cpp writer_task.cpp tape_volume.cpp \
                     index.hpp tar_io.hpp tape.hpp raii.hpp security.hpp cli.hpp \
                     writer.hpp writer_task.hpp tape_volume.hpp
libtapir_a_CPPFLAGS = $(LIBARCHIVE_CFLAGS) $(JSON_CFLAGS) $(CRYPTO_CFLAGS)

# The encryption code (primitives, card interfaces, tape keys) needs OpenSSL >= 3.5;
# see configure --enable-encryption.
if TAPIR_ENCRYPTION
libtapir_a_SOURCES += crypto.cpp crypto.hpp lms.cpp lms.hpp card.cpp card.hpp card_apdu.cpp card_apdu.hpp trust.cpp trust.hpp \
                      tape_keys.cpp tape_keys.hpp name_form.cpp name_form.hpp \
                      tape_format.cpp tape_format.hpp tape_manifest.cpp tape_manifest.hpp \
                      tape_stream.cpp tape_stream.hpp parallel.cpp parallel.hpp session_entries.cpp session_entries.hpp \
                      encrypted_append.cpp encrypted_append.hpp encrypted_restore.cpp encrypted_restore.hpp \
                      soft_card_file.cpp soft_card_file.hpp \
                      byte_writer.hpp json_codec.hpp
endif

bin_PROGRAMS = tapir tfsck mktapir

# tapir: the FUSE mount (needs libfuse3) — a thin adapter over TapeVolume in libtapir
tapir_SOURCES  = tapir.cpp
tapir_CPPFLAGS = $(LIBARCHIVE_CFLAGS) $(FUSE_CFLAGS) $(JSON_CFLAGS) $(CRYPTO_CFLAGS)
tapir_LDADD    = libtapir.a $(LIBARCHIVE_LIBS) $(FUSE_LIBS) $(CRYPTO_LIBS)

# tfsck: the verifier (no FUSE dependency)
tfsck_SOURCES  = tfsck.cpp
tfsck_CPPFLAGS = $(LIBARCHIVE_CFLAGS) $(JSON_CFLAGS) $(CRYPTO_CFLAGS)
tfsck_LDADD    = libtapir.a $(LIBARCHIVE_LIBS) $(CRYPTO_LIBS)

# mktapir: build/convert the index (import existing tar tape files)
mktapir_SOURCES  = mktapir.cpp
if TAPIR_ENCRYPTION
mktapir_SOURCES += mktapir_encrypted.cpp mktapir_encrypted.hpp
endif
mktapir_CPPFLAGS = $(LIBARCHIVE_CFLAGS) $(JSON_CFLAGS) $(CRYPTO_CFLAGS)
mktapir_LDADD    = libtapir.a $(LIBARCHIVE_LIBS) $(CRYPTO_LIBS)

# Unit tests (make check)
check_PROGRAMS   = test_security test_index test_cli test_block_offset test_tar_io test_seek_plan test_find_index test_capacity_page test_tape_seq test_tape_seek
TESTS            = test_security test_index test_cli test_block_offset test_tar_io test_seek_plan test_find_index test_capacity_page test_tape_seq test_tape_seek \
                   test_tape_mount.sh test_tape_import.sh test_tape_append.sh \
                   test_tape_import_fix.sh test_tape_upgrade.sh test_tape_ew.sh

# The shell tests source test_tape_lib.sh and drive the binaries by path; tell
# them where the binaries (TAPIR_BIN_DIR) and the lib (TAPIR_TEST_SRCDIR) live so
# they work under VPATH builds too. `make check` already builds the binaries via
# check-am's all-am prerequisite, so no extra dependency is needed here.
# The .sh tests SKIP (exit 77) without TAPIR_TEST_DEVICE; run them serially (one
# drive). test_tape_ew.sh additionally needs sg_raw/sg_logs and a drive that reduces
# capacity via SET CAPACITY, and can take ~10-15 min (it fills the scaled tape). The
# CLI parser is covered device-free by test_cli (C++) instead.
AM_TESTS_ENVIRONMENT = TAPIR_BIN_DIR='$(abs_builddir)'; export TAPIR_BIN_DIR; \
                       TAPIR_TEST_SRCDIR='$(abs_srcdir)'; export TAPIR_TEST_SRCDIR;
EXTRA_DIST           = test_tape_lib.sh test_tape_mount.sh test_tape_import.sh \
                       test_tape_append.sh test_tape_import_fix.sh test_tape_upgrade.sh \
                       test_tape_ew.sh \
                       gen_test_vectors_lms.py gen_test_vectors_hss.py gen_test_vectors_mldsa.py

# Device-free unit tests of the encryption primitives: known-answer vectors,
# round trips and tamper checks. Built only with TAPIR_ENCRYPTION.
if TAPIR_ENCRYPTION
check_PROGRAMS += test_crypto
TESTS          += test_crypto
test_crypto_SOURCES  = test_crypto.cpp test_vectors_composite_kem.hpp
test_crypto_CPPFLAGS = $(LIBARCHIVE_CFLAGS) $(CRYPTO_CFLAGS)
test_crypto_LDADD    = libtapir.a $(CRYPTO_LIBS)

# Checking the cards' signatures: LMS (RFC 8554), the issuer card's scheme, and
# HSS and ML-DSA-87, which a master card may use. Fixed keys and signatures from
# gen_test_vectors_{lms,hss,mldsa}.py (HSS includes RFC 8554 Test Case 1), and refusals.
check_PROGRAMS += test_lms
TESTS          += test_lms
test_lms_SOURCES  = test_lms.cpp test_vectors_lms.hpp test_vectors_hss.hpp test_vectors_mldsa.hpp
test_lms_CPPFLAGS = $(LIBARCHIVE_CFLAGS) $(CRYPTO_CFLAGS)
test_lms_LDADD    = libtapir.a $(CRYPTO_LIBS)

# The card interfaces and the tape-key layer: tape start, write sessions, public
# verification and restore. The issuer card is the real applet in the card
# simulator (below); without it these tests skip.
check_PROGRAMS += test_card
TESTS          += test_card
test_card_SOURCES  = test_card.cpp test_sim_card.hpp
test_card_CPPFLAGS = $(LIBARCHIVE_CFLAGS) $(CRYPTO_CFLAGS)
test_card_LDADD    = libtapir.a $(CRYPTO_LIBS)

# The encrypted data-file format: frames, hash tree, header blocks, statements
# and the chain of a tape, on a small tape built in memory.
check_PROGRAMS += test_tape_format
TESTS          += test_tape_format
test_tape_format_SOURCES  = test_tape_format.cpp test_sim_card.hpp
test_tape_format_CPPFLAGS = $(LIBARCHIVE_CFLAGS) $(CRYPTO_CFLAGS)
test_tape_format_LDADD    = libtapir.a $(CRYPTO_LIBS)

# The manifest of an encrypted tape: name tags, encrypted file lists, the
# session log and its public check, and that Index refuses it by name.
check_PROGRAMS += test_tape_manifest
TESTS          += test_tape_manifest
test_tape_manifest_SOURCES  = test_tape_manifest.cpp test_sim_card.hpp
test_tape_manifest_CPPFLAGS = $(LIBARCHIVE_CFLAGS) $(CRYPTO_CFLAGS)
test_tape_manifest_LDADD    = libtapir.a $(CRYPTO_LIBS)

# Whole append runs on an encrypted tape, with ordinary files standing in for
# the tape files: write through libarchive, then read back as a restore does.
check_PROGRAMS += test_encrypted_append
TESTS          += test_encrypted_append
test_encrypted_append_SOURCES  = test_encrypted_append.cpp test_sim_card.hpp
test_encrypted_append_CPPFLAGS = $(LIBARCHIVE_CFLAGS) $(CRYPTO_CFLAGS)
test_encrypted_append_LDADD    = libtapir.a $(LIBARCHIVE_LIBS) $(CRYPTO_LIBS)

# Restore from an encrypted tape: files written by the simulated writer card are
# read back with an opening card, and every way a tape can be refused is tried.
check_PROGRAMS += test_encrypted_restore
TESTS          += test_encrypted_restore
test_encrypted_restore_SOURCES  = test_encrypted_restore.cpp test_sim_card.hpp
test_encrypted_restore_CPPFLAGS = $(LIBARCHIVE_CFLAGS) $(CRYPTO_CFLAGS)
test_encrypted_restore_LDADD    = libtapir.a $(LIBARCHIVE_LIBS) $(CRYPTO_LIBS)

# Software cards kept in files (development only): their state must survive
# from one run to the next and never go backwards.
check_PROGRAMS += test_soft_card_file
TESTS          += test_soft_card_file
test_soft_card_file_SOURCES  = test_soft_card_file.cpp
test_soft_card_file_CPPFLAGS = $(LIBARCHIVE_CFLAGS) $(CRYPTO_CFLAGS)
test_soft_card_file_LDADD    = libtapir.a $(LIBARCHIVE_LIBS) $(CRYPTO_LIBS)
endif

# The issuer applet and its simulator host, built for the tests that need an
# issuer card (configure --with-jcardsim --with-javacard-pqc). One Java process
# per card; the card lives only as long as the test's object.
CARD_JAVA_FILES = $(top_srcdir)/card/issuer/com/kestosystems/tapir/issuer/IssuerApplet.java \
            $(top_srcdir)/card/sim/SimHost.java
EXTRA_DIST += $(CARD_JAVA_FILES)
if TAPIR_CARD_SIM
check_DATA = card-classes.stamp
card-classes.stamp: $(CARD_JAVA_FILES) $(JAVACARD_PQC_DIR)/src/com/kestosystems/javacard/pqc/Lms.java
	rm -rf card-classes && mkdir card-classes
	$(JAVAC) -Xlint:all -Xlint:-options -Werror -d card-classes -cp '$(JCARDSIM_JAR)' \
	    '$(JAVACARD_PQC_DIR)'/src/com/kestosystems/javacard/pqc/*.java $(CARD_JAVA_FILES)
	touch $@
AM_TESTS_ENVIRONMENT += TAPIR_JAVA='$(JAVA)'; export TAPIR_JAVA; \
                        TAPIR_SIM_CLASSPATH='$(abs_builddir)/card-classes:$(JCARDSIM_JAR)'; \
                        export TAPIR_SIM_CLASSPATH;
endif
clean-local:
	rm -rf card-classes card-classes.stamp

test_security_SOURCES  = test_security.cpp
test_security_CPPFLAGS = $(CRYPTO_CFLAGS)
test_security_LDADD    = libtapir.a $(CRYPTO_LIBS)

test_index_SOURCES  = test_index.cpp
test_index_CPPFLAGS = $(JSON_CFLAGS)
test_index_LDADD    = libtapir.a $(CRYPTO_LIBS)

# Device-free unit test of the shared CLI arg parser (cli.cpp). No tape needed.
test_cli_SOURCES  = test_cli.cpp
test_cli_LDADD    = libtapir.a $(CRYPTO_LIBS)

# Device-free reproduction of the per-member block-offset read scenario. Always
# runs (no hardware): simulates the tape block stream with a block-padded tar file.
test_block_offset_SOURCES  = test_block_offset.cpp test_tape_common.hpp
test_block_offset_CPPFLAGS = $(LIBARCHIVE_CFLAGS) $(JSON_CFLAGS) $(CRYPTO_CFLAGS)
test_block_offset_LDADD    = libtapir.a $(LIBARCHIVE_LIBS) $(CRYPTO_LIBS)

# Device-free unit tests for tar_io: PAX magic round-trip, is_tapir_index
# detection, tar_read_member, and member-name normalisation.
test_tar_io_SOURCES  = test_tar_io.cpp test_tape_common.hpp
test_tar_io_CPPFLAGS = $(LIBARCHIVE_CFLAGS) $(JSON_CFLAGS) $(CRYPTO_CFLAGS)
test_tar_io_LDADD    = libtapir.a $(LIBARCHIVE_LIBS) $(CRYPTO_LIBS)

# Pure unit test of the tape seek-planner (the import-positioning bug). No hardware.
test_seek_plan_SOURCES  = test_seek_plan.cpp
test_seek_plan_CPPFLAGS = $(LIBARCHIVE_CFLAGS) $(CRYPTO_CFLAGS)
test_seek_plan_LDADD    = libtapir.a $(LIBARCHIVE_LIBS) $(CRYPTO_LIBS)

# How the newest index is found when tape files follow it that hold none. No hardware.
test_find_index_SOURCES  = test_find_index.cpp test_tape_common.hpp
test_find_index_CPPFLAGS = $(LIBARCHIVE_CFLAGS) $(CRYPTO_CFLAGS)
test_find_index_LDADD    = libtapir.a $(LIBARCHIVE_LIBS) $(CRYPTO_LIBS)

# Pure unit test of the SCSI Tape Capacity log-page parser (statfs/df). No hardware.
test_capacity_page_SOURCES  = test_capacity_page.cpp
test_capacity_page_CPPFLAGS = $(LIBARCHIVE_CFLAGS) $(CRYPTO_CFLAGS)
test_capacity_page_LDADD    = libtapir.a $(LIBARCHIVE_LIBS) $(CRYPTO_LIBS)

# Optional hardware tests (share test_tape_common.hpp). Skip (exit 77) unless
# TAPIR_TEST_DEVICE is set, e.g.:  TAPIR_TEST_DEVICE=/dev/nst0 make check
#   test_tape_seq  — sequential read-back (on-tape data integrity)
#   test_tape_seek — per-member random-access read (read_member / seek path)
test_tape_seq_SOURCES   = test_tape_seq.cpp test_tape_common.hpp
test_tape_seq_CPPFLAGS  = $(LIBARCHIVE_CFLAGS) $(JSON_CFLAGS) $(CRYPTO_CFLAGS)
test_tape_seq_LDADD     = libtapir.a $(LIBARCHIVE_LIBS) $(CRYPTO_LIBS)

test_tape_seek_SOURCES  = test_tape_seek.cpp test_tape_common.hpp
test_tape_seek_CPPFLAGS = $(LIBARCHIVE_CFLAGS) $(JSON_CFLAGS) $(CRYPTO_CFLAGS)
test_tape_seek_LDADD    = libtapir.a $(LIBARCHIVE_LIBS) $(CRYPTO_LIBS)
