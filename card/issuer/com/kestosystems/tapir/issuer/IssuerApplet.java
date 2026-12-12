// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (C) 2026 Hugo Hurskainen

/*
 * tapir's issuer card: the Java Card applet behind the IssuerCard interface of
 * src/card.hpp. It signs with LMS (RFC 8554, SHA-256, one tree) from the
 * JavacardPQC library and keeps the card's rules: the client's key list
 * (loaded once), the ledger of tapes it started, session numbers it never
 * gives out twice, the one step back, the statement link it builds itself,
 * and the signatures it holds back to end open sessions and close open tapes.
 *
 * STATUS: runs in the jCardSim simulator for tapir's tests (card/sim). On
 * 2026-12-11 it converted to a CAP file for Java Card 3.0.5 without int (with
 * javacard-pqc's build tools; tapir has no CAP build yet) and installed on an
 * NXP J3R180 at height 10, next to javacard-pqc's HssToken applet; only its
 * STATUS command has run there.
 *
 * The same code is also the provider's MASTER card: installed in that role it
 * only certifies issuer cards (CERTIFY) and refuses every tape command, and an
 * issuer card refuses CERTIFY.
 *
 * Install parameters (the applet data of the install command):
 *   height (1 byte, 5 or 10), Winternitz width (1 byte, 4 or 8),
 *   supply (2 bytes, 1 to 2^height: the signatures the card will make),
 *   PIN length (1 byte, 1 to 32), administration PIN,
 *   and optionally the role (1 byte: 0 issuer, the default; 1 master).
 *
 * Commands, class 0x80. Status words for the card's refusals are listed at
 * SW_ below; ISO ones are used for malformed commands.
 *   10 PUBLIC KEY                    -> the 56-byte LMS public key
 *   12 STATUS                        -> u16 supply, u16 next number, u16 held back,
 *                                       u16 tapes, u8 keys ready, u8 key list loaded,
 *                                       u8 role, u8 certificate loaded
 *   14 KEY LIST                      -> u16 length; then READ gives the list
 *   16 LEDGER ENTRY   P1P2 = index   -> uuid, u64 sessions, u8 finished,
 *                                       u8 session open, newest (32)
 *   18 NAME KEY       uuid           -> 32 bytes
 *   20 NEW TAPE       tape keys hash -> u16 length; READ: uuid, u32 number, signature
 *   22 BEGIN SESSION  uuid, prev, fields hash
 *                                    -> u16 length; READ: u64 generation,
 *                                       u32 number, name key, signature
 *   24 END SESSION    uuid, u64 generation, body hash
 *                                    -> u16 length; READ: u32 number, signature
 *   26 FINISH         uuid, final hash
 *                                    -> u16 length; READ: u32 number, signature
 *   30 LOGIN          PIN
 *   32 LOGOUT
 *   34 GENERATE STEP                 -> u16 pairs done, u16 pairs in all (after LOGIN)
 *   36 LOAD KEY LIST  P1P2 = offset, a piece of the list (after LOGIN)
 *   38 LOAD KEY LIST END             (after LOGIN)
 *   40 CERTIFY        u8 scheme, u32 key length, writer key, key-list hash
 *                                    -> u16 length; READ: u32 number, signature
 *                                       (master only, after LOGIN)
 *   42 CERTIFICATE                   -> u16 length; then READ gives it (issuer only)
 *   44 LOAD CERTIFICATE P1P2 = offset, a piece (issuer only, after LOGIN)
 *   46 LOAD CERTIFICATE END          (issuer only, after LOGIN; once)
 *   B0 READ           P1P2 = offset, Le = length
 *
 * The key list is kept as the bytes that KeyListHash in src/card.cpp hashes
 * after its label: u32 count, then for each key its suite name and a zero
 * byte, u32 length and the ML-KEM key, u32 length and the elliptic-curve key.
 *
 * A signature leaves the card only after the next signature number and the
 * tape's new state are committed together in one transaction. A command cut
 * off before that leaves the card as it was and gives nothing out.
 */
package com.kestosystems.tapir.issuer;

import com.kestosystems.javacard.pqc.Lms;
import javacard.framework.APDU;
import javacard.framework.Applet;
import javacard.framework.ISO7816;
import javacard.framework.ISOException;
import javacard.framework.JCSystem;
import javacard.framework.OwnerPIN;
import javacard.framework.Util;
import javacard.security.MessageDigest;
import javacard.security.RandomData;

public final class IssuerApplet extends Applet {

    static final byte INS_PUBLIC_KEY = (byte) 0x10;
    static final byte INS_STATUS = (byte) 0x12;
    static final byte INS_KEY_LIST = (byte) 0x14;
    static final byte INS_LEDGER_ENTRY = (byte) 0x16;
    static final byte INS_NAME_KEY = (byte) 0x18;
    static final byte INS_NEW_TAPE = (byte) 0x20;
    static final byte INS_BEGIN_SESSION = (byte) 0x22;
    static final byte INS_END_SESSION = (byte) 0x24;
    static final byte INS_FINISH = (byte) 0x26;
    static final byte INS_LOGIN = (byte) 0x30;
    static final byte INS_LOGOUT = (byte) 0x32;
    static final byte INS_GENERATE_STEP = (byte) 0x34;
    static final byte INS_LOAD_KEY_LIST = (byte) 0x36;
    static final byte INS_LOAD_KEY_LIST_END = (byte) 0x38;
    static final byte INS_CERTIFY = (byte) 0x40;
    static final byte INS_CERTIFICATE = (byte) 0x42;
    static final byte INS_LOAD_CERTIFICATE = (byte) 0x44;
    static final byte INS_LOAD_CERTIFICATE_END = (byte) 0x46;
    static final byte INS_READ = (byte) 0xB0;

    static final byte ROLE_ISSUER = 0;
    static final byte ROLE_MASTER = 1;

    // The card's refusals (CardStatus in src/card.hpp). Wrong PIN: 0x63C0 + tries left.
    static final short SW_NOT_INITIALISED = (short) 0x69A0;
    static final short SW_ALREADY_INITIALISED = (short) 0x69A1;
    static final short SW_NO_KEY_LIST = (short) 0x69A2;
    static final short SW_SUPPLY_EXHAUSTED = (short) 0x69A3;
    static final short SW_UNKNOWN_TAPE = (short) 0x69A4;
    static final short SW_TAPE_FINISHED = (short) 0x69A5;
    static final short SW_WRONG_PREVIOUS = (short) 0x69A6;
    static final short SW_NO_OPEN_SESSION = (short) 0x69A7;
    static final short SW_PIN_REQUIRED = ISO7816.SW_SECURITY_STATUS_NOT_SATISFIED;   // 6982
    static final short SW_PIN_BLOCKED = ISO7816.SW_FILE_INVALID;                     // 6983
    static final short SW_WRONG_PIN = (short) 0x63C0;
    static final short SW_INVALID_ARGUMENT = ISO7816.SW_WRONG_DATA;                  // 6A80

    private static final byte PIN_TRIES = 3;
    private static final byte PIN_MAX = 32;
    private static final short KEY_LIST_MAX = 16384;
    private static final short CERT_MAX = 8192; // an ML-DSA-87 master's certificate is 7232 bytes
    private static final short UUID_LEN = 16;
    private static final short HASH_LEN = 32;
    // In front of the signature in the output buffer of BEGIN SESSION, the largest.
    private static final short OUT_HEAD = 44;
    private static final short CHUNK = 240;

    // Labels of the signed and hashed messages (src/card.cpp), with their zero byte.
    private static final byte[] L_GENESIS = {'t', 'a', 'p', 'i', 'r', '/', 'v', '2', '/',
        'g', 'e', 'n', 'e', 's', 'i', 's', 0};
    private static final byte[] L_SESSION_START = {'t', 'a', 'p', 'i', 'r', '/', 'v', '2', '/',
        's', 'e', 's', 's', 'i', 'o', 'n', '-', 's', 't', 'a', 'r', 't', 0};
    private static final byte[] L_STATEMENT = {'t', 'a', 'p', 'i', 'r', '/', 'v', '2', '/',
        's', 't', 'a', 't', 'e', 'm', 'e', 'n', 't', 0};
    private static final byte[] L_STATEMENT_HASH = {'t', 'a', 'p', 'i', 'r', '/', 'v', '2', '/',
        's', 't', 'a', 't', 'e', 'm', 'e', 'n', 't', '-', 'h', 'a', 's', 'h', 0};
    private static final byte[] L_FINAL = {'t', 'a', 'p', 'i', 'r', '/', 'v', '2', '/',
        'f', 'i', 'n', 'a', 'l', 0};
    private static final byte[] L_KEY_LIST = {'t', 'a', 'p', 'i', 'r', '/', 'v', '2', '/',
        'k', 'e', 'y', '-', 'l', 'i', 's', 't', 0};
    private static final byte[] L_ISSUER_CERT = {'t', 'a', 'p', 'i', 'r', '/', 'v', '2', '/',
        'i', 's', 's', 'u', 'e', 'r', '-', 'c', 'e', 'r', 't', 0};
    // DeriveKey in src/crypto.cpp puts the label in front of the context without a zero byte.
    private static final byte[] L_NAME = {'t', 'a', 'p', 'i', 'r', '/', 'v', '2', '/',
        'n', 'a', 'm', 'e'};

    // ---- persistent state ------------------------------------------------------
    private final OwnerPIN pin;
    private final Lms lms;
    private final MessageDigest sha;
    private final RandomData rng;
    private final short supply;
    private short next;                 // the next signature number
    private short pairsDone;            // key generation progress
    private boolean keysReady;
    private final byte[] seed = new byte[Lms.SEED_LEN];
    private final byte[] id = new byte[Lms.ID_LEN];
    private final byte[] cardSecret = new byte[HASH_LEN];
    private final byte[] tree;
    private final byte[] pub = new byte[Lms.PUBLIC_KEY_LEN];
    private final byte role;
    private final byte[] keyList;
    private short keyListLen;
    private boolean keyListLoaded;
    private final byte[] keyListHash = new byte[HASH_LEN];
    // This card's certificate from a master card, kept as loaded (issuer role).
    private final byte[] cert;
    private short certLen;
    private boolean certLoaded;
    // The ledger: one entry per tape, in the order the tapes were started.
    private final short maxTapes;
    private short tapeCount;
    private final byte[] tUuid;
    private final byte[] tNewest;       // tape start, or the last statement signed
    private final byte[] tBefore;       // what tNewest replaced: the one step back
    private final short[] tSessions;    // the last session number given out
    private final short[] tOpen;        // the session in progress, 0 if none
    private final byte[] tFinished;

    // ---- working memory --------------------------------------------------------
    private final byte[] out;           // what READ gives out after a signing command
    private final byte[] msg;           // a message to sign or hash
    private final byte[] pad;           // HMAC key pad, and one hash
    private final short[] outState;     // [0] length of the output, [1] 0 = out, 1 = key list, 2 = certificate

    private IssuerApplet(byte height, byte width, short supply, byte[] pinBytes, short pinOff,
            byte pinLen, byte role) {
        lms = new Lms(height, width, transientArray(Lms.WORK_LEN));
        if (supply < 1 || supply > lms.capacity()) {
            ISOException.throwIt(ISO7816.SW_WRONG_DATA);
        }
        if (pinLen < 1 || pinLen > PIN_MAX) {
            ISOException.throwIt(ISO7816.SW_WRONG_DATA);
        }
        if (role != ROLE_ISSUER && role != ROLE_MASTER) {
            ISOException.throwIt(ISO7816.SW_WRONG_DATA);
        }
        this.supply = supply;
        this.role = role;
        pin = new OwnerPIN(PIN_TRIES, PIN_MAX);
        pin.update(pinBytes, pinOff, pinLen);
        sha = MessageDigest.getInstance(MessageDigest.ALG_SHA_256, false);
        rng = RandomData.getInstance(RandomData.ALG_KEYGENERATION);
        tree = new byte[lms.treeLength()];
        // Every tape takes at least two signatures, its start and its closing,
        // so the ledger can never hold more tapes than this. A master card has none.
        maxTapes = role == ROLE_ISSUER ? (short) (lms.capacity() / 2) : 0;
        keyList = new byte[role == ROLE_ISSUER ? KEY_LIST_MAX : 0];
        cert = new byte[role == ROLE_ISSUER ? CERT_MAX : 0];
        tUuid = new byte[(short) (maxTapes * UUID_LEN)];
        tNewest = new byte[(short) (maxTapes * HASH_LEN)];
        tBefore = new byte[(short) (maxTapes * HASH_LEN)];
        tSessions = new short[maxTapes];
        tOpen = new short[maxTapes];
        tFinished = new byte[maxTapes];
        out = transientArray((short) (OUT_HEAD + lms.signatureLength()));
        msg = transientArray((short) 160);
        pad = transientArray((short) 64);
        outState = JCSystem.makeTransientShortArray((short) 2, JCSystem.CLEAR_ON_DESELECT);
    }

    /**
     * A transient array, cleared on deselect. There is no persistent fallback:
     * the work arrays hold secrets at times (LMS hash chains, the HMAC pads of
     * the card secret, a name key on its way out), so if one does not fit, the
     * SystemException fails the installation instead.
     */
    private static byte[] transientArray(short len) {
        return JCSystem.makeTransientByteArray(len, JCSystem.CLEAR_ON_DESELECT);
    }

    /**
     * bArray holds, each with a length byte in front: the instance AID, the
     * control information, and the applet data described at the top.
     */
    public static void install(byte[] bArray, short bOffset, byte bLength) {
        short aidOff = (short) (bOffset + 1);
        byte aidLen = bArray[bOffset];
        short o = (short) (aidOff + aidLen);
        o = (short) ((short) (o + 1) + (short) (bArray[o] & 0xFF));     // skip the control information
        short dataLen = (short) (bArray[o] & 0xFF);
        o++;
        short base = dataLen < 5 ? -1 : (short) (5 + (short) (bArray[(short) (o + 4)] & 0xFF));
        if (base < 0 || (dataLen != base && dataLen != (short) (base + 1))) {
            ISOException.throwIt(ISO7816.SW_WRONG_DATA);
        }
        byte role = dataLen == base ? ROLE_ISSUER : bArray[(short) (o + base)];
        new IssuerApplet(bArray[o], bArray[(short) (o + 1)], Util.getShort(bArray, (short) (o + 2)),
                bArray, (short) (o + 5), bArray[(short) (o + 4)], role).register(bArray, aidOff, aidLen);
    }

    public void deselect() {
        pin.reset();
    }

    public void process(APDU apdu) {
        if (selectingApplet()) {
            return;
        }
        byte[] buf = apdu.getBuffer();
        if (buf[ISO7816.OFFSET_CLA] != (byte) 0x80) {
            ISOException.throwIt(ISO7816.SW_CLA_NOT_SUPPORTED);
        }
        short len = apdu.setIncomingAndReceive();
        short p = Util.getShort(buf, ISO7816.OFFSET_P1);
        short d = ISO7816.OFFSET_CDATA;
        short n = 0;
        byte ins = buf[ISO7816.OFFSET_INS];
        checkRole(ins);
        switch (ins) {
            case INS_PUBLIC_KEY:
                requireKeys();
                n = Util.arrayCopyNonAtomic(pub, (short) 0, buf, (short) 0, Lms.PUBLIC_KEY_LEN);
                break;
            case INS_STATUS:
                n = status(buf);
                break;
            case INS_KEY_LIST:
                outState[0] = keyListLoaded ? keyListLen : 0;
                outState[1] = 1;
                n = Util.setShort(buf, (short) 0, outState[0]);
                break;
            case INS_LEDGER_ENTRY:
                n = ledgerEntry(buf, p);
                break;
            case INS_NAME_KEY:
                needLength(len, UUID_LEN);
                requireKeys();
                short t = findTape(buf, d);
                if (t < 0) {
                    ISOException.throwIt(SW_UNKNOWN_TAPE);
                }
                nameKey(t, buf, (short) 0);
                n = HASH_LEN;
                break;
            case INS_NEW_TAPE:
                needLength(len, HASH_LEN);
                n = newTape(buf, d);
                break;
            case INS_BEGIN_SESSION:
                needLength(len, (short) (UUID_LEN + 2 * HASH_LEN));
                n = beginSession(buf, d);
                break;
            case INS_END_SESSION:
                needLength(len, (short) (UUID_LEN + 8 + HASH_LEN));
                n = endSession(buf, d);
                break;
            case INS_FINISH:
                needLength(len, (short) (UUID_LEN + HASH_LEN));
                n = finish(buf, d);
                break;
            case INS_LOGIN:
                login(buf, d, len);
                break;
            case INS_LOGOUT:
                pin.reset();
                break;
            case INS_GENERATE_STEP:
                n = generateStep(buf);
                break;
            case INS_LOAD_KEY_LIST:
                loadKeyList(buf, d, len, p);
                break;
            case INS_LOAD_KEY_LIST_END:
                loadKeyListEnd();
                break;
            case INS_CERTIFY:
                n = certify(buf, d, len);
                break;
            case INS_CERTIFICATE:
                outState[0] = certLoaded ? certLen : 0;
                outState[1] = 2;
                n = Util.setShort(buf, (short) 0, outState[0]);
                break;
            case INS_LOAD_CERTIFICATE:
                loadCertificate(buf, d, len, p);
                break;
            case INS_LOAD_CERTIFICATE_END:
                requirePin();
                if (certLoaded || certLen == 0) {
                    ISOException.throwIt(certLoaded ? SW_ALREADY_INITIALISED : SW_INVALID_ARGUMENT);
                }
                certLoaded = true;
                break;
            case INS_READ:
                n = read(apdu, buf, p);
                break;
            default:
                ISOException.throwIt(ISO7816.SW_INS_NOT_SUPPORTED);
        }
        if (n > 0) {
            apdu.setOutgoingAndSend((short) 0, n);
        }
    }

    /** A master card only certifies; an issuer card never does. */
    private void checkRole(byte ins) {
        boolean common = ins == INS_PUBLIC_KEY || ins == INS_STATUS || ins == INS_LOGIN
                || ins == INS_LOGOUT || ins == INS_GENERATE_STEP || ins == INS_READ;
        if (!common && ((role == ROLE_MASTER) != (ins == INS_CERTIFY))) {
            ISOException.throwIt(ISO7816.SW_INS_NOT_SUPPORTED);
        }
    }

    private static void needLength(short len, short want) {
        if (len != want) {
            ISOException.throwIt(ISO7816.SW_WRONG_LENGTH);
        }
    }

    // ---- queries -----------------------------------------------------------------

    private short status(byte[] buf) {
        Util.setShort(buf, (short) 0, supply);
        Util.setShort(buf, (short) 2, next);
        Util.setShort(buf, (short) 4, heldBack());
        Util.setShort(buf, (short) 6, tapeCount);
        buf[8] = keysReady ? (byte) 1 : (byte) 0;
        buf[9] = keyListLoaded ? (byte) 1 : (byte) 0;
        buf[10] = role;
        buf[11] = certLoaded ? (byte) 1 : (byte) 0;
        return 12;
    }

    private short ledgerEntry(byte[] buf, short i) {
        if (i < 0 || i >= tapeCount) {
            ISOException.throwIt(ISO7816.SW_RECORD_NOT_FOUND);
        }
        Util.arrayCopyNonAtomic(tUuid, (short) (i * UUID_LEN), buf, (short) 0, UUID_LEN);
        Util.arrayFillNonAtomic(buf, (short) 16, (short) 6, (byte) 0);
        Util.setShort(buf, (short) 22, tSessions[i]);
        buf[24] = tFinished[i];
        buf[25] = tOpen[i] != 0 ? (byte) 1 : (byte) 0;
        Util.arrayCopyNonAtomic(tNewest, (short) (i * HASH_LEN), buf, (short) 26, HASH_LEN);
        return (short) (26 + HASH_LEN);
    }

    /** Signatures held back: one to close each open tape, one to end each open session. */
    private short heldBack() {
        short held = 0;
        for (short i = 0; i < tapeCount; i++) {
            if (tFinished[i] == 0) {
                held = (short) (held + (tOpen[i] != 0 ? 2 : 1));
            }
        }
        return held;
    }

    private short read(APDU apdu, byte[] buf, short off) {
        short total = outState[0];
        if (off < 0 || off > total) {
            ISOException.throwIt(ISO7816.SW_WRONG_P1P2);
        }
        short n = (short) (total - off);
        if (n > CHUNK) {
            n = CHUNK;
        }
        // Le (P3 of this case-2 command, 0 = 256) caps the piece: a reader that
        // leaves the card's T=1 IFSD at 32 makes every further block wait out
        // the character waiting time, so a host may ask for 30 bytes at a time.
        short ne = (short) (buf[ISO7816.OFFSET_LC] & 0xFF);
        if (ne != 0 && n > ne) {
            n = ne;
        }
        byte[] src = outState[1] == 1 ? keyList : (outState[1] == 2 ? cert : out);
        Util.arrayCopyNonAtomic(src, off, buf, (short) 0, n);
        return n;
    }

    // ---- checks ------------------------------------------------------------------

    private void requireKeys() {
        if (!keysReady) {
            ISOException.throwIt(SW_NOT_INITIALISED);
        }
    }

    private void requirePin() {
        if (!pin.isValidated()) {
            ISOException.throwIt(SW_PIN_REQUIRED);
        }
    }

    /** Refuses unless `needed` signatures are left. */
    private void requireSupply(short needed) {
        if ((short) (supply - next) < needed) {
            ISOException.throwIt(SW_SUPPLY_EXHAUSTED);
        }
    }

    /** Index of the tape with this UUID, or -1. */
    private short findTape(byte[] b, short off) {
        for (short i = 0; i < tapeCount; i++) {
            if (Util.arrayCompare(tUuid, (short) (i * UUID_LEN), b, off, UUID_LEN) == 0) {
                return i;
            }
        }
        return -1;
    }

    private short requireOpenTape(byte[] b, short off) {
        short t = findTape(b, off);
        if (t < 0) {
            ISOException.throwIt(SW_UNKNOWN_TAPE);
        }
        if (tFinished[t] != 0) {
            ISOException.throwIt(SW_TAPE_FINISHED);
        }
        return t;
    }

    /** True if a session or the closing may continue from the hash at b[off]. */
    private boolean continues(short t, byte[] b, short off) {
        // Both compared, whatever the first gives: nothing here is secret, but a
        // card should not grow habits that leak elsewhere.
        boolean newest = Util.arrayCompare(tNewest, (short) (t * HASH_LEN), b, off, HASH_LEN) == 0;
        boolean before = Util.arrayCompare(tBefore, (short) (t * HASH_LEN), b, off, HASH_LEN) == 0;
        return newest | before;
    }

    // ---- signing -----------------------------------------------------------------

    /**
     * Signs msg[0, msgLen) with the next number, into out[sigOff]. Changes
     * nothing: the caller commits the number with its own state afterwards.
     */
    private short sign(short msgLen, short sigOff) {
        requireKeys();
        if (next >= supply) {
            ISOException.throwIt(SW_SUPPLY_EXHAUSTED);
        }
        return lms.sign(seed, (short) 0, id, (short) 0, tree, (short) 0, next, msg, (short) 0, msgLen,
                out, sigOff);
    }

    /** u32 of the number about to be spent, at out[off]. */
    private void putNumber(short off) {
        Util.setShort(out, off, (short) 0);
        Util.setShort(out, (short) (off + 2), next);
    }

    /** The output is ready: READ gives out its `len` bytes. Returns 2, for the length. */
    private short ready(byte[] buf, short len) {
        outState[0] = len;
        outState[1] = 0;
        Util.setShort(buf, (short) 0, len);
        return 2;
    }

    private static short put(byte[] src, byte[] dst, short off) {
        return Util.arrayCopyNonAtomic(src, (short) 0, dst, off, (short) src.length);
    }

    /** u64 of a short at b[off]. */
    private static short putU64(short v, byte[] b, short off) {
        Util.arrayFillNonAtomic(b, off, (short) 6, (byte) 0);
        return Util.setShort(b, (short) (off + 6), v);
    }

    // ---- tapes and sessions ------------------------------------------------------

    private short newTape(byte[] buf, short d) {
        requireKeys();
        if (!keyListLoaded) {
            ISOException.throwIt(SW_NO_KEY_LIST);
        }
        // The start itself, and the closing this tape will need one day, on top of
        // what is held back already. A tape that could never be closed is not started.
        requireSupply((short) (heldBack() + 2));
        if (tapeCount >= maxTapes) {
            ISOException.throwIt(SW_SUPPLY_EXHAUSTED);
        }
        // A random (version 4) UUID, as src/security.cpp makes one.
        do {
            rng.nextBytes(out, (short) 0, UUID_LEN);
            out[6] = (byte) ((out[6] & 0x0F) | 0x40);
            out[8] = (byte) ((out[8] & 0x3F) | 0x80);
        } while (findTape(out, (short) 0) >= 0);

        // GenesisMessage(uuid, H(key list), tape keys hash)
        short m = put(L_GENESIS, msg, (short) 0);
        m = Util.arrayCopyNonAtomic(out, (short) 0, msg, m, UUID_LEN);
        m = Util.arrayCopyNonAtomic(keyListHash, (short) 0, msg, m, HASH_LEN);
        m = Util.arrayCopyNonAtomic(buf, d, msg, m, HASH_LEN);
        putNumber(UUID_LEN);
        short sigLen = sign(m, (short) (UUID_LEN + 4));
        // The first session continues from the tape start (GenesisHash in src/tape_keys.hpp).
        sha.doFinal(msg, (short) 0, m, pad, (short) 0);

        short t = tapeCount;
        JCSystem.beginTransaction();
        next++;
        Util.arrayCopy(out, (short) 0, tUuid, (short) (t * UUID_LEN), UUID_LEN);
        Util.arrayCopy(pad, (short) 0, tNewest, (short) (t * HASH_LEN), HASH_LEN);
        Util.arrayCopy(pad, (short) 0, tBefore, (short) (t * HASH_LEN), HASH_LEN);
        tSessions[t] = 0;
        tOpen[t] = 0;
        tFinished[t] = 0;
        tapeCount++;
        JCSystem.commitTransaction();
        return ready(buf, (short) (UUID_LEN + 4 + sigLen));
    }

    private short beginSession(byte[] buf, short d) {
        requireKeys();
        short t = requireOpenTape(buf, d);
        short prev = (short) (d + UUID_LEN);
        if (!continues(t, buf, prev)) {
            ISOException.throwIt(SW_WRONG_PREVIOUS);
        }
        // The start itself, and the statement that ends this session, on top of
        // what is held back already (this tape's closing among it). A session that
        // replaces an abandoned one takes over the signature held back for that one.
        requireSupply((short) (heldBack() + (tOpen[t] == 0 ? 2 : 1)));
        short generation = (short) (tSessions[t] + 1);

        putU64(generation, out, (short) 0);
        putNumber((short) 8);
        nameKey(t, out, (short) 12);   // before msg is filled: it uses msg
        // SessionStartMessage(uuid, generation, prev, fields hash)
        short m = put(L_SESSION_START, msg, (short) 0);
        m = Util.arrayCopyNonAtomic(buf, d, msg, m, UUID_LEN);
        m = putU64(generation, msg, m);
        m = Util.arrayCopyNonAtomic(buf, prev, msg, m, (short) (2 * HASH_LEN));
        short sigLen = sign(m, OUT_HEAD);

        JCSystem.beginTransaction();
        next++;
        tSessions[t] = generation;  // from now on this number is never given out again
        tOpen[t] = generation;      // a session left open before this one is abandoned
        // One step back: the statement signed last is forgotten.
        Util.arrayCopy(buf, prev, tNewest, (short) (t * HASH_LEN), HASH_LEN);
        Util.arrayCopy(buf, prev, tBefore, (short) (t * HASH_LEN), HASH_LEN);
        JCSystem.commitTransaction();
        return ready(buf, (short) (OUT_HEAD + sigLen));
    }

    private short endSession(byte[] buf, short d) {
        short t = requireOpenTape(buf, d);
        short g = (short) (d + UUID_LEN);
        // Session numbers are below the supply, so the top six bytes are zero.
        short generation = Util.getShort(buf, (short) (g + 6));
        boolean small = true;
        for (short i = 0; i < 6; i++) {
            small &= buf[(short) (g + i)] == 0;
        }
        if (!small || generation == 0 || tOpen[t] != generation) {
            ISOException.throwIt(SW_NO_OPEN_SESSION);
        }
        // While a session is open, the tape's newest is the prev it began with. The
        // card builds the link to it itself:
        // StatementHashOf(uuid, generation, prev, body hash) in src/card.cpp.
        short m = put(L_STATEMENT_HASH, msg, (short) 0);
        m = Util.arrayCopyNonAtomic(buf, d, msg, m, (short) (UUID_LEN + 8));
        m = Util.arrayCopyNonAtomic(tNewest, (short) (t * HASH_LEN), msg, m, HASH_LEN);
        m = Util.arrayCopyNonAtomic(buf, (short) (g + 8), msg, m, HASH_LEN);
        sha.doFinal(msg, (short) 0, m, pad, (short) 0);

        // StatementMessage(uuid, generation, statement hash)
        m = put(L_STATEMENT, msg, (short) 0);
        m = Util.arrayCopyNonAtomic(buf, d, msg, m, (short) (UUID_LEN + 8));
        m = Util.arrayCopyNonAtomic(pad, (short) 0, msg, m, HASH_LEN);
        putNumber((short) 0);
        short sigLen = sign(m, (short) 4);

        JCSystem.beginTransaction();
        next++;
        tOpen[t] = 0;
        Util.arrayCopy(tNewest, (short) (t * HASH_LEN), tBefore, (short) (t * HASH_LEN), HASH_LEN);
        Util.arrayCopy(pad, (short) 0, tNewest, (short) (t * HASH_LEN), HASH_LEN);
        JCSystem.commitTransaction();
        return ready(buf, (short) (4 + sigLen));
    }

    private short finish(byte[] buf, short d) {
        short t = requireOpenTape(buf, d);
        short fin = (short) (d + UUID_LEN);
        if (!continues(t, buf, fin)) {
            ISOException.throwIt(SW_WRONG_PREVIOUS);
        }
        // FinalMessage(uuid, final hash)
        short m = put(L_FINAL, msg, (short) 0);
        m = Util.arrayCopyNonAtomic(buf, d, msg, m, (short) (UUID_LEN + HASH_LEN));
        putNumber((short) 0);
        short sigLen = sign(m, (short) 4);

        JCSystem.beginTransaction();
        next++;
        tFinished[t] = 1;
        tOpen[t] = 0;
        Util.arrayCopy(buf, fin, tNewest, (short) (t * HASH_LEN), HASH_LEN);
        Util.arrayCopy(buf, fin, tBefore, (short) (t * HASH_LEN), HASH_LEN);
        JCSystem.commitTransaction();
        return ready(buf, (short) (4 + sigLen));
    }

    /**
     * The name-tag key of tape t into b[off]:
     * HMAC-SHA-256(card secret, "tapir/v2/name" || uuid), as DeriveKey in
     * src/crypto.cpp. Uses msg and pad.
     */
    private void nameKey(short t, byte[] b, short off) {
        // inner: H((K ^ ipad) || label || uuid); K is 32 bytes, padded to 64 with zeros.
        Util.arrayFillNonAtomic(pad, (short) 0, (short) 64, (byte) 0x36);
        for (short i = 0; i < HASH_LEN; i++) {
            pad[i] = (byte) (pad[i] ^ cardSecret[i]);
        }
        sha.update(pad, (short) 0, (short) 64);
        short m = put(L_NAME, msg, (short) 0);
        m = Util.arrayCopyNonAtomic(tUuid, (short) (t * UUID_LEN), msg, m, UUID_LEN);
        sha.doFinal(msg, (short) 0, m, msg, (short) 64);
        // outer: H((K ^ opad) || inner)
        Util.arrayFillNonAtomic(pad, (short) 0, (short) 64, (byte) 0x5C);
        for (short i = 0; i < HASH_LEN; i++) {
            pad[i] = (byte) (pad[i] ^ cardSecret[i]);
        }
        sha.update(pad, (short) 0, (short) 64);
        sha.doFinal(msg, (short) 64, HASH_LEN, b, off);
        Util.arrayFillNonAtomic(pad, (short) 0, (short) 64, (byte) 0);
        Util.arrayFillNonAtomic(msg, (short) 0, (short) 128, (byte) 0);
    }

    // ---- administration ------------------------------------------------------------

    private void login(byte[] buf, short d, short len) {
        if (pin.getTriesRemaining() == 0) {
            ISOException.throwIt(SW_PIN_BLOCKED);
        }
        if (len <= PIN_MAX && pin.check(buf, d, (byte) len)) {
            return;
        }
        byte left = pin.getTriesRemaining();
        ISOException.throwIt(left == 0 ? SW_PIN_BLOCKED : (short) (SW_WRONG_PIN | left));
    }

    /**
     * One step of making the signing key: one pair of leaves. The seed, the key
     * identifier and the card secret are drawn at the first step.
     */
    private short generateStep(byte[] buf) {
        requirePin();
        if (keysReady) {
            ISOException.throwIt(SW_ALREADY_INITIALISED);
        }
        short pairs = (short) (lms.capacity() / 2);
        if (pairsDone == 0) {
            rng.nextBytes(seed, (short) 0, Lms.SEED_LEN);
            rng.nextBytes(id, (short) 0, Lms.ID_LEN);
            rng.nextBytes(cardSecret, (short) 0, HASH_LEN);
        }
        lms.generatePair(seed, (short) 0, id, (short) 0, tree, (short) 0, pairsDone);
        pairsDone++;
        if (pairsDone == pairs) {
            lms.finishTree(id, (short) 0, tree, (short) 0);
            lms.publicKey(id, (short) 0, tree, (short) 0, pub, (short) 0);
            keysReady = true;
        }
        Util.setShort(buf, (short) 0, pairsDone);
        Util.setShort(buf, (short) 2, pairs);
        return 4;
    }

    /** A piece of the key list at `offset`; offset 0 starts the list again. */
    private void loadKeyList(byte[] buf, short d, short len, short offset) {
        requirePin();
        if (keyListLoaded) {
            ISOException.throwIt(SW_ALREADY_INITIALISED);
        }
        if (offset == 0) {
            keyListLen = 0;
        }
        if (offset != keyListLen) {
            ISOException.throwIt(ISO7816.SW_WRONG_P1P2);
        }
        if ((short) (KEY_LIST_MAX - keyListLen) < len) {
            ISOException.throwIt(SW_INVALID_ARGUMENT);
        }
        Util.arrayCopyNonAtomic(buf, d, keyList, keyListLen, len);
        keyListLen = (short) (keyListLen + len);
    }

    /**
     * Checks the list that was loaded and fixes it for good. Once: a card that
     * holds a list can never be pointed at other client keys, not even by
     * whoever knows the PIN. The keys are kept as they are; only entries that
     * could not be hashed or stored sensibly are refused.
     */
    private void loadKeyListEnd() {
        requirePin();
        if (keyListLoaded) {
            ISOException.throwIt(SW_ALREADY_INITIALISED);
        }
        short o = 0;
        short count = u32(o);
        o = 4;
        if (count < 1) {
            ISOException.throwIt(SW_INVALID_ARGUMENT);
        }
        for (short k = 0; k < count; k++) {
            // The suite: 1 to 64 printable characters without spaces, then a zero byte.
            short start = o;
            while (o < keyListLen && keyList[o] != 0) {
                if (keyList[o] <= ' ' || keyList[o] > '~') {
                    ISOException.throwIt(SW_INVALID_ARGUMENT);
                }
                o++;
            }
            if (o >= keyListLen || o == start || (short) (o - start) > 64) {
                ISOException.throwIt(SW_INVALID_ARGUMENT);
            }
            o++;
            for (short part = 0; part < 2; part++) {
                short n = u32(o);
                o = (short) (o + 4);
                if (n < 1 || n > (short) (keyListLen - o)) {
                    ISOException.throwIt(SW_INVALID_ARGUMENT);
                }
                o = (short) (o + n);
            }
        }
        if (o != keyListLen) {
            ISOException.throwIt(SW_INVALID_ARGUMENT);
        }
        // KeyListHash in src/card.cpp
        sha.update(L_KEY_LIST, (short) 0, (short) L_KEY_LIST.length);
        sha.doFinal(keyList, (short) 0, keyListLen, pad, (short) 0);
        JCSystem.beginTransaction();
        Util.arrayCopy(pad, (short) 0, keyListHash, (short) 0, HASH_LEN);
        keyListLoaded = true;
        JCSystem.commitTransaction();
    }

    // ---- certificates -------------------------------------------------------------

    /**
     * Master card: signs "tapir/v2/issuer-cert" || 0 || the data, which is
     * u8 scheme, u32 key length, the writer card's key and the key-list hash
     * (IssuerCertMessage in src/card.cpp). The card checks the form, not who
     * asks: the PIN is what guards it.
     */
    private short certify(byte[] buf, short d, short len) {
        requirePin();
        short max = (short) (msg.length - L_ISSUER_CERT.length);
        if (len < (short) (5 + 1 + HASH_LEN) || len > max || buf[(short) (d + 1)] != 0
                || buf[(short) (d + 2)] != 0
                || Util.getShort(buf, (short) (d + 3)) != (short) (len - 5 - HASH_LEN)) {
            ISOException.throwIt(SW_INVALID_ARGUMENT);
        }
        short m = put(L_ISSUER_CERT, msg, (short) 0);
        m = Util.arrayCopyNonAtomic(buf, d, msg, m, len);
        putNumber((short) 0);
        short sigLen = sign(m, (short) 4);
        JCSystem.beginTransaction();
        next++;
        JCSystem.commitTransaction();
        return ready(buf, (short) (4 + sigLen));
    }

    /** Issuer card: a piece of its certificate at `offset`; offset 0 starts again. */
    private void loadCertificate(byte[] buf, short d, short len, short offset) {
        requirePin();
        if (certLoaded) {
            ISOException.throwIt(SW_ALREADY_INITIALISED);
        }
        if (offset == 0) {
            certLen = 0;
        }
        if (offset != certLen) {
            ISOException.throwIt(ISO7816.SW_WRONG_P1P2);
        }
        if ((short) (CERT_MAX - certLen) < len) {
            ISOException.throwIt(SW_INVALID_ARGUMENT);
        }
        Util.arrayCopyNonAtomic(buf, d, cert, certLen, len);
        certLen = (short) (certLen + len);
    }

    /** A u32 of the key list at o, if it fits a positive short; else refused. */
    private short u32(short o) {
        if ((short) (keyListLen - o) < 4 || keyList[o] != 0 || keyList[(short) (o + 1)] != 0
                || keyList[(short) (o + 2)] < 0) {
            ISOException.throwIt(SW_INVALID_ARGUMENT);
        }
        return Util.getShort(keyList, (short) (o + 2));
    }
}
