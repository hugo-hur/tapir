// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (C) 2026 Hugo Hurskainen

/*
 * Runs tapir's issuer applet in the jCardSim card simulator for the tests,
 * and passes card commands to it over standard input and output. One process
 * is one card; its state is gone when the process ends, and nothing is ever
 * written to a file.
 *
 * Protocol, one line each way, in hex:
 *   in:  "install <applet data>"   out: "ok", or "error <reason>"
 *   in:  "<command APDU>"          out: "<response data><status word>"
 * The applet data holds the administration PIN, so it comes in here and not on
 * the command line, where other users of the machine could read it.
 */
import com.kestosystems.tapir.issuer.IssuerApplet;
import com.licel.jcardsim.smartcardio.CardSimulator;
import com.licel.jcardsim.utils.AIDUtil;
import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import javacard.framework.AID;
import javax.smartcardio.CommandAPDU;
import javax.smartcardio.ResponseAPDU;

public final class SimHost {

    // Proprietary AID: F0, then "TAPIRISS", then version 1.
    private static final String AID_HEX = "F0544150495249535301";

    private static byte[] hex(String s) {
        if (s.length() % 2 != 0) {
            throw new IllegalArgumentException("odd number of hex digits");
        }
        byte[] b = new byte[s.length() / 2];
        for (int i = 0; i < b.length; i++) {
            b[i] = (byte) Integer.parseInt(s.substring(2 * i, 2 * i + 2), 16);
        }
        return b;
    }

    private static String hex(byte[] b) {
        StringBuilder s = new StringBuilder(2 * b.length);
        for (byte x : b) {
            s.append(Character.forDigit((x >> 4) & 15, 16)).append(Character.forDigit(x & 15, 16));
        }
        return s.toString();
    }

    public static void main(String[] args) throws IOException {
        BufferedReader in = new BufferedReader(new InputStreamReader(System.in, StandardCharsets.US_ASCII));
        PrintStream out = new PrintStream(System.out, false, StandardCharsets.US_ASCII);
        // jCardSim prints notes of its own on standard output; they must not
        // reach the protocol. Errors still go to standard error.
        System.setOut(new PrintStream(OutputStream.nullOutputStream(), false, StandardCharsets.US_ASCII));
        CardSimulator sim = new CardSimulator();
        AID aid = AIDUtil.create(AID_HEX);
        boolean installed = false;
        String line;
        while ((line = in.readLine()) != null) {
            line = line.trim();
            if (line.isEmpty()) {
                continue;
            }
            if (line.startsWith("install ")) {
                try {
                    if (installed) {
                        throw new IllegalStateException("already installed");
                    }
                    byte[] a = hex(AID_HEX);
                    byte[] data = hex(line.substring(8));
                    // As a card hands it to install(): AID, control information,
                    // applet data, each with its length in front.
                    byte[] par = new byte[a.length + data.length + 3];
                    par[0] = (byte) a.length;
                    System.arraycopy(a, 0, par, 1, a.length);
                    par[a.length + 1] = 0;
                    par[a.length + 2] = (byte) data.length;
                    System.arraycopy(data, 0, par, a.length + 3, data.length);
                    sim.installApplet(aid, IssuerApplet.class, par, (short) 0, (byte) par.length);
                    sim.selectApplet(aid);
                    installed = true;
                    out.println("ok");
                } catch (RuntimeException e) {
                    out.println("error " + e.getClass().getSimpleName());
                }
            } else if (!installed) {
                out.println("error not installed");
            } else {
                try {
                    ResponseAPDU r = sim.transmitCommand(new CommandAPDU(hex(line)));
                    out.println(hex(r.getBytes()));
                } catch (RuntimeException e) {
                    out.println("error " + e.getClass().getSimpleName());
                }
            }
            out.flush();
        }
    }
}
