/*
 * This file is part of KotSafe.
 * GPL-3.0 License — see <http://www.gnu.org/licenses/>
 */

package com.kotsafe.security.model;

import android.content.Context;

import java.io.BufferedReader;
import java.io.File;
import java.io.FileReader;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;

/**
 * Checks local /proc/net/tcp and /proc/net/tcp6 tables for listening or active
 * SSH / remote-shell ports (e.g., 22, 8022, 2222) and emits a plain-English
 * informational alert via {@link AlertStore} so normal users know what is running.
 */
public class LocalShellMonitor {

    /** Common SSH / remote-shell ports to surface as informational alerts. */
    public static final Set<Integer> MONITORED_PORTS = Collections.unmodifiableSet(
            new HashSet<>(Arrays.asList(22, 8022, 2222, 4444, 5555)));

    private static final String STATE_LISTEN = "0A";
    private static final String STATE_ESTABLISHED = "01";

    private static final Set<String> sReportedKeys = Collections.synchronizedSet(new HashSet<>());

    public static final class Finding {
        public final int port;
        public final String stateLabel;

        public Finding(int port, String stateLabel) {
            this.port = port;
            this.stateLabel = stateLabel;
        }
    }

    /**
     * Scans /proc/net/tcp and /proc/net/tcp6 and emits at most one INFO alert
     * per (port, state) per app session.
     */
    public static void checkAndAlert(Context context) {
        if (context == null) return;
        List<Finding> findings = new ArrayList<>();
        findings.addAll(scanProcFile(new File("/proc/net/tcp")));
        findings.addAll(scanProcFile(new File("/proc/net/tcp6")));
        if (findings.isEmpty()) return;

        AlertStore store = AlertStore.getInstance(context);
        for (Finding f : findings) {
            String key = f.port + ":" + f.stateLabel;
            if (!sReportedKeys.add(key)) continue;

            String title = "Remote shell / SSH active (Port " + f.port + ")";
            String message = String.format(Locale.US,
                    "Your phone has an open remote terminal port (%d, %s). "
                            + "If you turned on SSH (for example in Termux) to connect from your own computer, this is normal. "
                            + "If you did not start this, close the app or turn off Wi-Fi.",
                    f.port, f.stateLabel);
            store.add(AlertRecord.Severity.INFO,
                    AlertRecord.AlertType.GENERAL,
                    title,
                    message,
                    "Local Network / Shell");
        }
    }

    /** Clears in-memory deduplication state (for unit tests). */
    public static void resetReportedForTesting() {
        sReportedKeys.clear();
    }

    static List<Finding> scanProcFile(File file) {
        if (file == null || !file.canRead()) return Collections.emptyList();
        try (BufferedReader br = new BufferedReader(new FileReader(file))) {
            return parseProcNetTcp(br);
        } catch (Exception ignored) {
            return Collections.emptyList();
        }
    }

    /** Parses /proc/net/tcp or /proc/net/tcp6 lines for monitored listening/established ports. */
    public static List<Finding> parseProcNetTcp(BufferedReader reader) {
        List<Finding> out = new ArrayList<>();
        if (reader == null) return out;
        try {
            String line;
            while ((line = reader.readLine()) != null) {
                String trimmed = line.trim();
                if (trimmed.isEmpty() || trimmed.startsWith("sl")) continue;
                String[] parts = trimmed.split("\\s+");
                if (parts.length < 4) continue;

                String localAddr = parts[1];
                String stateHex = parts[3].toUpperCase(Locale.US);
                if (!STATE_LISTEN.equals(stateHex) && !STATE_ESTABLISHED.equals(stateHex)) {
                    continue;
                }

                int colon = localAddr.lastIndexOf(':');
                if (colon < 0 || colon + 1 >= localAddr.length()) continue;
                int port = Integer.parseInt(localAddr.substring(colon + 1), 16);
                if (!MONITORED_PORTS.contains(port)) continue;

                String stateLabel = STATE_LISTEN.equals(stateHex)
                        ? "waiting for connection"
                        : "active connection";
                out.add(new Finding(port, stateLabel));
            }
        } catch (Exception ignored) {
            // Best-effort procfs parsing
        }
        return out;
    }
}
