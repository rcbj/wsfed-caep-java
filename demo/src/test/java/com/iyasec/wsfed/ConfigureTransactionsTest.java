// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

package com.iyasec.wsfed;

import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * The install script's Iya-Transaction-ID handling, against a stubbed HTTP
 * layer: scripts/test_configure_transactions.py, run with python3. A marked
 * /admin-api call carries a fresh identifier made with the calling token, an
 * unmarked one carries none, and with no index or a refused create the call
 * goes without the header.
 */
class ConfigureTransactionsTest {
    @Test
    void installScriptSendsTransactionIdentifiers() throws Exception {
        Path root = Path.of(System.getProperty("user.dir"));
        Path script = root.resolve("scripts/test_configure_transactions.py");
        if (!script.toFile().exists()) {
            root = root.getParent();
            script = root.resolve("scripts/test_configure_transactions.py");
        }
        Process process = new ProcessBuilder("python3", script.toString())
                .directory(root.toFile()).redirectErrorStream(true).start();
        String output = new String(process.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
        assertTrue(process.waitFor(60, TimeUnit.SECONDS), "python3 did not finish");
        assertEquals(0, process.exitValue(), output);
        assertTrue(output.contains("OK"), output);
    }
}
