// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

package com.iyasec.wsfed.demo;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.iyasec.wsfed.Json;
import com.iyasec.wsfed.StubIdp;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.LinkedHashMap;
import java.util.Map;
import org.junit.jupiter.api.Test;

/**
 * A receiver the configuration cannot start is recorded as
 * {@code not running: …}, and the demo keeps serving (Rust's
 * {@code demo.rs} does the same).
 */
class DemoLoadTest {
    @Test
    void anAddSubjectsThatIsNotABooleanStopsTheReceiverNotTheDemo() throws Exception {
        Map<String, Object> ssf = new LinkedHashMap<>();
        ssf.put("transmitter", "https://idp.test");
        ssf.put("addSubjects", "no");
        Demo.App app = Demo.load(configFile(ssf), 0, "", false);
        try {
            assertEquals("not running: ssf.addSubjects must be true or false", app.receiverState);
            assertNull(app.receiver);
            assertServing(app);
        } finally {
            app.stop();
        }
    }

    @Test
    void aReceiverThatRefusesItsOptionsStopsTheReceiverNotTheDemo() throws Exception {
        Map<String, Object> ssf = new LinkedHashMap<>();
        ssf.put("transmitter", "ftp://idp.test");
        Demo.App app = Demo.load(configFile(ssf), 0, "", false);
        try {
            assertTrue(app.receiverState.startsWith("not running: "), app.receiverState);
            assertTrue(app.receiverState.contains("transmitter must be an http(s) URL"), app.receiverState);
            assertNull(app.receiver);
            assertServing(app);
        } finally {
            app.stop();
        }
    }

    @Test
    void pepStatusNeedsASignIn() throws Exception {
        Demo.App app = Demo.load(configFile(null), 0, "", false);
        try {
            Demo.Result signedOut = app.handle("GET", "/pep-status", Map.of(), new byte[0]);
            assertEquals(401, signedOut.status);
            assertEquals("sign in first", new String(signedOut.body, StandardCharsets.UTF_8));
        } finally {
            app.stop();
        }
    }

    private static void assertServing(Demo.App app) {
        Demo.Result health = app.handle("GET", "/healthz", Map.of(), new byte[0]);
        assertEquals(200, health.status);
        Demo.Result home = app.handle("GET", "/", Map.of(), new byte[0]);
        assertEquals(200, home.status);
        Demo.Result live = app.handle("GET", "/live-status", Map.of(), new byte[0]);
        assertEquals(200, live.status);
        assertTrue(new String(live.body, StandardCharsets.UTF_8).contains("not running: "));
    }

    private static Path configFile(Map<String, Object> ssf) throws Exception {
        Map<String, Object> config = new LinkedHashMap<>();
        config.put("realm", StubIdp.REALM);
        config.put("replyUrl", StubIdp.REPLY);
        config.put("privateKey", StubIdp.RP_KEY);
        config.put("certificate", StubIdp.RP_CERT);
        config.put("idpMetadata", StubIdp.idpMetadata());
        if (ssf != null) config.put("ssf", ssf);
        Path file = Files.createTempFile("wsfed-demo-", ".json");
        file.toFile().deleteOnExit();
        Files.writeString(file, Json.stringify(config));
        return file;
    }
}
