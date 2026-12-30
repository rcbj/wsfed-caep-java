// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT
package com.iyasec.wsfed;

import com.iyasec.wsfed.ssf.Jws;
import com.iyasec.wsfed.ssf.SignalsReceiver;
import com.sun.net.httpserver.HttpServer;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** JSON nesting depth is limited, wherever the JSON comes from. */
class JsonDepthTest {
    private static final int DEEP = 50_000;

    private static String nested(int depth, String open, String close) {
        return open.repeat(depth) + close.repeat(depth);
    }

    @Test
    void nestingUpToTheLimitParsesAndDeeperIsRefused() {
        Json.parse(nested(Json.MAX_DEPTH, "[", "]"));
        Json.parse(nested(Json.MAX_DEPTH - 1, "{\"a\":", "}").replace("{\"a\":}", "{\"a\":[]}"));
        for (String deeper : List.of(nested(Json.MAX_DEPTH + 1, "[", "]"), nested(DEEP, "[", "]"), "{\"a\":" + "[".repeat(DEEP))) {
            WsFedError refused = assertThrows(WsFedError.class, () -> Json.parse(deeper));
            assertEquals("JSON nesting is deeper than " + Json.MAX_DEPTH, refused.getMessage());
        }
        // Siblings do not add up: depth is how deep, not how many.
        Json.parse("[" + "[[]],".repeat(1000) + "[]]");
    }

    @Test
    void aDeeplyNestedSetHeaderIsRefused() {
        Base64.Encoder b64 = Base64.getUrlEncoder().withoutPadding();
        String header = b64.encodeToString(("{\"alg\":\"RS256\",\"a\":" + "[".repeat(DEEP)).getBytes(StandardCharsets.UTF_8));
        String payload = b64.encodeToString("{\"jti\":\"x\"}".getBytes(StandardCharsets.UTF_8));
        String token = header + "." + payload + ".AAAA";
        WsFedError refused = assertThrows(WsFedError.class, () -> Jws.verify(token, List.of(Map.of("kty", "RSA"))));
        assertTrue(refused.getMessage().contains("nesting"), refused.getMessage());
    }

    @Test
    void aDeeplyNestedTransmitterAnswerIsNotAConfiguration() throws Exception {
        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        byte[] body = ("{\"issuer\":" + "[".repeat(DEEP)).getBytes(StandardCharsets.UTF_8);
        server.createContext("/", exchange -> {
            exchange.getResponseHeaders().add("content-type", "application/json");
            exchange.sendResponseHeaders(200, body.length);
            exchange.getResponseBody().write(body);
            exchange.close();
        });
        server.start();
        try {
            SignalsReceiver.Options options = new SignalsReceiver.Options();
            options.log = new SsfTest.Quiet();
            SignalsReceiver receiver = new SignalsReceiver("http://127.0.0.1:" + server.getAddress().getPort(), (ids, event) -> { }, options);
            WsFedError refused = assertThrows(WsFedError.class, receiver::start);
            assertEquals("ssf", refused.code);
        } finally {
            server.stop(0);
        }
    }
}
