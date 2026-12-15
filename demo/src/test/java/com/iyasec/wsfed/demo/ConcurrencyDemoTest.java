// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

package com.iyasec.wsfed.demo;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.iyasec.wsfed.RelyingParty;
import com.iyasec.wsfed.StubIdp;
import com.iyasec.wsfed.WsFedLogin;
import com.iyasec.wsfed.ssf.Events;
import com.iyasec.wsfed.ssf.SignalsReceiver;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.CyclicBarrier;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.ThreadFactory;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

/**
 * The demo App's session map and its session-revoked handler: an event about
 * one person ends that person's sessions only, and the map stays usable while
 * request threads and the Shared Signals thread use it at once.
 */
@Timeout(value = 60, unit = TimeUnit.SECONDS)
class ConcurrencyDemoTest {
    // Daemon threads: a thread a broken store sends spinning cannot keep the test JVM alive,
    // and @Timeout fails the test instead of hanging the build.
    private static final ThreadFactory DAEMON = runnable -> {
        Thread thread = new Thread(runnable);
        thread.setDaemon(true);
        return thread;
    };

    private static final String NAMEID = "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/nameidentifier";
    private static final String MAIL = "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress";

    /** A session-revoked about Alice (person, then email) leaves Bob signed in. */
    @Test
    void sessionRevokedForAliceLeavesBobSignedIn() {
        Demo.App app = new Demo.App(rp());
        try {
            app.sessions.put("a1", login("alice"));
            app.sessions.put("a2", login("alice"));
            app.sessions.put("b1", login("bob"));
            app.remember(revoked(Map.of("person", "urn:uuid:alice", "idp_session", "unknown")));
            assertFalse(app.sessions.containsKey("a1"));
            assertFalse(app.sessions.containsKey("a2"));
            assertTrue(app.sessions.containsKey("b1"), "Bob is still signed in");

            app.sessions.put("a3", login("alice"));
            app.remember(revoked(Map.of("email", "ALICE@example.com")));
            assertFalse(app.sessions.containsKey("a3"));
            assertTrue(app.sessions.containsKey("b1"), "Bob is still signed in");

            // A subject naming nobody this demo knows ends nobody.
            app.remember(revoked(Map.of("idp_session", "unknown")));
            app.remember(revoked(Map.of("person", "urn:uuid:carol")));
            assertTrue(app.sessions.containsKey("b1"), "Bob is still signed in");
        } finally {
            app.stop();
        }
    }

    /**
     * Eight request threads sign people in and out while two event threads
     * deliver session-revoked events about person p0, for two seconds: no
     * exception, and nobody but p0 is ever signed out by an event.
     */
    @Test
    void sessionsMapUnderConcurrentSignInsAndEvents() throws Exception {
        Demo.App app = new Demo.App(rp());
        int writers = 8;
        int events = 2;
        CyclicBarrier barrier = new CyclicBarrier(writers + events);
        AtomicInteger thrown = new AtomicInteger();
        AtomicInteger wronglyEnded = new AtomicInteger();
        ExecutorService pool = Executors.newFixedThreadPool(writers + events, DAEMON);
        long end = System.currentTimeMillis() + 2000;
        try {
            List<Future<?>> futures = new ArrayList<>();
            for (int t = 0; t < writers; t++) {
                int me = t;
                futures.add(pool.submit(() -> {
                    try {
                        barrier.await();
                        int i = 0;
                        while (System.currentTimeMillis() < end) {
                            String id = "s" + me + "-" + (i++);
                            app.sessions.put(id, login("p" + me));
                            if (me != 0 && !app.sessions.containsKey(id)) wronglyEnded.incrementAndGet();
                            app.sessions.remove(id);
                        }
                    } catch (Exception err) {
                        thrown.incrementAndGet();
                    }
                }));
            }
            for (int e = 0; e < events; e++) {
                futures.add(pool.submit(() -> {
                    try {
                        barrier.await();
                        while (System.currentTimeMillis() < end) app.remember(revoked(Map.of("person", "urn:uuid:p0")));
                    } catch (Exception err) {
                        thrown.incrementAndGet();
                    }
                }));
            }
            for (Future<?> future : futures) future.get();
        } finally {
            pool.shutdownNow();
            app.stop();
        }
        assertEquals(0, thrown.get(), "exceptions");
        assertEquals(0, wronglyEnded.get(), "sessions of people the events were not about that were ended");
    }

    /**
     * A brand-new browser (no sid) has one sign-in request outstanding and two
     * replies to it finish at once. The browser keeps one session; the other
     * reply makes none, so nothing is left signed in or tracked behind a
     * cookie the browser does not hold. Twenty rounds.
     */
    @Test
    void twoRepliesToOneRequestAtOnceLeaveOneSession() throws Exception {
        SignalsReceiver.Options options = new SignalsReceiver.Options();
        SignalsReceiver receiver = new SignalsReceiver("https://idp.test", (ids, event) -> { }, options);
        Demo.App app = new Demo.App(rp(), receiver);
        ExecutorService pool = Executors.newFixedThreadPool(2, DAEMON);
        try {
            for (int round = 0; round < 20; round++) {
                String[] request = login(app);
                List<String> replies = List.of(reply(request[1], "dup-" + round), reply(request[1], "dup-" + round));
                CyclicBarrier barrier = new CyclicBarrier(2);
                List<Future<Demo.Result>> futures = new ArrayList<>();
                for (String form : replies) {
                    futures.add(pool.submit(() -> {
                        barrier.await();
                        return app.handle("POST", "/wsfed", Map.of("cookie", "wsfed_caep_java_pending=" + request[0]), form.getBytes(StandardCharsets.UTF_8));
                    }));
                }
                int withSid = 0;
                for (Future<Demo.Result> future : futures) {
                    Demo.Result result = future.get();
                    assertEquals(303, result.status, "round " + round);
                    if (cookie(result, "wsfed_caep_java_sid") != null) withSid++;
                }
                assertEquals(1, withSid, "sid cookies set in round " + round);
                assertEquals(round + 1, app.sessions.size(), "sessions after round " + round);
                int tracked = 0;
                for (String id : app.sessions.keySet()) if (receiver.isTracked(id)) tracked++;
                assertEquals(round + 1, tracked, "tracked sessions after round " + round);
            }
        } finally {
            pool.shutdownNow();
            app.stop();
        }
    }

    /** Signing in again in a browser that has a session replaces it: the old one is ended and untracked. */
    @Test
    void signingInAgainEndsTheBrowsersPreviousSession() throws Exception {
        SignalsReceiver receiver = new SignalsReceiver("https://idp.test", (ids, event) -> { }, new SignalsReceiver.Options());
        Demo.App app = new Demo.App(rp(), receiver);
        try {
            String[] first = login(app);
            String sid = cookie(app.handle("POST", "/wsfed", Map.of("cookie", "wsfed_caep_java_pending=" + first[0]), reply(first[1], "first").getBytes(StandardCharsets.UTF_8)), "wsfed_caep_java_sid");
            String oldId = sid.substring(0, sid.lastIndexOf('.'));
            assertTrue(receiver.isTracked(oldId));
            String[] again = login(app);
            Demo.Result second = app.handle("POST", "/wsfed", Map.of("cookie", "wsfed_caep_java_sid=" + sid + "; wsfed_caep_java_pending=" + again[0]), reply(again[1], "second").getBytes(StandardCharsets.UTF_8));
            String newSid = cookie(second, "wsfed_caep_java_sid");
            assertEquals(1, app.sessions.size());
            assertFalse(app.sessions.containsKey(oldId), "the replaced session is ended");
            assertFalse(receiver.isTracked(oldId), "the replaced session is untracked");
            assertTrue(app.sessions.containsKey(newSid.substring(0, newSid.lastIndexOf('.'))));
        } finally {
            app.stop();
        }
    }

    /** GET /login: the signed pending cookie's value and the wctx. */
    private static String[] login(Demo.App app) {
        Demo.Result result = app.handle("GET", "/login", Map.of(), new byte[0]);
        String location = null;
        for (String[] header : result.headers) if ("location".equals(header[0])) location = header[1];
        String wctx = null;
        for (String part : java.net.URI.create(location).getRawQuery().split("&")) {
            if (part.startsWith("wctx=")) wctx = java.net.URLDecoder.decode(part.substring(5), StandardCharsets.UTF_8);
        }
        return new String[] {cookie(result, "wsfed_caep_java_pending"), wctx};
    }

    private static String reply(String wctx, String person) {
        StubIdp.Options options = new StubIdp.Options();
        options.nameId = person;
        options.person = "urn:uuid:" + person;
        options.email = person + "@example.com";
        String wresult = StubIdp.wresult(StubIdp.signedAssertion(options).xml, "2005", null, null, 3_600_000);
        return "wa=wsignin1.0&wresult=" + URLEncoder.encode(wresult, StandardCharsets.UTF_8) + "&wctx=" + URLEncoder.encode(wctx, StandardCharsets.UTF_8);
    }

    private static String cookie(Demo.Result result, String name) {
        for (String[] header : result.headers) {
            if (!"set-cookie".equals(header[0])) continue;
            String pair = header[1].split(";", 2)[0];
            int eq = pair.indexOf('=');
            if (eq > 0 && name.equals(pair.substring(0, eq)) && eq + 1 < pair.length()) return pair.substring(eq + 1);
        }
        return null;
    }

    static SignalsReceiver.SignalEvent revoked(Map<String, String> subject) {
        SignalsReceiver.SignalEvent event = new SignalsReceiver.SignalEvent();
        event.type = Events.EVENT.get("session_revoked");
        event.jti = UUID.randomUUID().toString();
        event.subject = new LinkedHashMap<>(subject);
        event.sessions = List.of();
        return event;
    }

    static WsFedLogin login(String person) {
        WsFedLogin who = new WsFedLogin();
        who.nameId = person;
        who.issuer = StubIdp.IDP_ENTITY;
        who.attributes.put(NAMEID, List.of("urn:uuid:" + person));
        who.attributes.put(MAIL, List.of(person + "@example.com"));
        return who;
    }

    static RelyingParty rp() {
        Map<String, Object> config = new LinkedHashMap<>();
        config.put("realm", StubIdp.REALM);
        config.put("replyUrl", StubIdp.REPLY);
        config.put("privateKey", StubIdp.RP_KEY);
        config.put("certificate", StubIdp.RP_CERT);
        config.put("idpMetadata", StubIdp.idpMetadata());
        return RelyingParty.create(config);
    }
}
