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
