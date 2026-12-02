// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

package com.iyasec.wsfed;

import static org.junit.jupiter.api.Assertions.assertEquals;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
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
 * Several people signing in to one RelyingParty at once against the stub
 * identity provider, and one assertion presented by several threads at once.
 */
@Timeout(value = 60, unit = TimeUnit.SECONDS)
class ConcurrencySignInTest {
    // Daemon threads: a thread a broken store sends spinning cannot keep the test JVM alive,
    // and @Timeout fails the test instead of hanging the build.
    private static final ThreadFactory DAEMON = runnable -> {
        Thread thread = new Thread(runnable);
        thread.setDaemon(true);
        return thread;
    };

    private static final RelyingParty RP = RelyingParty.create(config());

    /** Eight people sign in together, in each of several rounds; each gets their own login. */
    @Test
    void eightPeopleSignInAtOnceAndEachGetsTheirOwnLogin() throws Exception {
        int users = 8;
        ExecutorService pool = Executors.newFixedThreadPool(users, DAEMON);
        try {
            for (int round = 0; round < 5; round++) {
                CyclicBarrier barrier = new CyclicBarrier(users);
                List<Future<String>> futures = new ArrayList<>();
                List<String> replies = new ArrayList<>();
                List<RelyingParty.LoginRequest> requests = new ArrayList<>();
                for (int u = 0; u < users; u++) {
                    RelyingParty.LoginRequest request = RP.login(Map.of("relayState", "/u" + u));
                    requests.add(request);
                    StubIdp.Options options = new StubIdp.Options();
                    options.nameId = "user-" + round + "-" + u;
                    options.person = "urn:uuid:user-" + round + "-" + u;
                    options.email = "user-" + round + "-" + u + "@example.com";
                    replies.add(StubIdp.wresult(StubIdp.signedAssertion(options).xml, "2005", null, null, 3_600_000));
                }
                for (int u = 0; u < users; u++) {
                    int me = u;
                    futures.add(pool.submit(() -> {
                        barrier.await();
                        WsFedLogin who = post(replies.get(me), requests.get(me));
                        return who.nameId + "|" + who.attributes.get("http://schemas.xmlsoap.org/ws/2005/05/identity/claims/nameidentifier").get(0) + "|" + who.relayState;
                    }));
                }
                for (int u = 0; u < users; u++) {
                    String expected = "user-" + round + "-" + u + "|urn:uuid:user-" + round + "-" + u + "|/u" + u;
                    assertEquals(expected, futures.get(u).get(), "user " + u + " in round " + round);
                }
            }
        } finally {
            pool.shutdownNow();
        }
    }

    /** One signed reply posted by eight threads at once is accepted exactly once, in every round. */
    @Test
    void oneAssertionPostedByEightThreadsIsAcceptedOnce() throws Exception {
        int threads = 8;
        ExecutorService pool = Executors.newFixedThreadPool(threads, DAEMON);
        try {
            int rounds = 40;
            int doubled = 0;
            int none = 0;
            AtomicInteger unexpected = new AtomicInteger();
            for (int round = 0; round < rounds; round++) {
                RelyingParty.LoginRequest request = RP.login(Map.of("relayState", "/"));
                StubIdp.Options options = new StubIdp.Options();
                String reply = StubIdp.wresult(StubIdp.signedAssertion(options).xml, "2005", null, null, 3_600_000);
                CyclicBarrier barrier = new CyclicBarrier(threads);
                AtomicInteger accepted = new AtomicInteger();
                List<Future<?>> futures = new ArrayList<>();
                for (int t = 0; t < threads; t++) {
                    futures.add(pool.submit(() -> {
                        try {
                            barrier.await();
                            post(reply, request);
                            accepted.incrementAndGet();
                        } catch (WsFedError err) {
                            if (!"replay".equals(err.code) && !String.valueOf(err.getMessage()).contains("replay")) unexpected.incrementAndGet();
                        } catch (Exception err) {
                            unexpected.incrementAndGet();
                        }
                    }));
                }
                for (Future<?> future : futures) future.get();
                if (accepted.get() > 1) doubled++;
                if (accepted.get() == 0) none++;
            }
            assertEquals(0, doubled, "rounds in which one assertion signed in more than once");
            assertEquals(0, none, "rounds in which nobody signed in");
            assertEquals(0, unexpected.get(), "failures other than a replay refusal");
        } finally {
            pool.shutdownNow();
        }
    }

    private static WsFedLogin post(String wresult, RelyingParty.LoginRequest request) {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("wa", "wsignin1.0");
        body.put("wresult", wresult);
        body.put("wctx", request.wctx);
        return RP.handleReply(Map.of("method", "POST", "url", "/wsfed", "body", body), request.id);
    }

    private static Map<String, Object> config() {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("realm", StubIdp.REALM);
        body.put("replyUrl", StubIdp.REPLY);
        body.put("privateKey", StubIdp.RP_KEY);
        body.put("certificate", StubIdp.RP_CERT);
        body.put("idpMetadata", StubIdp.idpMetadata());
        return body;
    }
}
