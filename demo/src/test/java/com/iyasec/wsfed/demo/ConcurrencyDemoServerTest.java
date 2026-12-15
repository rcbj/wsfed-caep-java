// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

package com.iyasec.wsfed.demo;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.iyasec.wsfed.StubIdp;
import com.sun.net.httpserver.HttpServer;
import java.net.HttpURLConnection;
import java.net.InetSocketAddress;
import java.net.URI;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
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
 * The demo's own HTTP server ({@code Demo.listen}) and App holder, as
 * {@code main} uses them: the App is built once however many first requests
 * arrive together, and several browsers (cookie jars) signed in at once each
 * see only their own session.
 */
@Timeout(value = 60, unit = TimeUnit.SECONDS)
class ConcurrencyDemoServerTest {
    // Daemon threads: a thread a broken store sends spinning cannot keep the test JVM alive,
    // and @Timeout fails the test instead of hanging the build.
    private static final ThreadFactory DAEMON = runnable -> {
        Thread thread = new Thread(runnable);
        thread.setDaemon(true);
        return thread;
    };

    /** Sixteen threads ask for the App at once: it is built once, and all get the same one. */
    @Test
    void theAppIsBuiltOnceUnderConcurrentFirstRequests() throws Exception {
        for (int round = 0; round < 50; round++) {
            AtomicInteger builds = new AtomicInteger();
            Demo.AppHolder holder = new Demo.AppHolder(() -> {
                builds.incrementAndGet();
                Thread.sleep(2);
                return new Demo.App(ConcurrencyDemoTest.rp());
            });
            int threads = 16;
            CyclicBarrier barrier = new CyclicBarrier(threads);
            ExecutorService pool = Executors.newFixedThreadPool(threads, DAEMON);
            try {
                List<Future<Demo.App>> futures = new ArrayList<>();
                for (int t = 0; t < threads; t++) {
                    futures.add(pool.submit(() -> {
                        barrier.await();
                        return holder.get();
                    }));
                }
                Demo.App first = futures.get(0).get();
                for (Future<Demo.App> future : futures) assertSame(first, future.get());
                assertEquals(1, builds.get(), "Apps built in round " + round);
                first.stop();
            } finally {
                pool.shutdownNow();
            }
        }
    }

    /** A failed build is not kept: the next request builds again. */
    @Test
    void aFailedBuildIsRetried() throws Exception {
        AtomicInteger calls = new AtomicInteger();
        Demo.AppHolder holder = new Demo.AppHolder(() -> {
            if (calls.incrementAndGet() == 1) throw new IllegalStateException("identity provider not reachable yet");
            return new Demo.App(ConcurrencyDemoTest.rp());
        });
        assertThrows(IllegalStateException.class, holder::get);
        Demo.App app = holder.get();
        assertNotNull(app);
        assertSame(app, holder.current());
        app.stop();
    }

    /**
     * Eight browsers sign in through the demo's server at once, in each of
     * three rounds. Each sees its own name only; one signs out and the other
     * seven are still signed in.
     */
    @Test
    void eightBrowsersSignInAtOnceAndEachSeesOnlyItsOwnSession() throws Exception {
        Demo.App app = new Demo.App(ConcurrencyDemoTest.rp());
        Demo.AppHolder holder = new Demo.AppHolder(() -> app);
        HttpServer server = Demo.listen(new InetSocketAddress("127.0.0.1", 0), holder);
        assertNotNull(server.getExecutor(), "the demo serves requests on a thread pool");
        server.start();
        String base = "http://127.0.0.1:" + server.getAddress().getPort();
        int users = 8;
        ExecutorService pool = Executors.newFixedThreadPool(users, DAEMON);
        try {
            for (int round = 0; round < 3; round++) {
                CyclicBarrier barrier = new CyclicBarrier(users);
                List<Future<String>> futures = new ArrayList<>();
                for (int u = 0; u < users; u++) {
                    String name = "user-" + round + "-" + u;
                    futures.add(pool.submit(() -> {
                        barrier.await();
                        return signIn(base, name);
                    }));
                }
                List<String> sids = new ArrayList<>();
                for (Future<String> future : futures) sids.add(future.get());
                CyclicBarrier look = new CyclicBarrier(users);
                List<Future<String>> pages = new ArrayList<>();
                for (int u = 0; u < users; u++) {
                    String sid = sids.get(u);
                    pages.add(pool.submit(() -> {
                        look.await();
                        return home(base, sid);
                    }));
                }
                for (int u = 0; u < users; u++) {
                    String page = pages.get(u).get();
                    assertTrue(page.contains("Signed in as <strong>user-" + round + "-" + u + "</strong>"), "browser " + u + ": " + page);
                    assertTrue(page.contains("role=\"tablist\"") && page.contains(">Identity</a>")
                            && page.contains("CAEP &amp; RISC events") && page.contains(">Policy enforcement</a>"), "browser " + u + ": " + page);
                    for (int other = 0; other < users; other++) {
                        if (other != u) assertTrue(!page.contains("user-" + round + "-" + other + "<"), "browser " + u + " sees user " + other);
                    }
                }
                HttpURLConnection logout = open(base, "POST", "/logout", "", "wsfed_caep_java_sid=" + sids.get(0));
                assertEquals(303, logout.getResponseCode());
                assertTrue(home(base, sids.get(0)).contains("Sign in with WS-Federation"), "browser 0 signed out");
                for (int u = 1; u < users; u++) {
                    assertTrue(home(base, sids.get(u)).contains("Signed in as <strong>user-" + round + "-" + u + "</strong>"), "browser " + u + " still signed in");
                }
            }
        } finally {
            pool.shutdownNow();
            server.stop(0);
            app.stop();
        }
    }

    private static String signIn(String base, String name) throws Exception {
        HttpURLConnection login = open(base, "GET", "/login", null, null);
        assertEquals(302, login.getResponseCode());
        Map<String, String> params = query(URI.create(login.getHeaderField("Location")).getRawQuery());
        String pending = cookie(login, "wsfed_caep_java_pending");
        StubIdp.Options options = new StubIdp.Options();
        options.nameId = name;
        options.person = "urn:uuid:" + name;
        options.email = name + "@example.com";
        String wresult = StubIdp.wresult(StubIdp.signedAssertion(options).xml, "2005", null, null, 3_600_000);
        String form = "wa=wsignin1.0&wresult=" + URLEncoder.encode(wresult, StandardCharsets.UTF_8)
                + "&wctx=" + URLEncoder.encode(params.get("wctx"), StandardCharsets.UTF_8);
        HttpURLConnection reply = open(base, "POST", "/wsfed", form, "wsfed_caep_java_pending=" + pending);
        assertEquals(303, reply.getResponseCode());
        return cookie(reply, "wsfed_caep_java_sid");
    }

    private static String home(String base, String sid) throws Exception {
        HttpURLConnection conn = open(base, "GET", "/", null, "wsfed_caep_java_sid=" + sid);
        assertEquals(200, conn.getResponseCode());
        return new String(conn.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
    }

    private static HttpURLConnection open(String base, String method, String path, String body, String cookie) throws Exception {
        HttpURLConnection conn = (HttpURLConnection) URI.create(base + path).toURL().openConnection();
        conn.setInstanceFollowRedirects(false);
        conn.setRequestMethod(method);
        if (cookie != null) conn.setRequestProperty("cookie", cookie);
        if (body != null) {
            conn.setDoOutput(true);
            conn.getOutputStream().write(body.getBytes(StandardCharsets.UTF_8));
        }
        return conn;
    }

    private static String cookie(HttpURLConnection conn, String name) {
        List<String> all = new ArrayList<>();
        conn.getHeaderFields().forEach((key, values) -> {
            if (key != null && key.equalsIgnoreCase("set-cookie")) all.addAll(values);
        });
        for (String raw : all) {
            String pair = raw.split(";", 2)[0];
            int eq = pair.indexOf('=');
            if (eq > 0 && name.equals(pair.substring(0, eq))) return pair.substring(eq + 1);
        }
        throw new AssertionError("no cookie " + name + " in " + conn.getHeaderFields());
    }

    private static Map<String, String> query(String raw) {
        Map<String, String> out = new LinkedHashMap<>();
        for (String part : raw.split("&")) {
            int eq = part.indexOf('=');
            out.put(java.net.URLDecoder.decode(part.substring(0, eq), StandardCharsets.UTF_8), java.net.URLDecoder.decode(part.substring(eq + 1), StandardCharsets.UTF_8));
        }
        return out;
    }
}
