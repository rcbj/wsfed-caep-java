// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT
package com.iyasec.wsfed;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.iyasec.pep.EventStream;
import com.iyasec.wsfed.ssf.Events;
import com.iyasec.wsfed.ssf.SignalsReceiver;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.Supplier;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * How the receiver behaves when a poll fails: a VirtualMachineError stops it (not running,
 * the stream reported down) and reaches the loop and every waiter as itself; any other
 * failure of a handler or onEndSessions is logged and the SET is still acknowledged; an
 * acknowledgement survives a poll that never reached the transmitter; an interrupt ends the
 * loop and reports the stream down.
 */
class PollFailureTest {
    /** A VirtualMachineError, made here and thrown on purpose: nothing has run out of anything. */
    private static final StackOverflowError VM = new StackOverflowError("injected for the test");

    /** A request-header supplier that throws {@code error} once {@code inject} is set, optionally after being held. */
    private static Supplier<Map<String, String>> failing(AtomicBoolean inject, Throwable error, CountDownLatch entered, CountDownLatch release) {
        return () -> {
            if (inject.get()) {
                if (entered != null) entered.countDown();
                if (release != null) {
                    try {
                        release.await();
                    } catch (InterruptedException err) {
                        Thread.currentThread().interrupt();
                    }
                }
                if (inject.getAndSet(false)) {
                    if (error instanceof Error e) throw e;
                    throw (RuntimeException) error;
                }
            }
            return Map.of();
        };
    }

    private static RelyingParty party(Path dir) throws Exception {
        Path key = dir.resolve("pep.pem");
        Files.writeString(key, StubIdp.IDP_KEY);
        Map<String, Object> config = new LinkedHashMap<>();
        config.put("realm", StubIdp.REALM);
        config.put("replyUrl", StubIdp.REPLY);
        config.put("privateKey", StubIdp.RP_KEY);
        config.put("certificate", StubIdp.RP_CERT);
        config.put("idpMetadata", StubIdp.idpMetadata());
        config.put("pep", Map.of(
                "name", "pep-demo",
                "mode", "central",
                "assertionKey", key.toString(),
                "pdpUrl", "http://127.0.0.1:9",
                "timeoutMs", 500,
                // A permit cache makes the PEP want policy events, so the receiver reports the stream to it.
                "permitCacheMs", 1000,
                "pollIntervalMs", 60000,
                "fallbackPollMs", 60000,
                "heartbeatIntervalMs", 60000));
        return RelyingParty.create(config);
    }

    private static Set<Thread> pollThreads() {
        Set<Thread> out = new HashSet<>();
        for (Thread thread : Thread.getAllStackTraces().keySet()) if ("ssf-poll".equals(thread.getName()) && thread.isAlive()) out.add(thread);
        return out;
    }

    /** Starts the receiver and returns its own poll thread. */
    private static Thread start(SignalsReceiver receiver) throws Exception {
        Set<Thread> before = pollThreads();
        receiver.start();
        long until = System.currentTimeMillis() + 10_000;
        while (System.currentTimeMillis() < until) {
            Set<Thread> now = pollThreads();
            now.removeAll(before);
            if (now.size() == 1) return now.iterator().next();
            Thread.sleep(5);
        }
        throw new AssertionError("the receiver's poll thread did not start");
    }

    /** Waits until the poll thread has finished its poll and sleeps until the next. */
    private static void sleeping(Thread poller) throws Exception {
        long until = System.currentTimeMillis() + 10_000;
        while (System.currentTimeMillis() < until) {
            if (poller.getState() == Thread.State.TIMED_WAITING) {
                for (StackTraceElement frame : poller.getStackTrace()) {
                    if ("java.lang.Thread".equals(frame.getClassName()) && frame.getMethodName().startsWith("sleep")) return;
                }
            }
            Thread.sleep(5);
        }
        throw new AssertionError("the poll thread never slept between polls");
    }

    private static SignalsReceiver.Options options(RelyingParty party, int interval) {
        SignalsReceiver.Options options = new SignalsReceiver.Options();
        options.log = new SsfTest.Quiet();
        options.pollIntervalMs = interval;
        if (party != null) options.pep = party.pep();
        return options;
    }

    private static void stopped(SignalsReceiver receiver, RelyingParty party) {
        assertFalse(receiver.isRunning(), "the receiver is not running");
        assertEquals(EventStream.DOWN, party.pep().status().eventStream, "the stream was reported down");
    }

    @Test
    void aVmErrorInTheLoopStopsItAndReachesTheLoopAndTheWaitersAsItself(@TempDir Path dir) throws Exception {
        RelyingParty party = party(dir);
        try (SsfTest.Stub stub = SsfTest.Stub.start()) {
            AtomicBoolean inject = new AtomicBoolean();
            CountDownLatch entered = new CountDownLatch(1);
            CountDownLatch release = new CountDownLatch(1);
            SignalsReceiver.Options options = options(party, 50);
            options.headers = failing(inject, VM, entered, release);
            SignalsReceiver receiver = new SignalsReceiver(stub.url, (ids, event) -> { }, options);
            try {
                Thread poller = start(receiver);
                AtomicReference<Throwable> uncaught = new AtomicReference<>();
                poller.setUncaughtExceptionHandler((thread, err) -> uncaught.set(err));
                assertEquals(EventStream.REQUESTED, party.pep().status().eventStream);
                inject.set(true);
                assertTrue(entered.await(10, TimeUnit.SECONDS), "the loop's poll reached the headers");
                AtomicReference<Throwable> waited = new AtomicReference<>();
                Thread waiter = new Thread(() -> {
                    try {
                        receiver.pollOnce();
                    } catch (Throwable err) {
                        waited.set(err);
                    }
                }, "ssf-test-waiter");
                waiter.start();
                long until = System.currentTimeMillis() + 10_000;
                while (waiter.getState() != Thread.State.WAITING && System.currentTimeMillis() < until) Thread.sleep(5);
                assertEquals(Thread.State.WAITING, waiter.getState(), "the caller waits on the loop's poll");
                release.countDown();
                waiter.join(10_000);
                poller.join(10_000);
                assertFalse(poller.isAlive(), "the loop ended");
                assertSame(VM, uncaught.get(), "the loop rethrew the error itself");
                assertSame(VM, waited.get(), "the waiter got the error itself");
                stopped(receiver, party);
            } finally {
                receiver.stop();
            }
        } finally {
            party.pep().stop();
        }
    }

    @Test
    void aVmErrorInADirectPollStopsTheReceiver(@TempDir Path dir) throws Exception {
        RelyingParty party = party(dir);
        try (SsfTest.Stub stub = SsfTest.Stub.start()) {
            AtomicBoolean inject = new AtomicBoolean();
            SignalsReceiver.Options options = options(party, 60_000);
            options.headers = failing(inject, VM, null, null);
            SignalsReceiver receiver = new SignalsReceiver(stub.url, (ids, event) -> { }, options);
            try {
                sleeping(start(receiver));
                assertEquals(EventStream.REQUESTED, party.pep().status().eventStream);
                inject.set(true);
                assertSame(VM, assertThrows(StackOverflowError.class, receiver::pollOnce));
                stopped(receiver, party);
            } finally {
                receiver.stop();
            }
        } finally {
            party.pep().stop();
        }
    }

    @Test
    void aVmErrorFromAHandlerStopsTheReceiver(@TempDir Path dir) throws Exception {
        RelyingParty party = party(dir);
        try (SsfTest.Stub stub = SsfTest.Stub.start()) {
            SignalsReceiver receiver = new SignalsReceiver(stub.url, (ids, event) -> { }, options(party, 60_000));
            receiver.on("*", event -> {
                throw VM;
            });
            try {
                sleeping(start(receiver));
                assertEquals(EventStream.REQUESTED, party.pep().status().eventStream);
                stub.set(Events.EVENT.get("session_revoked"), SsfTest.complex(stub.url, "urn:uuid:alice", "IDP-A1"), null, null, null);
                assertSame(VM, assertThrows(StackOverflowError.class, receiver::pollOnce));
                stopped(receiver, party);
            } finally {
                receiver.stop();
            }
        } finally {
            party.pep().stop();
        }
    }

    @Test
    void anyOtherFailureOfAHandlerOrOnEndIsLoggedAndTheSetAcknowledged() throws Exception {
        try (SsfTest.Stub stub = SsfTest.Stub.start()) {
            AtomicInteger ends = new AtomicInteger();
            SignalsReceiver receiver = new SignalsReceiver(stub.url, (ids, event) -> {
                ends.incrementAndGet();
                throw new AssertionError("onEndSessions failed");
            }, options(null, 60_000));
            receiver.on("*", event -> {
                throw new LinkageError("a handler failed");
            });
            try {
                sleeping(start(receiver));
                receiver.track("L-a1", SsfTest.login("alice", "IDP-A1"));
                String jti = stub.set(Events.EVENT.get("session_revoked"), SsfTest.complex(stub.url, "urn:uuid:alice", "IDP-A1"), null, null, null);
                receiver.pollOnce();
                receiver.pollOnce();
                assertEquals(1, ends.get());
                assertTrue(stub.acked.contains(jti), "the SET was acknowledged");
                assertTrue(receiver.isRunning());
            } finally {
                receiver.stop();
            }
        }
    }

    @Test
    void anAcknowledgementSurvivesAPollThatNeverReachedTheTransmitter() throws Exception {
        try (SsfTest.Stub stub = SsfTest.Stub.start()) {
            AtomicBoolean inject = new AtomicBoolean();
            SignalsReceiver.Options options = options(null, 60_000);
            options.headers = failing(inject, new AssertionError("the transport failed"), null, null);
            AtomicInteger seen = new AtomicInteger();
            SignalsReceiver receiver = new SignalsReceiver(stub.url, (ids, event) -> { }, options);
            receiver.on("*", event -> seen.incrementAndGet());
            try {
                sleeping(start(receiver));
                String jti = stub.set(Events.EVENT.get("credential_change"), SsfTest.complex(stub.url, "urn:uuid:bob", null),
                        Map.of("credential_type", "password", "change_type", "update"), null, null);
                receiver.pollOnce();
                assertEquals(1, seen.get());
                inject.set(true);
                assertThrows(WsFedError.class, receiver::pollOnce);
                receiver.pollOnce();
                assertTrue(stub.acked.contains(jti), "the acknowledgement went with the next poll");
                receiver.pollOnce();
                assertEquals(1, seen.get(), "the SET was handled once");
            } finally {
                receiver.stop();
            }
        }
    }

    @Test
    void anInterruptEndsTheLoopAndReportsTheStreamDown(@TempDir Path dir) throws Exception {
        RelyingParty party = party(dir);
        try (SsfTest.Stub stub = SsfTest.Stub.start()) {
            SignalsReceiver receiver = new SignalsReceiver(stub.url, (ids, event) -> { }, options(party, 60_000));
            try {
                Thread poller = start(receiver);
                sleeping(poller);
                assertEquals(EventStream.REQUESTED, party.pep().status().eventStream);
                poller.interrupt();
                poller.join(10_000);
                assertFalse(poller.isAlive());
                stopped(receiver, party);
            } finally {
                receiver.stop();
            }
        } finally {
            party.pep().stop();
        }
    }

    @Test
    void anInterruptedRequestKeepsTheInterrupt() throws Exception {
        com.sun.net.httpserver.HttpServer slow = com.sun.net.httpserver.HttpServer.create(new java.net.InetSocketAddress("127.0.0.1", 0), 0);
        CountDownLatch answered = new CountDownLatch(1);
        CountDownLatch requested = new CountDownLatch(1);
        slow.createContext("/", exchange -> {
            requested.countDown();
            try {
                answered.await(10, TimeUnit.SECONDS);
            } catch (InterruptedException err) {
                Thread.currentThread().interrupt();
            }
            exchange.sendResponseHeaders(204, -1);
            exchange.close();
        });
        slow.setExecutor(java.util.concurrent.Executors.newCachedThreadPool());
        slow.start();
        try {
            String url = "http://127.0.0.1:" + slow.getAddress().getPort() + "/";
            AtomicReference<Throwable> thrown = new AtomicReference<>();
            AtomicBoolean stillInterrupted = new AtomicBoolean();
            Thread caller = new Thread(() -> {
                try {
                    // PATCH goes through the JDK HTTP client, which answers an interrupt.
                    HttpClient.send(url, "PATCH", Map.of(), "{}", null, "ssf");
                } catch (Throwable err) {
                    thrown.set(err);
                }
                stillInterrupted.set(Thread.currentThread().isInterrupted());
            }, "ssf-test-request");
            caller.start();
            // The server holds the request, so the caller is waiting for the answer.
            assertTrue(requested.await(10, TimeUnit.SECONDS), "the request arrived");
            caller.interrupt();
            caller.join(10_000);
            assertTrue(thrown.get() instanceof WsFedError, "the request failed: " + thrown.get());
            assertTrue(stillInterrupted.get(), "the interrupt is still set");
        } finally {
            answered.countDown();
            slow.stop(0);
        }
    }
}
