// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

package com.iyasec.wsfed;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.iyasec.wsfed.ssf.Events;
import com.iyasec.wsfed.ssf.SignalsReceiver;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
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
 * The Shared Signals receiver under concurrency: sign-ins and sign-outs
 * racing an event, Add Subject racing Remove Subject for one person, and
 * polls racing start and stop. Uses {@link SsfTest.Stub} as the transmitter.
 */
@Timeout(value = 60, unit = TimeUnit.SECONDS)
class ConcurrencySignalsTest {
    // Daemon threads: a thread a broken store sends spinning cannot keep the test JVM alive,
    // and @Timeout fails the test instead of hanging the build.
    private static final ThreadFactory DAEMON = runnable -> {
        Thread thread = new Thread(runnable);
        thread.setDaemon(true);
        return thread;
    };

    /**
     * Alice and Bob sign in from eight threads at once; a session-revoked for
     * Alice ends every Alice session and no Bob session.
     */
    @Test
    void sessionRevokedForAliceEndsOnlyAlicesSessions() throws Exception {
        try (SsfTest.Stub stub = SsfTest.Stub.start()) {
            Set<String> ended = Collections.synchronizedSet(new HashSet<>());
            SignalsReceiver receiver = new SignalsReceiver(stub.url, (ids, event) -> ended.addAll(ids), quiet());
            receiver.start();
            receiver.stop();
            int threads = 8;
            CyclicBarrier barrier = new CyclicBarrier(threads);
            ExecutorService pool = Executors.newFixedThreadPool(threads, DAEMON);
            AtomicInteger thrown = new AtomicInteger();
            try {
                List<Future<?>> futures = new ArrayList<>();
                for (int t = 0; t < threads; t++) {
                    int me = t;
                    futures.add(pool.submit(() -> {
                        try {
                            barrier.await();
                            for (int i = 0; i < 25; i++) {
                                String person = me % 2 == 0 ? "alice" : "bob";
                                receiver.track(person + "-" + me + "-" + i, SsfTest.login(person, "IDP-" + me + "-" + i));
                            }
                        } catch (Exception err) {
                            thrown.incrementAndGet();
                        }
                    }));
                }
                for (Future<?> future : futures) future.get();
            } finally {
                pool.shutdownNow();
            }
            assertEquals(0, thrown.get(), "exceptions");
            stub.set(Events.EVENT.get("session_revoked"), Map.of("format", "iss_sub", "iss", stub.url, "sub", "urn:uuid:alice"), null, null, null);
            receiver.pollOnce();
            assertEquals(100, ended.size(), "Alice's sessions ended");
            for (String id : ended) assertTrue(id.startsWith("alice-"), id + " ended by an event about Alice");
            for (int t = 1; t < threads; t += 2) {
                for (int i = 0; i < 25; i++) assertTrue(receiver.isTracked("bob-" + t + "-" + i), "bob-" + t + "-" + i + " still signed in");
            }
        }
    }

    /**
     * For each of eight people, one thread signs out their last session while
     * another signs them in again, together. The person is signed in at the
     * end, so the transmitter must still be sending their events: the last
     * Add or Remove Subject it saw for them must be an Add.
     */
    @Test
    void concurrentTrackAndUntrackKeepTheSubscription() throws Exception {
        try (SsfTest.Stub stub = SsfTest.Stub.startWithSubjects()) {
            // Running (Add and Remove Subject are sent only then), polling once a minute.
            SignalsReceiver.Options options = quiet();
            options.pollIntervalMs = 60_000;
            SignalsReceiver receiver = new SignalsReceiver(stub.url, (ids, event) -> { }, options);
            receiver.start();
            int people = 8;
            int rounds = 40;
            int dropped = 0;
            AtomicInteger thrown = new AtomicInteger();
            ExecutorService pool = Executors.newFixedThreadPool(people * 2, DAEMON);
            try {
                for (int round = 0; round < rounds; round++) {
                    for (int p = 0; p < people; p++) receiver.track("old-" + round + "-" + p, SsfTest.login("p" + p, null));
                    CyclicBarrier barrier = new CyclicBarrier(people * 2);
                    List<Future<?>> futures = new ArrayList<>();
                    for (int p = 0; p < people; p++) {
                        int person = p;
                        int r = round;
                        futures.add(pool.submit(() -> {
                            try {
                                barrier.await();
                                receiver.untrack("old-" + r + "-" + person);
                            } catch (Exception err) {
                                thrown.incrementAndGet();
                            }
                        }));
                        futures.add(pool.submit(() -> {
                            try {
                                barrier.await();
                                receiver.track("new-" + r + "-" + person, SsfTest.login("p" + person, null));
                            } catch (Exception err) {
                                thrown.incrementAndGet();
                            }
                        }));
                    }
                    for (Future<?> future : futures) future.get();
                    for (int p = 0; p < people; p++) {
                        if (!stub.subscribed("urn:uuid:p" + p)) dropped++;
                    }
                    // Sign everybody out before the next round: each person's subject is removed.
                    for (int p = 0; p < people; p++) receiver.untrack("new-" + round + "-" + p);
                    for (int p = 0; p < people; p++) assertFalse(stub.subscribed("urn:uuid:p" + p), "p" + p + " signed out");
                }
            } finally {
                pool.shutdownNow();
                receiver.stop();
            }
            assertEquals(0, thrown.get(), "exceptions");
            assertEquals(0, dropped, "signed-in people whose subject was removed");
        }
    }

    /**
     * Eight threads start one receiver at once: one stream, one poll thread.
     * Then polls race stop(): after stop returns, nothing polls any more.
     */
    @Test
    void concurrentStartMakesOneStreamAndStopEndsPolling() throws Exception {
        for (int round = 0; round < 10; round++) {
            try (SsfTest.Stub stub = SsfTest.Stub.start()) {
                SignalsReceiver.Options options = quiet();
                options.pollIntervalMs = 1;
                SignalsReceiver receiver = new SignalsReceiver(stub.url, (ids, event) -> { }, options);
                int threads = 8;
                CyclicBarrier barrier = new CyclicBarrier(threads);
                AtomicInteger thrown = new AtomicInteger();
                ExecutorService pool = Executors.newFixedThreadPool(threads, DAEMON);
                try {
                    List<Future<?>> starts = new ArrayList<>();
                    for (int t = 0; t < threads; t++) {
                        starts.add(pool.submit(() -> {
                            try {
                                barrier.await();
                                receiver.start();
                            } catch (Exception err) {
                                thrown.incrementAndGet();
                            }
                        }));
                    }
                    for (Future<?> future : starts) future.get();
                    assertEquals(0, thrown.get(), "exceptions from start");
                    assertEquals(1, stub.created.get(), "streams created by concurrent starts");
                    CyclicBarrier race = new CyclicBarrier(threads);
                    List<Future<?>> racers = new ArrayList<>();
                    for (int t = 0; t < threads; t++) {
                        int me = t;
                        racers.add(pool.submit(() -> {
                            try {
                                race.await();
                                if (me < 2) receiver.stop();
                                else receiver.pollOnce();
                            } catch (Exception err) {
                                thrown.incrementAndGet();
                            }
                        }));
                    }
                    for (Future<?> future : racers) future.get();
                    receiver.stop();
                    assertEquals(0, thrown.get(), "exceptions from polls racing stop");
                    int polls = stub.polls.get();
                    Thread.sleep(60);
                    assertEquals(polls, stub.polls.get(), "polls after stop returned");
                } finally {
                    pool.shutdownNow();
                }
            }
        }
    }

    private static SignalsReceiver.Options quiet() {
        SignalsReceiver.Options options = new SignalsReceiver.Options();
        options.log = new SsfTest.Quiet();
        return options;
    }
}
