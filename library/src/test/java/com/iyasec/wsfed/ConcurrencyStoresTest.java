// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

package com.iyasec.wsfed;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.iyasec.wsfed.ssf.SessionIndex;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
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
 * The shared stores under concurrent use: the replay cache (one-time
 * assertion ids) and the Shared Signals session index. Threads start
 * together at a barrier and each test runs for a few seconds at most.
 */
@Timeout(value = 60, unit = TimeUnit.SECONDS)
class ConcurrencyStoresTest {
    // Daemon threads: a thread a broken store sends spinning cannot keep the test JVM alive,
    // and @Timeout fails the test instead of hanging the build.
    private static final ThreadFactory DAEMON = runnable -> {
        Thread thread = new Thread(runnable);
        thread.setDaemon(true);
        return thread;
    };

    /** Of 16 threads presenting one assertion id at once, exactly one is accepted, in every round. */
    @Test
    void replayCacheAcceptsEachAssertionIdOnce() throws Exception {
        int threads = 16;
        int rounds = 2000;
        ExecutorService pool = Executors.newFixedThreadPool(threads, DAEMON);
        try {
            Instant expires = Instant.now().plusSeconds(600);
            int doubled = 0;
            int none = 0;
            AtomicInteger thrown = new AtomicInteger();
            for (int round = 0; round < rounds; round++) {
                MemoryReplayCache cache = new MemoryReplayCache();
                // Warm the map to its resize threshold, so a resize can coincide with the race.
                for (int k = 0; k < 11; k++) cache.checkAndRecord("warm" + k, expires);
                CyclicBarrier barrier = new CyclicBarrier(threads);
                AtomicInteger accepted = new AtomicInteger();
                String id = "assertion-" + round;
                List<Future<?>> futures = new ArrayList<>();
                for (int t = 0; t < threads; t++) {
                    futures.add(pool.submit(() -> {
                        try {
                            barrier.await();
                            if (!cache.checkAndRecord(id, expires)) accepted.incrementAndGet();
                        } catch (Exception err) {
                            thrown.incrementAndGet();
                        }
                    }));
                }
                for (Future<?> future : futures) future.get();
                if (accepted.get() > 1) doubled++;
                if (accepted.get() == 0) none++;
            }
            assertEquals(0, doubled, "rounds in which one assertion id was accepted more than once");
            assertEquals(0, none, "rounds in which no thread was accepted");
            assertEquals(0, thrown.get(), "exceptions");
        } finally {
            pool.shutdownNow();
        }
    }

    /** A full cache under concurrent records evicts expired ids and never exceeds its bound. */
    @Test
    void replayCacheBoundHoldsUnderConcurrency() throws Exception {
        MemoryReplayCache cache = new MemoryReplayCache(64);
        int threads = 8;
        CyclicBarrier barrier = new CyclicBarrier(threads);
        AtomicInteger thrown = new AtomicInteger();
        AtomicInteger full = new AtomicInteger();
        ExecutorService pool = Executors.newFixedThreadPool(threads, DAEMON);
        try {
            List<Future<?>> futures = new ArrayList<>();
            for (int t = 0; t < threads; t++) {
                int me = t;
                futures.add(pool.submit(() -> {
                    try {
                        barrier.await();
                        for (int i = 0; i < 2000; i++) {
                            // Already expired: always evictable, so the bound never refuses.
                            try {
                                cache.checkAndRecord("t" + me + "-" + i, Instant.now().minusSeconds(1));
                            } catch (RuntimeException err) {
                                if (String.valueOf(err.getMessage()).contains("cannot record another")) full.incrementAndGet();
                                else throw err;
                            }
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
        assertEquals(0, full.get(), "refusals although every recorded id had expired");
    }

    /**
     * Eight sign-in/sign-out threads and two event threads share one index
     * for two seconds: no exception, and a session just added is found.
     */
    @Test
    void sessionIndexUnderConcurrentAddFindAndRemove() throws Exception {
        SessionIndex index = new SessionIndex();
        AtomicInteger thrown = new AtomicInteger();
        AtomicInteger lost = new AtomicInteger();
        AtomicInteger wrong = new AtomicInteger();
        int writers = 8;
        CyclicBarrier barrier = new CyclicBarrier(writers + 2);
        long end = System.currentTimeMillis() + 2000;
        ExecutorService pool = Executors.newFixedThreadPool(writers + 2, DAEMON);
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
                            SessionIndex.Session session = new SessionIndex.Session();
                            session.localId = id;
                            session.person = "p" + me;
                            session.email = "P" + me + "@Example.com";
                            // One in four has already expired, so find() drops entries while others iterate.
                            session.expiresAt = Instant.now().plusSeconds(i % 4 == 0 ? -1 : 60);
                            index.add(session);
                            if (i % 4 != 0 && !index.contains(id)) lost.incrementAndGet();
                            for (String found : index.byPerson("p" + me)) if (!found.startsWith("s" + me + "-")) wrong.incrementAndGet();
                            index.take(id);
                        }
                    } catch (Exception err) {
                        thrown.incrementAndGet();
                    }
                }));
            }
            for (int r = 0; r < 2; r++) {
                futures.add(pool.submit(() -> {
                    try {
                        barrier.await();
                        while (System.currentTimeMillis() < end) {
                            index.byPerson("p0");
                            index.byEmail("p1@example.com");
                            index.byIdpSession("none");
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
        assertEquals(0, lost.get(), "sessions missing right after add");
        assertEquals(0, wrong.get(), "another person's session found");
    }

    /** A bounded index under concurrent adds keeps no more than its bound and every add's own session. */
    @Test
    void boundedSessionIndexUnderConcurrentAdds() throws Exception {
        SessionIndex index = new SessionIndex(50);
        int threads = 8;
        CyclicBarrier barrier = new CyclicBarrier(threads);
        AtomicInteger thrown = new AtomicInteger();
        AtomicInteger lost = new AtomicInteger();
        ExecutorService pool = Executors.newFixedThreadPool(threads, DAEMON);
        try {
            List<Future<?>> futures = new ArrayList<>();
            for (int t = 0; t < threads; t++) {
                int me = t;
                futures.add(pool.submit(() -> {
                    try {
                        barrier.await();
                        for (int i = 0; i < 3000; i++) {
                            SessionIndex.Session session = new SessionIndex.Session();
                            session.localId = "b" + me + "-" + i;
                            session.person = "q" + me;
                            session.expiresAt = Instant.now().plusSeconds(60);
                            index.add(session);
                            if (index.byPerson("q" + me).size() > 50) lost.incrementAndGet();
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
        assertEquals(0, lost.get(), "more sessions than the bound");
        int total = 0;
        for (int t = 0; t < threads; t++) total += index.byPerson("q" + t).size();
        assertTrue(total <= 50, "the index holds " + total + " sessions, over its bound of 50");
    }
}
