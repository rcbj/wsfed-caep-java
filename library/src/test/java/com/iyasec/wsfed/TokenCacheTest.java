// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

package com.iyasec.wsfed;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.iyasec.wsfed.ssf.Events;
import com.iyasec.wsfed.ssf.SessionIndex;
import com.iyasec.wsfed.ssf.SignalsReceiver;
import java.lang.reflect.Field;
import java.nio.charset.StandardCharsets;
import java.security.KeyPairGenerator;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CyclicBarrier;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

/** The replay cache's and session index's sealed entries, slots, lifetimes, revocation and redaction (docs/token-cache.md). */
@Timeout(value = 120, unit = TimeUnit.SECONDS)
class TokenCacheTest {
    /** A store that lets a test read what it holds, as a shared store would show it. */
    static final class Visible implements CacheStore {
        final Map<String, String> map = new LinkedHashMap<>();

        @Override public synchronized String get(String slot) { return map.get(slot); }
        @Override public synchronized void put(String slot, String value, long expiresAtMs) { map.put(slot, value); }
        @Override public synchronized void remove(String slot) { map.remove(slot); }

        synchronized String dump() {
            return map.toString();
        }
    }

    private static CacheKeyProvider shared(byte fill) {
        byte[] seal = new byte[32];
        byte[] index = new byte[32];
        Arrays.fill(seal, fill);
        Arrays.fill(index, (byte) (fill + 1));
        return CacheKeyProvider.of(Map.of("k" + fill, seal), "k" + fill, index);
    }

    @Test
    void envelopeOpensOnlyInItsOwnPlace() {
        CacheKeyProvider keys = CacheKeyProvider.random();
        byte[] plain = "secret-value".getBytes(StandardCharsets.UTF_8);
        String one = CacheSeal.seal(keys, "ns", "slot-a", plain);
        String two = CacheSeal.seal(keys, "ns", "slot-a", plain);
        assertNotEquals(one, two, "a fresh nonce per write");
        Map<String, Object> envelope = Json.object(Json.parse(one));
        assertEquals(List.of("v", "kid", "nonce", "ct"), new ArrayList<>(envelope.keySet()));
        assertEquals(1L, ((Number) envelope.get("v")).longValue());
        assertFalse(one.contains("secret-value"));
        CacheSeal.Opened opened = CacheSeal.open(keys, "ns", "slot-a", one);
        assertEquals(CacheSeal.Status.OPENED, opened.status());
        assertEquals("secret-value", new String(opened.plaintext(), StandardCharsets.UTF_8));
        assertFalse(opened.toString().contains("secret"));
        assertEquals(CacheSeal.Status.BAD, CacheSeal.open(keys, "ns", "slot-b", one).status(), "another slot");
        assertEquals(CacheSeal.Status.BAD, CacheSeal.open(keys, "other", "slot-a", one).status(), "another namespace");
        assertEquals(CacheSeal.Status.MISSING_KEY, CacheSeal.open(CacheKeyProvider.random(), "ns", "slot-a", one).status(),
                "a kid this provider does not hold");
        byte[] ct = java.util.Base64.getUrlDecoder().decode((String) envelope.get("ct"));
        ct[0] ^= 1;
        Map<String, Object> changed = new LinkedHashMap<>(envelope);
        changed.put("ct", CacheSeal.b64(ct));
        String flipped = Json.stringify(changed);
        assertEquals(CacheSeal.Status.BAD, CacheSeal.open(keys, "ns", "slot-a", flipped).status(), "a changed byte");
        assertEquals(CacheSeal.Status.BAD, CacheSeal.open(keys, "ns", "slot-a", "1735689600000").status(), "a legacy plaintext entry");
        assertEquals(CacheSeal.Status.BAD, CacheSeal.open(keys, "ns", "slot-a", "{not json").status(), "malformed");
        assertThrows(WsFedError.class, () -> CacheSeal.open(null, "ns", "slot-a", one), "no provider");
    }

    @Test
    void slotsAreKeyedHashesNeverTheId() {
        CacheKeyProvider keys = shared((byte) 3);
        String keyed = CacheSeal.slot(keys, "ns", "assertion-1");
        assertEquals(keyed, CacheSeal.slot(shared((byte) 3), "ns", "assertion-1"), "the same index key, the same slot");
        assertNotEquals(keyed, CacheSeal.slot(shared((byte) 5), "ns", "assertion-1"));
        assertNotEquals(keyed, CacheSeal.slot(keys, "other", "assertion-1"), "the namespace is framed in");
        assertNotEquals(keyed, CacheSeal.slot(null, "ns", "assertion-1"), "HMAC with a provider, SHA-256 without");
        assertFalse(keyed.contains("assertion"));
        assertEquals(43, keyed.length());
    }

    @Test
    void replayCacheIsSharedThroughOneStore() {
        Visible backing = new Visible();
        CacheKeyProvider keys = shared((byte) 7);
        MemoryReplayCache first = new MemoryReplayCache(backing, keys);
        MemoryReplayCache second = new MemoryReplayCache(backing, keys);
        Instant until = Instant.now().plusSeconds(300);
        assertFalse(first.checkAndRecord("https://idp.test _assertion-42", until));
        assertTrue(second.checkAndRecord("https://idp.test _assertion-42", until), "the second process refuses the replay");
        assertFalse(second.checkAndRecord("https://idp.test _assertion-43", until));
        String held = backing.dump();
        assertFalse(held.contains("assertion-42") || held.contains("idp.test"), held);
        assertFalse(held.contains(Long.toString(until.toEpochMilli())), "the expiry is sealed");
        // Expired entries are overwritten: the id is acceptable again once its assertion has expired.
        assertFalse(first.checkAndRecord("old", Instant.now().minusSeconds(1)));
        assertFalse(second.checkAndRecord("old", until));
    }

    @Test
    void replayCacheInAnApplicationStoreWithoutKeysStillHashesTheId() {
        Visible backing = new Visible();
        MemoryReplayCache cache = new MemoryReplayCache(backing, null);
        Instant until = Instant.now().plusSeconds(300);
        assertFalse(cache.checkAndRecord("plain-id", until));
        assertTrue(cache.checkAndRecord("plain-id", until));
        assertFalse(backing.dump().contains("plain-id"));
        assertTrue(backing.map.containsKey(CacheSeal.slot(null, MemoryReplayCache.NAMESPACE, "plain-id")));
        assertEquals(Long.toString(until.toEpochMilli()), backing.map.values().iterator().next());
    }

    /** Two processes' caches over one store, sixteen threads at a barrier, many rounds: one acceptance per id. */
    @Test
    void sharedReplayCacheAcceptsEachIdOnceAcrossInstances() throws Exception {
        MemoryCacheStore backing = new MemoryCacheStore(100_000, MemoryCacheStore.WhenFull.REFUSE);
        CacheKeyProvider keys = shared((byte) 9);
        MemoryReplayCache[] caches = {new MemoryReplayCache(backing, keys), new MemoryReplayCache(backing, keys)};
        int threads = 16;
        ExecutorService pool = Executors.newFixedThreadPool(threads);
        try {
            Instant until = Instant.now().plusSeconds(600);
            AtomicInteger wrong = new AtomicInteger();
            for (int round = 0; round < 300; round++) {
                CyclicBarrier barrier = new CyclicBarrier(threads);
                AtomicInteger accepted = new AtomicInteger();
                String id = "r" + round;
                List<Future<?>> futures = new ArrayList<>();
                for (int t = 0; t < threads; t++) {
                    MemoryReplayCache cache = caches[t % 2];
                    futures.add(pool.submit(() -> {
                        barrier.await();
                        if (!cache.checkAndRecord(id, until)) accepted.incrementAndGet();
                        return null;
                    }));
                }
                for (Future<?> future : futures) future.get();
                if (accepted.get() != 1) wrong.incrementAndGet();
            }
            assertEquals(0, wrong.get(), "rounds without exactly one acceptance");
        } finally {
            pool.shutdownNow();
        }
    }

    @Test
    void sessionIndexIsSealedAndSharedThroughOneStore() {
        Visible backing = new Visible();
        SessionIndex first = new SessionIndex(options(backing, shared((byte) 11)));
        SessionIndex second = new SessionIndex(options(backing, shared((byte) 11)));
        first.add(SessionIndex.trackedFrom("local-1", SsfTest.login("alice", "IDP-A1"), null, null));
        assertEquals(List.of("local-1"), second.byPerson("urn:uuid:alice"));
        assertEquals(List.of("local-1"), second.byEmail("ALICE@example.com"));
        assertEquals(List.of("local-1"), second.byIdpSession("IDP-A1"));
        String held = backing.dump();
        for (String secret : List.of("local-1", "alice", "IDP-A1", "example.com")) {
            assertFalse(held.contains(secret), secret + " in " + held);
        }
        assertTrue(second.contains("local-1"));
        SessionIndex.Session taken = second.take("local-1");
        assertEquals("urn:uuid:alice", taken.person);
        assertFalse(first.contains("local-1"));
        assertEquals(List.of(), first.byPerson("urn:uuid:alice"));
        assertTrue(backing.map.isEmpty(), "the lists go with their last session: " + backing.dump());
    }

    @Test
    void anEntryThatDoesNotOpenIsNoSessionAndIsDeleted() {
        Visible backing = new Visible();
        SessionIndex writer = new SessionIndex(options(backing, shared((byte) 13)));
        writer.add(SessionIndex.trackedFrom("local-2", SsfTest.login("bob", null), null, null));
        // Another key, the same index key (so the same slots): nothing opens.
        byte[] other = new byte[32];
        byte[] index = new byte[32];
        Arrays.fill(other, (byte) 99);
        Arrays.fill(index, (byte) 14);
        SessionIndex reader = new SessionIndex(options(backing, CacheKeyProvider.of(Map.of("k13", other), "k13", index)));
        assertEquals(List.of(), reader.byPerson("urn:uuid:bob"));
        assertFalse(reader.contains("local-2"));
        assertFalse(writer.contains("local-2"), "the unreadable entries were deleted");
    }

    @Test
    void lifetimesAreCheckedAtRead() throws Exception {
        SessionIndex.Options idle = new SessionIndex.Options();
        idle.idleTimeoutMs = 150;
        idle.absoluteLifetimeMs = 0;
        SessionIndex idleIndex = new SessionIndex(idle);
        idleIndex.add(SessionIndex.trackedFrom("i-1", SsfTest.login("carol", null), null, null));
        assertTrue(idleIndex.contains("i-1"));
        Thread.sleep(300);
        assertFalse(idleIndex.contains("i-1"), "idle past the timeout");
        assertEquals(List.of(), idleIndex.byPerson("urn:uuid:carol"));

        SessionIndex.Options absolute = new SessionIndex.Options();
        absolute.idleTimeoutMs = 0;
        absolute.absoluteLifetimeMs = 150;
        SessionIndex absoluteIndex = new SessionIndex(absolute);
        absoluteIndex.add(SessionIndex.trackedFrom("a-1", SsfTest.login("dave", null), null, null));
        assertTrue(absoluteIndex.contains("a-1"));
        Thread.sleep(300);
        assertFalse(absoluteIndex.contains("a-1"), "older than the absolute lifetime");

        SessionIndex.Options off = new SessionIndex.Options();
        off.idleTimeoutMs = 0;
        off.absoluteLifetimeMs = 0;
        SessionIndex offIndex = new SessionIndex(off);
        offIndex.add(SessionIndex.trackedFrom("o-1", SsfTest.login("erin", null), null, null));
        Thread.sleep(200);
        assertTrue(offIndex.contains("o-1"), "0 is off");

        SessionIndex natural = new SessionIndex();
        natural.add(SessionIndex.trackedFrom("n-1", SsfTest.login("finn", null), null, Instant.now().minusSeconds(1)));
        assertFalse(natural.contains("n-1"), "past the assertion's session");
        SessionIndex defaults = new SessionIndex();
        defaults.add(SessionIndex.trackedFrom("d-1", SsfTest.login("gail", null), null, null));
        assertTrue(defaults.contains("d-1"), "the defaults keep a fresh session");
        assertThrows(WsFedError.class, () -> {
            SessionIndex.Options bad = new SessionIndex.Options();
            bad.idleTimeoutMs = -1;
            new SessionIndex(bad);
        });
    }

    @Test
    void configurationCarriesTheLifetimes() {
        Map<String, Object> base = new LinkedHashMap<>();
        base.put("realm", "https://rp.test/");
        base.put("replyUrl", "https://rp.test/wsfed");
        base.put("idpMetadata", "<EntityDescriptor/>");
        Resolved plain = Config.resolve(base, null);
        assertEquals(0, plain.tokenCacheIdleTimeoutSec, "the idle timeout is off by default");
        assertEquals(2_592_000, plain.tokenCacheAbsoluteLifetimeSec);
        Map<String, Object> set = new LinkedHashMap<>(base);
        set.put("tokenCache", Map.of("idleTimeoutSec", 600, "absoluteLifetimeSec", 3600));
        Resolved chosen = Config.resolve(set, null);
        assertEquals(600, chosen.tokenCacheIdleTimeoutSec);
        assertEquals(3600, chosen.tokenCacheAbsoluteLifetimeSec);
        SessionIndex.Options options = SessionIndex.Options.from(chosen);
        assertEquals(600_000, options.idleTimeoutMs);
        assertEquals(0, new SessionIndex.Options().idleTimeoutMs);
        Map<String, Object> zero = new LinkedHashMap<>(base);
        zero.put("tokenCache", Map.of("absoluteLifetimeSec", 0));
        assertEquals(0, Config.resolve(zero, null).tokenCacheAbsoluteLifetimeSec, "0 is a legal value");
        assertEquals(3_600_000, options.absoluteLifetimeMs);
        Map<String, Object> negative = new LinkedHashMap<>(base);
        negative.put("tokenCache", Map.of("idleTimeoutSec", -5));
        assertThrows(WsFedError.class, () -> Config.resolve(negative, null));
        Map<String, Object> notObject = new LinkedHashMap<>(base);
        notObject.put("tokenCache", "yes");
        assertThrows(WsFedError.class, () -> Config.resolve(notObject, null));
    }

    /**
     * Each Shared Signals event, received by one process, removes exactly the
     * sessions it names from the index a second process wrote, through the
     * store they share.
     */
    @Test
    void eachEventRemovesExactlyItsSessionsAcrossTwoProcesses() throws Exception {
        record Case(String event, Map<String, Object> subject, List<String> ended, List<String> endOn) {}
        String alice = "urn:uuid:alice";
        List<Case> cases = new ArrayList<>();
        cases.add(new Case("session_revoked", null, List.of("L-a1"), null));
        for (String name : List.of("sessions_revoked", "account_disabled", "account_purged", "credential_compromise")) {
            cases.add(new Case(name, null, List.of("L-a1", "L-a2"), null));
        }
        List<String> strict = new ArrayList<>(Events.DEFAULT_ENDING_EVENTS);
        for (String name : List.of("credential_change", "token_claims_change", "identifier_changed")) {
            cases.add(new Case(name, null, List.of(), null));
            strict.add(Events.EVENT.get(name));
        }
        for (String name : List.of("credential_change", "token_claims_change", "identifier_changed")) {
            cases.add(new Case(name, null, List.of("L-a1", "L-a2"), strict));
        }
        for (Case one : cases) {
            try (SsfTest.Stub stub = SsfTest.Stub.start()) {
                MemoryCacheStore backing = new MemoryCacheStore();
                SessionIndex writerIndex = new SessionIndex(options(backing, shared((byte) 21)));
                SessionIndex pollerIndex = new SessionIndex(options(backing, shared((byte) 21)));
                SignalsReceiver writer = receiver(stub, writerIndex, null, new ArrayList<>());
                List<List<String>> ended = new ArrayList<>();
                SignalsReceiver poller = receiver(stub, pollerIndex, one.endOn(), ended);
                writer.track("L-a1", SsfTest.login("alice", "IDP-A1"));
                writer.track("L-a2", SsfTest.login("alice", "IDP-A2"));
                writer.track("L-b1", SsfTest.login("bob", "IDP-B1"));
                Map<String, Object> subject = "session_revoked".equals(one.event())
                        ? SsfTest.complex(stub.url, alice, "IDP-A1")
                        : Map.of("format", "iss_sub", "iss", stub.url, "sub", alice);
                stub.set(Events.EVENT.get(one.event()), subject, null, null, null);
                poller.pollOnce();
                String label = one.event() + (one.endOn() == null ? "" : " (in endOn)");
                assertEquals(one.ended().isEmpty() ? List.of() : List.of(one.ended()), ended, label);
                for (String id : List.of("L-a1", "L-a2", "L-b1")) {
                    assertEquals(!one.ended().contains(id), writer.isTracked(id), label + ": " + id + " in the writer's index");
                }
            }
        }
    }

    /**
     * Under the defaults, a session the application never touched since a
     * sign-in more than 24 hours ago is still found, and ended, by a
     * revocation event received by another process.
     */
    @Test
    void anUntouchedEntryIsStillRevokedAfterADayUnderTheDefaults() throws Exception {
        try (SsfTest.Stub stub = SsfTest.Stub.start()) {
            MemoryCacheStore backing = new MemoryCacheStore();
            CacheKeyProvider keys = shared((byte) 51);
            SessionIndex writerIndex = new SessionIndex(options(backing, keys));
            SessionIndex pollerIndex = new SessionIndex(options(backing, keys));
            SignalsReceiver writer = receiver(stub, writerIndex, null, new ArrayList<>());
            List<List<String>> ended = new ArrayList<>();
            SignalsReceiver poller = receiver(stub, pollerIndex, null, ended);
            writer.track("L-old", SsfTest.login("ivan", null));
            writer.track("L-other", SsfTest.login("judy", null));
            // Back-date the sign-in by 25 hours, as a store would hold it a day later.
            String slot = CacheSeal.slot(keys, SessionIndex.NAMESPACE, "L-old");
            String raw = backing.get(slot);
            Map<String, Object> entry = Json.object(Json.parse(new String(
                    CacheSeal.open(keys, SessionIndex.NAMESPACE, slot, raw).plaintext(), StandardCharsets.UTF_8)));
            long dayAgo = System.currentTimeMillis() - 25L * 3_600_000L;
            entry.put("createdAt", dayAgo);
            entry.put("lastUsedAt", dayAgo);
            assertTrue(backing.compareAndSet(slot, raw, CacheSeal.seal(keys, SessionIndex.NAMESPACE, slot,
                    Json.stringify(entry).getBytes(StandardCharsets.UTF_8))));
            stub.set(Events.EVENT.get("account_disabled"), Map.of("format", "iss_sub", "iss", stub.url, "sub", "urn:uuid:ivan"), null, null, null);
            poller.pollOnce();
            assertEquals(List.of(List.of("L-old")), ended, "the untouched session was found");
            assertFalse(writer.isTracked("L-old"));
            assertTrue(writer.isTracked("L-other"));
        }
    }

    @Test
    void identifierChangedIsRequestedOnlyWhenEndOnNamesIt() throws Exception {
        String changed = Events.EVENT.get("identifier_changed");
        assertFalse(Events.DEFAULT_EVENTS_REQUESTED.contains(changed));
        assertFalse(Events.DEFAULT_ENDING_EVENTS.contains(changed));
        SignalsReceiver.Options plain = new SignalsReceiver.Options();
        assertFalse(new SignalsReceiver("https://ssf.test", (ids, event) -> { }, plain).eventsRequested().contains(changed));
        SignalsReceiver.Options ending = new SignalsReceiver.Options();
        List<String> endOn = new ArrayList<>(Events.DEFAULT_ENDING_EVENTS);
        endOn.add(changed);
        ending.endOn = endOn;
        assertTrue(new SignalsReceiver("https://ssf.test", (ids, event) -> { }, ending).eventsRequested().contains(changed));
    }

    /** Two keys, the second current, and one index key: what a process holds after a rotation. */
    private static CacheKeyProvider rotated(boolean hasNew) {
        byte[] old = new byte[32];
        byte[] fresh = new byte[32];
        byte[] index = new byte[32];
        Arrays.fill(old, (byte) 61);
        Arrays.fill(fresh, (byte) 62);
        Arrays.fill(index, (byte) 63);
        return hasNew
                ? CacheKeyProvider.of(Map.of("old", old, "new", fresh), "new", index)
                : CacheKeyProvider.of(Map.of("old", old), "old", index);
    }

    /** A process that has not yet received a rotated key keeps the entries sealed with it, and still finds them. */
    @Test
    void aProcessWithoutTheNewKidKeepsTheEntries() {
        MemoryCacheStore backing = new MemoryCacheStore();
        SessionIndex rotatedIndex = new SessionIndex(options(backing, rotated(true)));
        SessionIndex lagging = new SessionIndex(options(backing, rotated(false)));
        rotatedIndex.add(SessionIndex.trackedFrom("R-1", SsfTest.login("kim", "IDP-K1"), null, null));
        int held = backing.size();
        assertTrue(lagging.contains("R-1"), "tracked, though not readable here");
        assertEquals(List.of(), lagging.byPerson("urn:uuid:kim"), "the list is sealed with the new kid too");
        assertEquals(held, backing.size(), "nothing deleted");
        assertTrue(rotatedIndex.contains("R-1"));
        assertEquals(List.of("R-1"), rotatedIndex.byPerson("urn:uuid:kim"));
        // A session the lagging process wrote under the old kid is read by both.
        lagging.add(SessionIndex.trackedFrom("R-2", SsfTest.login("lee", null), null, null));
        assertEquals(List.of("R-2"), rotatedIndex.byPerson("urn:uuid:lee"));
    }

    /**
     * A sign-in in a process that cannot read the person's list (sealed with
     * a rotated key it does not hold yet) is refused, and nothing of it is
     * left in the store.
     */
    @Test
    void aSignInThatCannotBeListedIsRefusedAndNothingIsWritten() {
        Visible backing = new Visible();
        SessionIndex rotatedIndex = new SessionIndex(options(backing, rotated(true)));
        SessionIndex lagging = new SessionIndex(options(backing, rotated(false)));
        rotatedIndex.add(SessionIndex.trackedFrom("N-1", SsfTest.login("noor", "IDP-N1"), null, null));
        Map<String, String> before = new LinkedHashMap<>(backing.map);
        WsFedError err = assertThrows(WsFedError.class,
                () -> lagging.add(SessionIndex.trackedFrom("N-2", SsfTest.login("noor", "IDP-N2"), null, null)));
        assertEquals("cache", err.code);
        assertTrue(err.getMessage().contains("retry"), err.getMessage());
        assertFalse(err.getMessage().contains("noor") || err.getMessage().contains("N-2"), err.getMessage());
        assertEquals(before, backing.map, "nothing half-written");
        assertFalse(rotatedIndex.contains("N-2"));
        assertEquals(List.of("N-1"), rotatedIndex.byPerson("urn:uuid:noor"));
        assertEquals(List.of(), rotatedIndex.byIdpSession("IDP-N2"));
    }

    /** A session the default store finds expired at a read leaves its lists too. */
    @Test
    void aSessionExpiredAtAReadLeavesItsLists() throws Exception {
        SessionIndex index = new SessionIndex();
        index.add(SessionIndex.trackedFrom("X-1", SsfTest.login("omar", "IDP-X1"), null, Instant.now().plusMillis(150)));
        Field storeField = SessionIndex.class.getDeclaredField("store");
        Field listsField = SessionIndex.class.getDeclaredField("lists");
        Field keysField = SessionIndex.class.getDeclaredField("keys");
        storeField.setAccessible(true);
        listsField.setAccessible(true);
        keysField.setAccessible(true);
        MemoryCacheStore store = (MemoryCacheStore) storeField.get(index);
        MemoryCacheStore lists = (MemoryCacheStore) listsField.get(index);
        assertEquals(3, lists.size());
        Thread.sleep(300);
        // Straight to the store, not through the index, so only the store's listener can unlist it.
        assertNull(store.get(CacheSeal.slot((CacheKeyProvider) keysField.get(index), SessionIndex.NAMESPACE, "X-1")));
        assertEquals(0, store.size());
        assertEquals(0, lists.size(), "the lists went with the expired session");
    }

    /** A key provider that cannot answer deletes nothing: the error propagates and the entries stay. */
    @Test
    void aProviderThatThrowsDeletesNothing() {
        MemoryCacheStore backing = new MemoryCacheStore();
        CacheKeyProvider good = shared((byte) 71);
        CacheKeyProvider failing = new CacheKeyProvider() {
            @Override public CacheKey current() { return good.current(); }
            @Override public javax.crypto.SecretKey byId(String kid) { throw new IllegalStateException("key service unreachable"); }
            @Override public javax.crypto.SecretKey indexKey() { return good.indexKey(); }
        };
        SessionIndex writer = new SessionIndex(options(backing, good));
        SessionIndex broken = new SessionIndex(options(backing, failing));
        writer.add(SessionIndex.trackedFrom("F-1", SsfTest.login("mia", null), null, null));
        int held = backing.size();
        assertThrows(IllegalStateException.class, () -> broken.byPerson("urn:uuid:mia"));
        assertThrows(IllegalStateException.class, () -> broken.contains("F-1"));
        assertEquals(held, backing.size());
        assertEquals(List.of("F-1"), writer.byPerson("urn:uuid:mia"));
        MemoryReplayCache replay = new MemoryReplayCache(backing, good);
        MemoryReplayCache brokenReplay = new MemoryReplayCache(backing, failing);
        Instant until = Instant.now().plusSeconds(300);
        assertFalse(replay.checkAndRecord("F-assertion", until));
        assertThrows(IllegalStateException.class, () -> brokenReplay.checkAndRecord("F-assertion", until));
        assertTrue(replay.checkAndRecord("F-assertion", until), "still recorded");
    }

    /** An assertion recorded under a key another process lacks, or an entry changed in the store, is refused. */
    @Test
    void anUnreadableReplayEntryCountsAsRecorded() {
        MemoryCacheStore backing = new MemoryCacheStore();
        MemoryReplayCache rotatedCache = new MemoryReplayCache(backing, rotated(true));
        MemoryReplayCache lagging = new MemoryReplayCache(backing, rotated(false));
        Instant until = Instant.now().plusSeconds(300);
        assertFalse(rotatedCache.checkAndRecord("idp A-1", until));
        assertTrue(lagging.checkAndRecord("idp A-1", until), "missing kid: already recorded");
        assertTrue(rotatedCache.checkAndRecord("idp A-1", until));
        Visible visible = new Visible();
        CacheKeyProvider keys = shared((byte) 81);
        MemoryReplayCache cache = new MemoryReplayCache(visible, keys);
        assertFalse(cache.checkAndRecord("idp A-2", until));
        visible.map.replaceAll((slot, value) -> "{\"v\":1,\"kid\":\"k81\",\"nonce\":\"AAAAAAAAAAAAAAAA\",\"ct\":\"AAAA\"}");
        assertTrue(cache.checkAndRecord("idp A-2", until), "a changed entry: already recorded");
        Visible plainStore = new Visible();
        MemoryReplayCache plain = new MemoryReplayCache(plainStore, null);
        assertFalse(plain.checkAndRecord("idp A-3", until));
        plainStore.map.replaceAll((slot, value) -> "not a number");
        assertTrue(plain.checkAndRecord("idp A-3", until), "plaintext that does not parse: already recorded");
    }

    /**
     * Under eviction, every session the index still holds is found by each of
     * its fields, and an evicted session leaves its lists, so the lists never
     * outgrow three per live session.
     */
    @Test
    void evictedSessionsLeaveTheirListsAndLiveOnesStayFindable() throws Exception {
        SessionIndex index = new SessionIndex(20);
        for (int i = 0; i < 200; i++) {
            SessionIndex.Session session = new SessionIndex.Session();
            session.localId = "E-" + i;
            session.person = "urn:uuid:p" + (i % 7);
            session.email = "e" + i + "@example.com";
            session.idpSession = "S-" + i;
            index.add(session);
        }
        int live = 0;
        for (int i = 0; i < 200; i++) {
            String id = "E-" + i;
            if (!index.contains(id)) continue;
            live++;
            assertTrue(index.byPerson("urn:uuid:p" + (i % 7)).contains(id), id);
            assertEquals(List.of(id), index.byEmail("e" + i + "@example.com"));
            assertEquals(List.of(id), index.byIdpSession("S-" + i));
        }
        assertEquals(20, live);
        Field field = SessionIndex.class.getDeclaredField("lists");
        field.setAccessible(true);
        int lists = ((MemoryCacheStore) field.get(index)).size();
        assertTrue(lists <= 20 * 2 + 7, "lists held: " + lists);
    }

    /** Sign-outs and revocations racing across two instances over one store leave no session behind. */
    @Test
    void revocationRacingSignInAndSignOut() throws Exception {
        MemoryCacheStore backing = new MemoryCacheStore();
        SessionIndex a = new SessionIndex(options(backing, shared((byte) 31)));
        SessionIndex b = new SessionIndex(options(backing, shared((byte) 31)));
        int threads = 8;
        ExecutorService pool = Executors.newFixedThreadPool(threads);
        try {
            AtomicInteger leftover = new AtomicInteger();
            for (int round = 0; round < 200; round++) {
                CyclicBarrier barrier = new CyclicBarrier(threads);
                String person = "urn:uuid:p" + round;
                List<Future<?>> futures = new ArrayList<>();
                for (int t = 0; t < threads; t++) {
                    int me = t;
                    futures.add(pool.submit(() -> {
                        SessionIndex.Session session = new SessionIndex.Session();
                        session.localId = "x" + me;
                        session.person = person;
                        (me % 2 == 0 ? a : b).add(session);
                        barrier.await();
                        if (me % 2 == 0) {
                            for (String id : b.byPerson(person)) b.remove(id);
                        } else {
                            a.remove("x" + me);
                        }
                        return null;
                    }));
                }
                for (Future<?> future : futures) future.get();
                for (String id : a.byPerson(person)) a.remove(id);
                if (!b.byPerson(person).isEmpty()) leftover.incrementAndGet();
                for (int t = 0; t < threads; t++) a.remove("x" + t);
            }
            assertEquals(0, leftover.get());
            assertEquals(0, backing.size(), "every list went with its sessions");
        } finally {
            pool.shutdownNow();
        }
    }

    @Test
    void nothingSecretIsPrinted() throws Exception {
        WsFedLogin who = SsfTest.login("hana", "IDP-SECRET-SESSION");
        who.requestId = "request-secret";
        who.relayState = "/relay-secret";
        String login = who.toString();
        for (String secret : List.of("hana", "IDP-SECRET-SESSION", who.assertionId, "request-secret", "relay-secret")) {
            assertFalse(login.contains(secret), secret + " in " + login);
        }
        SessionIndex.Session session = SessionIndex.trackedFrom("local-secret", who, null, null);
        assertFalse(session.toString().contains("local-secret") || session.toString().contains("hana"), session.toString());
        RelyingParty.LoginRequest request = new RelyingParty.LoginRequest("id-secret", "https://idp/?wctx=id-secret", "id=id-secret");
        assertFalse(request.toString().contains("id-secret"));
        SignalsReceiver.SignalEvent event = new SignalsReceiver.SignalEvent();
        event.type = "t";
        event.subject = Map.of("person", "urn:uuid:hana");
        event.sessions = List.of("local-secret");
        assertFalse(event.toString().contains("hana") || event.toString().contains("local-secret"), event.toString());
        CacheKeyProvider keys = shared((byte) 41);
        String printed = keys + " " + keys.current() + " " + new MemoryReplayCache() + " " + new SessionIndex() + " "
                + new MemoryCacheStore() + " " + new SessionIndex.Options();
        assertFalse(printed.contains("[B@") || printed.contains(CacheSeal.b64(keys.current().key().getEncoded())), printed);
        assertTrue(printed.contains("<redacted>"));
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(2048);
        Resolved config = new Resolved();
        config.privateKey = generator.generateKeyPair().getPrivate();
        config.ssfClientKey = "-----BEGIN PRIVATE KEY-----\nSECRETPEM\n-----END PRIVATE KEY-----";
        String resolved = config.toString();
        assertTrue(resolved.contains("privateKey=<redacted>"), resolved);
        assertFalse(resolved.contains("SECRETPEM") || resolved.contains("private exponent"), resolved);
        MemoryReplayCache cache = new MemoryReplayCache();
        cache.checkAndRecord("replayed-secret-id", Instant.now().plusSeconds(60));
        assertTrue(cache.checkAndRecord("replayed-secret-id", Instant.now().plusSeconds(60)));
        Field field = MemoryReplayCache.class.getDeclaredField("store");
        field.setAccessible(true);
        assertFalse(String.valueOf(field.get(cache)).contains("replayed-secret-id"));
    }

    private static SessionIndex.Options options(CacheStore store, CacheKeyProvider keys) {
        SessionIndex.Options options = new SessionIndex.Options();
        options.store = store;
        options.keys = keys;
        return options;
    }

    private static SignalsReceiver receiver(SsfTest.Stub stub, SessionIndex index, List<String> endOn, List<List<String>> ended)
            throws Exception {
        SignalsReceiver.Options options = new SignalsReceiver.Options();
        options.pollIntervalMs = 60_000;
        options.log = new SsfTest.Quiet();
        options.sessionIndex = index;
        options.endOn = endOn;
        options.addSubjects = false;
        SignalsReceiver out = new SignalsReceiver(stub.url, (ids, event) -> ended.add(List.copyOf(ids)), options);
        out.start();
        out.stop();
        return out;
    }
}
