// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

package com.iyasec.wsfed;

import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.Arrays;

/**
 * The accepted assertion ids (docs/token-cache.md). By default it is this
 * process's memory, sealed under a random key made when the cache is built;
 * {@link #MemoryReplayCache(CacheStore, CacheKeyProvider)} puts it in a store
 * several processes share, so an assertion accepted by one is refused by all.
 *
 * <p>Each id is kept under its slot (HMAC-SHA-256 under the provider's index
 * key), never as itself, until the assertion's own expiry; no idle timeout or
 * absolute lifetime shortens that, because forgetting a live assertion early
 * would accept it a second time. An entry this process cannot read counts as
 * already recorded. The insert is one compare-and-set, so two
 * requests carrying the same assertion at once cannot both be accepted.
 */
public final class MemoryReplayCache {
    /** The namespace of this cache's slots and envelopes. */
    public static final String NAMESPACE = "wsfed-replay";
    private static final System.Logger LOG = System.getLogger(MemoryReplayCache.class.getName());

    private final CacheStore store;
    private final CacheKeyProvider keys;

    /** At most 10000 live assertions in this process's memory. */
    public MemoryReplayCache() {
        this(10_000);
    }

    /**
     * @param max the most live assertions held; another is refused
     */
    public MemoryReplayCache(int max) {
        this.store = new MemoryCacheStore(max, MemoryCacheStore.WhenFull.REFUSE);
        this.keys = CacheKeyProvider.random();
    }

    /**
     * A replay cache in an application's store.
     *
     * @param store the store, often shared by several processes
     * @param keys the key provider every process sharing the store holds;
     *     null keeps the entries' values in plaintext (each id is still kept
     *     only as its SHA-256 slot) and logs one warning
     */
    public MemoryReplayCache(CacheStore store, CacheKeyProvider keys) {
        if (store == null) throw new WsFedError("config", "a replay cache needs a store");
        this.store = store;
        this.keys = keys;
        if (keys == null) {
            LOG.log(System.Logger.Level.WARNING,
                    "the replay cache's store has no CacheKeyProvider: its entries are kept in plaintext; "
                            + "pass one to new MemoryReplayCache(store, keys)");
        }
    }

    /**
     * Records an assertion id unless it is already live.
     *
     * @param assertionId the id (the relying party passes the issuer and the id)
     * @param expiresAt when the assertion stops being acceptable
     * @return true when this id is already live
     */
    public boolean checkAndRecord(String assertionId, Instant expiresAt) {
        String slot = CacheSeal.slot(keys, NAMESPACE, assertionId);
        long until = expiresAt.toEpochMilli();
        String value = encode(slot, until);
        while (true) {
            String held = store.get(slot);
            if (held != null && decode(slot, held) > System.currentTimeMillis()) return true;
            if (store.compareAndSet(slot, held, value, until)) return false;
        }
    }

    private String encode(String slot, long until) {
        String text = Long.toString(until);
        if (keys == null) return text;
        byte[] plain = text.getBytes(StandardCharsets.UTF_8);
        try {
            return CacheSeal.seal(keys, NAMESPACE, slot, plain);
        } finally {
            Arrays.fill(plain, (byte) 0);
        }
    }

    /**
     * The expiry an entry holds. An entry this process cannot read (sealed
     * with a key it does not hold, changed, or not a number) counts as
     * already recorded, for as long as the store keeps it: refusing an
     * assertion that may have been accepted is the safe answer.
     */
    private long decode(String slot, String held) {
        String text = held;
        if (keys != null) {
            CacheSeal.Opened opened = CacheSeal.open(keys, NAMESPACE, slot, held);
            if (opened.status() != CacheSeal.Status.OPENED) return Long.MAX_VALUE;
            byte[] plain = opened.plaintext();
            text = new String(plain, StandardCharsets.UTF_8);
            Arrays.fill(plain, (byte) 0);
        }
        try {
            return Long.parseLong(text);
        } catch (NumberFormatException err) {
            Caught.warn(err);
            return Long.MAX_VALUE;
        }
    }

    @Override
    public String toString() {
        return "MemoryReplayCache[store=" + store + ", sealed=" + (keys != null) + ", keys=<redacted>]";
    }
}
