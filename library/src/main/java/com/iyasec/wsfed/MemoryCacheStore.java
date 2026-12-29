// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT
package com.iyasec.wsfed;

import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * The default {@link CacheStore}: this process's memory, bounded at insert.
 * Every operation holds this object's monitor, so {@link #compareAndSet} is
 * atomic. No timer runs: an expired entry is answered as absent when it is
 * read, and swept only when an insert finds the store full.
 */
public final class MemoryCacheStore implements CacheStore {
    /** What an insert into a full store does once the expired entries are gone. */
    public enum WhenFull {
        /** Refuse the insert: a replay cache must not forget a live assertion. */
        REFUSE,
        /** Forget the oldest entry, as the session index always has. */
        EVICT_OLDEST
    }

    private record Entry(String value, long expiresAtMs) {
        boolean expired(long now) {
            return expiresAtMs > 0 && expiresAtMs <= now;
        }

        @Override
        public String toString() {
            return "Entry[value=<redacted>, expiresAtMs=" + expiresAtMs + "]";
        }
    }

    private final int max;
    private final WhenFull whenFull;
    private final Map<String, Entry> entries = new LinkedHashMap<>();

    /** A store of at most 100000 entries that forgets the oldest when full. */
    public MemoryCacheStore() {
        this(100_000, WhenFull.EVICT_OLDEST);
    }

    /**
     * @param max the most entries it holds
     * @param whenFull what an insert into a full store does
     */
    public MemoryCacheStore(int max, WhenFull whenFull) {
        if (max < 1) throw new WsFedError("config", "a cache store holds at least one entry");
        this.max = max;
        this.whenFull = whenFull == null ? WhenFull.EVICT_OLDEST : whenFull;
    }

    @Override
    public synchronized String get(String slot) {
        Entry entry = slot == null ? null : entries.get(slot);
        if (entry == null) return null;
        if (entry.expired(System.currentTimeMillis())) {
            entries.remove(slot);
            return null;
        }
        return entry.value;
    }

    @Override
    public synchronized void put(String slot, String value, long expiresAtMs) {
        if (slot == null || value == null) return;
        // A rewrite moves the entry to the newest end, so eviction takes the
        // entry least recently written.
        if (entries.remove(slot) == null) makeRoom();
        entries.put(slot, new Entry(value, expiresAtMs));
    }

    @Override
    public synchronized void remove(String slot) {
        if (slot != null) entries.remove(slot);
    }

    @Override
    public synchronized boolean compareAndSet(String slot, String expected, String next, long expiresAtMs) {
        if (slot == null) return false;
        String now = get(slot);
        if (expected == null ? now != null : !expected.equals(now)) return false;
        if (next == null) {
            entries.remove(slot);
        } else {
            put(slot, next, expiresAtMs);
        }
        return true;
    }

    /**
     * How many entries are held, expired ones included until they are read
     * or swept.
     *
     * @return the number of entries
     */
    public synchronized int size() {
        return entries.size();
    }

    private void makeRoom() {
        if (entries.size() < max) return;
        long now = System.currentTimeMillis();
        Iterator<Map.Entry<String, Entry>> it = entries.entrySet().iterator();
        while (it.hasNext()) {
            if (it.next().getValue().expired(now)) it.remove();
        }
        if (entries.size() < max) return;
        if (whenFull == WhenFull.REFUSE) {
            throw new WsFedError("replay", "the cache holds " + max + " live entries and cannot record another");
        }
        while (entries.size() >= max) entries.remove(entries.keySet().iterator().next());
    }

    @Override
    public String toString() {
        return "MemoryCacheStore[max=" + max + ", whenFull=" + whenFull + ", entries=<redacted>]";
    }
}
