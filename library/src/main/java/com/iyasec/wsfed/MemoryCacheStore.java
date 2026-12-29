// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT
package com.iyasec.wsfed;

import java.util.ArrayList;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.function.BiConsumer;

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
    private final BiConsumer<String, String> onEvict;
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
        this(max, whenFull, null);
    }

    /**
     * @param max the most entries it holds
     * @param whenFull what an insert into a full store does
     * @param onEvict told the slot and value of every entry a read finds
     *     expired, an insert sweeps (expired) or evicts (oldest), after this
     *     store's monitor is released,
     *     so it may call back into the store; null for none
     */
    public MemoryCacheStore(int max, WhenFull whenFull, BiConsumer<String, String> onEvict) {
        if (max < 1) throw new WsFedError("config", "a cache store holds at least one entry");
        this.max = max;
        this.whenFull = whenFull == null ? WhenFull.EVICT_OLDEST : whenFull;
        this.onEvict = onEvict;
    }

    @Override
    public String get(String slot) {
        List<String[]> gone = new ArrayList<>();
        String out;
        synchronized (this) {
            out = getLocked(slot, gone);
        }
        tell(gone);
        return out;
    }

    private String getLocked(String slot, List<String[]> gone) {
        Entry entry = slot == null ? null : entries.get(slot);
        if (entry == null) return null;
        if (entry.expired(System.currentTimeMillis())) {
            entries.remove(slot);
            if (onEvict != null) gone.add(new String[] {slot, entry.value});
            return null;
        }
        return entry.value;
    }

    @Override
    public void put(String slot, String value, long expiresAtMs) {
        if (slot == null || value == null) return;
        List<String[]> gone = new ArrayList<>();
        synchronized (this) {
            putLocked(slot, value, expiresAtMs, gone);
        }
        tell(gone);
    }

    private void putLocked(String slot, String value, long expiresAtMs, List<String[]> gone) {
        // A rewrite moves the entry to the newest end, so eviction takes the
        // entry least recently written.
        if (entries.remove(slot) == null) makeRoom(gone);
        entries.put(slot, new Entry(value, expiresAtMs));
    }

    @Override
    public synchronized void remove(String slot) {
        if (slot != null) entries.remove(slot);
    }

    @Override
    public boolean compareAndSet(String slot, String expected, String next, long expiresAtMs) {
        if (slot == null) return false;
        List<String[]> gone = new ArrayList<>();
        boolean set;
        synchronized (this) {
            String now = getLocked(slot, gone);
            set = expected == null ? now == null : expected.equals(now);
            if (set && next == null) {
                entries.remove(slot);
            } else if (set) {
                putLocked(slot, next, expiresAtMs, gone);
            }
        }
        tell(gone);
        return set;
    }

    private void tell(List<String[]> gone) {
        if (onEvict == null) return;
        for (String[] entry : gone) {
            try {
                onEvict.accept(entry[0], entry[1]);
            } catch (RuntimeException err) {
                // The insert has happened; a listener's failure is recorded, not thrown.
                Caught.warn(err);
            }
        }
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

    private void makeRoom(List<String[]> gone) {
        if (entries.size() < max) return;
        long now = System.currentTimeMillis();
        Iterator<Map.Entry<String, Entry>> it = entries.entrySet().iterator();
        while (it.hasNext()) {
            Map.Entry<String, Entry> entry = it.next();
            if (entry.getValue().expired(now)) {
                if (onEvict != null) gone.add(new String[] {entry.getKey(), entry.getValue().value});
                it.remove();
            }
        }
        if (entries.size() < max) return;
        if (whenFull == WhenFull.REFUSE) {
            throw new WsFedError("replay", "the cache holds " + max + " live entries and cannot record another");
        }
        while (entries.size() >= max) {
            String oldest = entries.keySet().iterator().next();
            Entry entry = entries.remove(oldest);
            if (onEvict != null) gone.add(new String[] {oldest, entry.value});
        }
    }

    @Override
    public String toString() {
        return "MemoryCacheStore[max=" + max + ", whenFull=" + whenFull + ", entries=<redacted>]";
    }
}
