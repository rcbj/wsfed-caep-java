// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT
package com.iyasec.wsfed;

/**
 * Where the replay cache and the Shared Signals session index keep their
 * entries (docs/token-cache.md). Every key is a slot ({@link CacheSeal#slot}),
 * never a raw assertion id, session id, person or address, and every value is
 * an opaque string: a sealed envelope when the cache has a
 * {@link CacheKeyProvider}, plaintext when an application store has none.
 *
 * <p>The default is {@link MemoryCacheStore}. An application that runs
 * several processes supplies a shared store (Redis, SQL) through this
 * interface; the library depends on none of them.
 */
public interface CacheStore {
    /**
     * The value in a slot.
     *
     * @param slot the slot
     * @return the value, or null when there is none or it has expired
     */
    String get(String slot);

    /**
     * Writes a value.
     *
     * @param slot the slot
     * @param value the value
     * @param expiresAtMs when the store may forget it (epoch milliseconds),
     *     or 0 when the entry has no natural expiry; a shared store may use
     *     it as a time-to-live
     */
    void put(String slot, String value, long expiresAtMs);

    /**
     * Forgets a slot. Removing a slot that is not there is not an error.
     *
     * @param slot the slot
     */
    void remove(String slot);

    /**
     * Replaces the value in a slot only when it still holds {@code expected}.
     * {@code expected == null} means the slot must be empty (an insert);
     * {@code next == null} means remove it.
     *
     * <p>The default is a get, a compare and a put under this object's
     * monitor: atomic within one process, NOT across processes. A shared
     * store overrides it with the store's own conditional write (Redis
     * {@code WATCH}/{@code SET NX}, SQL {@code UPDATE ... WHERE value = ?}).
     *
     * @param slot the slot
     * @param expected the value it must hold, or null for empty
     * @param next the new value, or null to remove
     * @param expiresAtMs as for {@link #put}
     * @return true when the slot held {@code expected} and now holds {@code next}
     */
    default boolean compareAndSet(String slot, String expected, String next, long expiresAtMs) {
        synchronized (this) {
            String now = get(slot);
            if (expected == null ? now != null : !expected.equals(now)) return false;
            if (next == null) {
                if (now != null) remove(slot);
            } else {
                put(slot, next, expiresAtMs);
            }
            return true;
        }
    }

    /**
     * {@link #compareAndSet(String, String, String, long)} for an entry with
     * no natural expiry.
     *
     * @param slot the slot
     * @param expected the value it must hold, or null for empty
     * @param next the new value, or null to remove
     * @return true when the slot held {@code expected} and now holds {@code next}
     */
    default boolean compareAndSet(String slot, String expected, String next) {
        return compareAndSet(slot, expected, next, 0);
    }
}
