// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

package com.iyasec.wsfed.ssf;

import com.iyasec.wsfed.CacheKeyProvider;
import com.iyasec.wsfed.CacheSeal;
import com.iyasec.wsfed.CacheStore;
import com.iyasec.wsfed.Caught;
import com.iyasec.wsfed.Json;
import com.iyasec.wsfed.MemoryCacheStore;
import com.iyasec.wsfed.Resolved;
import com.iyasec.wsfed.WsFedError;
import com.iyasec.wsfed.WsFedLogin;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * Which local sessions belong to which person and which identity-provider
 * session (docs/token-cache.md).
 *
 * <p>Every entry is kept in a {@link CacheStore} under a slot (HMAC-SHA-256 of
 * the local session id, the person, the address or the identity-provider
 * session under the provider's index key), never under the value itself, and
 * every value is a sealed envelope. The default store is this process's
 * memory with a random key made when the index is built; an application that
 * runs several processes gives every one the same shared store and key
 * provider, so a Shared Signals event received by one removes the session for
 * all.
 *
 * <p>An entry is forgotten when the assertion's session ends
 * ({@code SessionNotOnOrAfter}), when it has not been used for the idle
 * timeout (off by default), or when it is older than the absolute lifetime, all checked when
 * it is read; no timer runs. {@link #active} is what marks it used.
 */
public final class SessionIndex {
    public static final String DEFAULT_SUBJECT_ATTRIBUTE = "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/nameidentifier";
    public static final List<String> MAIL_ATTRIBUTES = List.of(
            "urn:oid:0.9.2342.19200300.100.1.3",
            "mail",
            "email",
            "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress");
    /** The namespace of the local session entries. */
    public static final String NAMESPACE = "wsfed-session";
    /**
     * The default idle timeout: 0, off. An entry the application never
     * touches must still be found by a revocation event; an application that
     * calls {@link #contains} on each request may turn it on.
     */
    public static final long DEFAULT_IDLE_TIMEOUT_MS = 0L;
    /** The default absolute lifetime, 30 days. */
    public static final long DEFAULT_ABSOLUTE_LIFETIME_MS = 2_592_000_000L;
    private static final long TOUCH_EVERY_MS = 60_000L;
    private static final Map<String, String> BY = Map.of(
            "person", NAMESPACE + "/person",
            "email", NAMESPACE + "/email",
            "idpSession", NAMESPACE + "/idp-session");
    private static final System.Logger LOG = System.getLogger(SessionIndex.class.getName());

    public static final class Session {
        public String localId;
        public String person;
        public String email;
        public String idpSession;
        public Instant expiresAt;

        @Override
        public String toString() {
            return "Session[localId=<redacted>, person=<redacted>, email=<redacted>, idpSession=<redacted>, expiresAt="
                    + expiresAt + "]";
        }
    }

    /** How an index is built. Every field may be left as it is. */
    public static final class Options {
        /** The store; null is this process's memory. */
        public CacheStore store;
        /**
         * The keys entries are sealed with; null with no store is a random
         * key, null with an application store keeps plaintext (one warning).
         */
        public CacheKeyProvider keys;
        /** Forget an entry not used for this long; 0 (the default) is off. */
        public long idleTimeoutMs = DEFAULT_IDLE_TIMEOUT_MS;
        /** Forget an entry this long after it was made; 0 is off. */
        public long absoluteLifetimeMs = DEFAULT_ABSOLUTE_LIFETIME_MS;
        /** The most sessions the default memory store holds. */
        public int max = 100_000;

        /**
         * The lifetimes from the relying party's configuration
         * ({@code tokenCache.idleTimeoutSec}, {@code tokenCache.absoluteLifetimeSec}).
         *
         * @param config the resolved configuration
         * @return options with those lifetimes and every other field as default
         */
        public static Options from(Resolved config) {
            Options out = new Options();
            if (config != null) {
                out.idleTimeoutMs = config.tokenCacheIdleTimeoutSec * 1000L;
                out.absoluteLifetimeMs = config.tokenCacheAbsoluteLifetimeSec * 1000L;
            }
            return out;
        }

        @Override
        public String toString() {
            return "SessionIndex.Options[store=" + store + ", keys=<redacted>, idleTimeoutMs=" + idleTimeoutMs
                    + ", absoluteLifetimeMs=" + absoluteLifetimeMs + ", max=" + max + "]";
        }
    }

    /** One local session as the store holds it. */
    private static final class Rec {
        String raw;
        String slot;
        String localId;
        String person;
        String email;
        String idpSession;
        long expiresAt;
        long createdAt;
        long lastUsedAt;

        String value(String by) {
            return switch (by) {
                case "person" -> person;
                case "email" -> email;
                default -> idpSession;
            };
        }
    }

    /** The local session entries. */
    /** Identity markers for an entry sealed with a key this process does not hold. */
    private static final Map<String, Object> UNREADABLE = new LinkedHashMap<>();
    private static final Rec MISSING = new Rec();
    private static final List<String> MISSING_LIST = new ArrayList<>();

    private final CacheStore store;
    /** The person, address and identity-provider session lists; the same store unless it is the default. */
    private final CacheStore lists;
    private final CacheKeyProvider keys;
    private final long idleTimeoutMs;
    private final long absoluteLifetimeMs;

    public SessionIndex() {
        this(100_000);
    }

    public SessionIndex(int max) {
        this(withMax(max));
    }

    public SessionIndex(Options options) {
        Options opts = options == null ? new Options() : options;
        if (opts.idleTimeoutMs < 0 || opts.absoluteLifetimeMs < 0) {
            throw new WsFedError("config", "the session index's lifetimes are 0 (off) or more");
        }
        if (opts.store == null) {
            this.keys = opts.keys == null ? CacheKeyProvider.random() : opts.keys;
            // The bound counts sessions. A session the store evicts or sweeps
            // is taken out of its lists at once, so the lists hold at most
            // three per live session and never have to evict one a live
            // session is in; the slack covers lists a race left behind.
            int max = Math.max(1, opts.max);
            this.store = new MemoryCacheStore(max, MemoryCacheStore.WhenFull.EVICT_OLDEST, this::evicted);
            this.lists = new MemoryCacheStore((int) Math.min(Integer.MAX_VALUE, max * 3L + 1024),
                    MemoryCacheStore.WhenFull.EVICT_OLDEST);
        } else {
            this.store = opts.store;
            this.lists = opts.store;
            this.keys = opts.keys;
            if (opts.keys == null) {
                LOG.log(System.Logger.Level.WARNING,
                        "the session index's store has no CacheKeyProvider: its entries are kept in plaintext; "
                                + "set SessionIndex.Options.keys");
            }
        }
        this.idleTimeoutMs = opts.idleTimeoutMs;
        this.absoluteLifetimeMs = opts.absoluteLifetimeMs;
    }

    private static Options withMax(int max) {
        Options out = new Options();
        out.max = max;
        return out;
    }

    /**
     * Tracks a session: its entry, then its place in the person, address and
     * identity-provider-session lists. All of it is written or none is: when
     * a list cannot be read here (it is sealed with a key this process does
     * not hold yet) the entry and the lists already written are rolled back
     * and a {@code WsFedError} with code {@code cache} is thrown, so the
     * sign-in is refused and may be retried, rather than tracked where no
     * revocation could find it.
     *
     * @param session the session
     */
    public void add(Session session) {
        if (session == null || session.localId == null) return;
        if (session.email != null) session.email = session.email.toLowerCase(Locale.ROOT);
        remove(session.localId);
        long now = System.currentTimeMillis();
        Rec rec = new Rec();
        rec.localId = session.localId;
        rec.person = session.person;
        rec.email = session.email;
        rec.idpSession = session.idpSession;
        rec.expiresAt = session.expiresAt == null ? 0 : session.expiresAt.toEpochMilli();
        rec.createdAt = now;
        rec.lastUsedAt = now;
        rec.slot = CacheSeal.slot(keys, NAMESPACE, rec.localId);
        String written = encode(NAMESPACE, rec.slot, record(rec));
        store.put(rec.slot, written, hint(rec));
        // The entry goes first: a list member whose entry is absent is pruned
        // by the next lookup or list write, which would race a list-first add.
        List<String> listed = new ArrayList<>();
        try {
            for (String by : BY.keySet()) {
                String value = rec.value(by);
                if (value == null) continue;
                member(by, value, rec.localId, true);
                listed.add(by);
            }
        } catch (RuntimeException err) {
            Caught.error(err);
            for (String by : listed) member(by, rec.value(by), rec.localId, false);
            store.compareAndSet(rec.slot, written, null);
            throw err instanceof WsFedError ? err
                    : new WsFedError("cache", "the session could not be tracked; retry the sign-in", err);
        }
    }

    public void remove(String localId) {
        take(localId);
    }

    /** Removes the session and returns it, or null when it was not tracked (or did not open). */
    public Session take(String localId) {
        if (localId == null) return null;
        String slot = CacheSeal.slot(keys, NAMESPACE, localId);
        while (true) {
            String raw = store.get(slot);
            if (raw == null) return null;
            Rec rec = decode(slot, raw);
            if (!store.compareAndSet(slot, raw, null)) continue;
            if (rec == null || !localId.equals(rec.localId)) return null;
            unlist(rec);
            Session out = new Session();
            out.localId = rec.localId;
            out.person = rec.person;
            out.email = rec.email;
            out.idpSession = rec.idpSession;
            out.expiresAt = rec.expiresAt == 0 ? null : Instant.ofEpochMilli(rec.expiresAt);
            return out;
        }
    }

    /**
     * Tracked, and not past its expiry, idle timeout or absolute lifetime; an
     * expired session is dropped. Asking is a use: see {@link #active}.
     *
     * @param localId the application's session id
     * @return true when the session is live
     */
    public boolean contains(String localId) {
        return active(localId);
    }

    /** The default store evicted or swept a session: take it out of its lists. */
    private void evicted(String slot, String raw) {
        Rec rec = decode(slot, raw);
        if (rec != null && rec != MISSING && rec.localId != null) unlist(rec);
    }

    private void unlist(Rec rec) {
        for (String by : BY.keySet()) {
            String value = rec.value(by);
            if (value != null) member(by, value, rec.localId, false);
        }
    }

    /**
     * Whether a local session is still in the index: not ended by a Shared
     * Signals event, not past its assertion's session, not idle for the idle
     * timeout and not older than the absolute lifetime. A live entry is marked
     * used (written back at most once a minute). An application calls this on
     * each request and signs the person out when it is false.
     *
     * @param localId the application's session id
     * @return true when the session is live
     */
    public boolean active(String localId) {
        if (localId == null) return false;
        Rec rec = live(localId);
        if (rec == null) return false;
        // Sealed with a key this process does not hold: tracked, but not readable here, so not touched.
        if (rec == MISSING) return true;
        long now = System.currentTimeMillis();
        if (now - rec.lastUsedAt >= TOUCH_EVERY_MS) {
            rec.lastUsedAt = now;
            // A lost race means another request wrote it, or it was removed:
            // either way the next read decides.
            store.compareAndSet(rec.slot, rec.raw, encode(NAMESPACE, rec.slot, record(rec)), hint(rec));
        }
        return true;
    }

    public List<String> byPerson(String person) {
        return find("person", person);
    }

    public List<String> byEmail(String email) {
        return find("email", email == null ? null : email.toLowerCase(Locale.ROOT));
    }

    public List<String> byIdpSession(String idpSession) {
        return find("idpSession", idpSession);
    }

    private List<String> find(String by, String value) {
        List<String> out = new ArrayList<>();
        if (value == null) return out;
        String namespace = BY.get(by);
        String slot = CacheSeal.slot(keys, namespace, value);
        String raw = lists.get(slot);
        if (raw == null) return out;
        List<String> ids = members(namespace, slot, raw);
        if (ids == MISSING_LIST) return out;
        if (ids == null) {
            lists.compareAndSet(slot, raw, null);
            return out;
        }
        for (String id : ids) {
            Rec rec = live(id);
            // A session sealed with a key this process lacks is reported: the
            // list names it, and a revocation must not miss it.
            if (rec == MISSING || (rec != null && value.equals(rec.value(by)))) out.add(id);
        }
        if (out.size() != ids.size()) {
            // Members whose session is gone or now names someone else. A lost
            // race leaves them for the next lookup.
            lists.compareAndSet(slot, raw, out.isEmpty() ? null : encode(namespace, slot, list(out)), indexHint());
        }
        return out;
    }

    /** Adds or removes one local session id in an index entry, by compare-and-set. */
    private void member(String by, String value, String localId, boolean add) {
        String namespace = BY.get(by);
        String slot = CacheSeal.slot(keys, namespace, value);
        while (true) {
            String raw = lists.get(slot);
            List<String> ids = raw == null ? new ArrayList<>() : members(namespace, slot, raw);
            if (ids == MISSING_LIST) {
                // Sealed with a key this process does not hold: rewriting it
                // would drop the members it cannot read, so it is left alone.
                // An add cannot be completed, so the sign-in is refused.
                if (add) {
                    throw new WsFedError("cache", "a session index list is sealed with a key this process does not hold "
                            + "yet; the session was not tracked; retry the sign-in");
                }
                LOG.log(System.Logger.Level.WARNING,
                        "a session index list is sealed with a key this process does not hold; it is left unchanged");
                return;
            }
            if (ids == null) ids = new ArrayList<>();
            int before = ids.size();
            boolean has = ids.contains(localId);
            // Members whose session entry is gone (evicted, expired in the
            // store) go when the list is next written, so it stays as long
            // as the person's live sessions.
            ids.removeIf(id -> !id.equals(localId) && store.get(CacheSeal.slot(keys, NAMESPACE, id)) == null);
            if (add == has && ids.size() == before) return;
            if (add && !has) {
                ids.add(localId);
            } else if (!add) {
                ids.remove(localId);
            }
            String next = ids.isEmpty() ? null : encode(namespace, slot, list(ids));
            if (lists.compareAndSet(slot, raw, next, indexHint())) return;
        }
    }

    /**
     * The entry for a local session if it is live; an expired or bad one is
     * deleted. One sealed with a key this process does not hold is
     * {@link #MISSING} and kept.
     */
    private Rec live(String localId) {
        String slot = CacheSeal.slot(keys, NAMESPACE, localId);
        String raw = store.get(slot);
        if (raw == null) return null;
        Rec rec = decode(slot, raw);
        if (rec == MISSING) return MISSING;
        if (rec == null || !localId.equals(rec.localId) || expired(rec, System.currentTimeMillis())) {
            if (store.compareAndSet(slot, raw, null) && rec != null && localId.equals(rec.localId)) unlist(rec);
            return null;
        }
        return rec;
    }

    private boolean expired(Rec rec, long now) {
        if (rec.expiresAt > 0 && rec.expiresAt <= now) return true;
        if (absoluteLifetimeMs > 0 && now - rec.createdAt >= absoluteLifetimeMs) return true;
        return idleTimeoutMs > 0 && now - rec.lastUsedAt >= idleTimeoutMs;
    }

    /** When the store may forget the entry: the earlier of the assertion's end and the absolute lifetime. */
    private long hint(Rec rec) {
        long until = rec.expiresAt;
        if (absoluteLifetimeMs > 0) {
            long cap = rec.createdAt + absoluteLifetimeMs;
            until = until == 0 ? cap : Math.min(until, cap);
        }
        return until;
    }

    /**
     * When the store may forget an index entry: the absolute lifetime from
     * now, so it outlives every session it lists (each is younger).
     */
    private long indexHint() {
        return absoluteLifetimeMs > 0 ? System.currentTimeMillis() + absoluteLifetimeMs : 0;
    }

    private static Map<String, Object> record(Rec rec) {
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("localId", rec.localId);
        out.put("person", rec.person);
        out.put("email", rec.email);
        out.put("idpSession", rec.idpSession);
        out.put("expiresAt", rec.expiresAt);
        out.put("createdAt", rec.createdAt);
        out.put("lastUsedAt", rec.lastUsedAt);
        return out;
    }

    private static Map<String, Object> list(List<String> ids) {
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("ids", new ArrayList<>(ids));
        return out;
    }

    private String encode(String namespace, String slot, Map<String, Object> value) {
        String text = Json.stringify(value);
        if (keys == null) return text;
        byte[] plain = text.getBytes(StandardCharsets.UTF_8);
        try {
            return CacheSeal.seal(keys, namespace, slot, plain);
        } finally {
            Arrays.fill(plain, (byte) 0);
        }
    }

    /**
     * The JSON an entry holds; {@link #UNREADABLE} when it is sealed with a
     * key this process does not hold (kept); null when it is bad (deleted).
     */
    private Map<String, Object> open(String namespace, String slot, String raw) {
        String text = raw;
        if (keys != null) {
            CacheSeal.Opened opened = CacheSeal.open(keys, namespace, slot, raw);
            if (opened.status() == CacheSeal.Status.MISSING_KEY) return UNREADABLE;
            if (opened.status() != CacheSeal.Status.OPENED) return null;
            byte[] plain = opened.plaintext();
            text = new String(plain, StandardCharsets.UTF_8);
            Arrays.fill(plain, (byte) 0);
        }
        try {
            return Json.object(Json.parse(text));
        } catch (RuntimeException err) {
            // The message names a position, never the entry's text.
            Caught.warn(err);
            return null;
        }
    }

    private Rec decode(String slot, String raw) {
        Map<String, Object> map = open(NAMESPACE, slot, raw);
        if (map == UNREADABLE) return MISSING;
        if (map == null) return null;
        Rec rec = new Rec();
        rec.raw = raw;
        rec.slot = slot;
        rec.localId = text(map.get("localId"));
        rec.person = text(map.get("person"));
        rec.email = text(map.get("email"));
        rec.idpSession = text(map.get("idpSession"));
        rec.expiresAt = number(map.get("expiresAt"));
        rec.createdAt = number(map.get("createdAt"));
        rec.lastUsedAt = number(map.get("lastUsedAt"));
        return rec.localId == null ? null : rec;
    }

    private List<String> members(String namespace, String slot, String raw) {
        Map<String, Object> map = open(namespace, slot, raw);
        if (map == UNREADABLE) return MISSING_LIST;
        if (map == null || !(map.get("ids") instanceof List<?> list)) return null;
        List<String> out = new ArrayList<>();
        for (Object item : list) if (item instanceof String id) out.add(id);
        return out;
    }

    private static String text(Object value) {
        return value instanceof String text ? text : null;
    }

    private static long number(Object value) {
        return value instanceof Number number ? number.longValue() : 0;
    }

    public static Session trackedFrom(String localId, WsFedLogin login, String subjectAttribute, Instant expiresAt) {
        String attribute = subjectAttribute == null || subjectAttribute.isEmpty() ? DEFAULT_SUBJECT_ATTRIBUTE : subjectAttribute;
        Session session = new Session();
        session.localId = localId;
        List<String> people = login.attributes.get(attribute);
        session.person = people == null || people.isEmpty() ? null : people.get(0);
        String email = null;
        for (String name : MAIL_ATTRIBUTES) {
            List<String> values = login.attributes.get(name);
            if (values != null && !values.isEmpty() && values.get(0) != null && !values.get(0).isEmpty()) {
                email = values.get(0);
                break;
            }
        }
        if (email == null && "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress".equals(login.nameIdFormat)) email = login.nameId;
        session.email = email;
        session.idpSession = login.sessionIndex;
        session.expiresAt = expiresAt != null ? expiresAt : login.sessionNotOnOrAfter;
        return session;
    }

    @Override
    public String toString() {
        return "SessionIndex[store=" + store + ", sealed=" + (keys != null) + ", keys=<redacted>, idleTimeoutMs="
                + idleTimeoutMs + ", absoluteLifetimeMs=" + absoluteLifetimeMs + "]";
    }
}
