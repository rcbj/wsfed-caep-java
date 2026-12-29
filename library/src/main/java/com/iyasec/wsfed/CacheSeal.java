// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT
package com.iyasec.wsfed;

import java.io.ByteArrayOutputStream;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.Map;

import javax.crypto.Cipher;
import javax.crypto.Mac;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;

/**
 * The cache's envelope and slot keys (docs/token-cache.md), on the JDK's own
 * AES/GCM/NoPadding and HmacSHA256; no cipher is written here.
 *
 * <p>An envelope is the JSON {@code {"v":1,"kid":...,"nonce":...,"ct":...}}
 * (nonce and ciphertext-with-tag base64url). The additional authenticated
 * data binds it to its place: each of {@code "iya-token-cache/v1"}, the
 * store's namespace, the slot and the kid, as a four-byte big-endian length
 * and the UTF-8 bytes. An envelope copied into another slot or store does
 * not open.
 */
public final class CacheSeal {
    /** The format label in the additional authenticated data. */
    public static final String LABEL = "iya-token-cache/v1";
    private static final int NONCE_BYTES = 12;
    private static final int TAG_BITS = 128;
    private static final SecureRandom RANDOM = new SecureRandom();

    private CacheSeal() {}

    /**
     * The store slot for an identifier: base64url HMAC-SHA-256 under the
     * provider's index key, or plain SHA-256 when there is no provider. The
     * namespace is part of the input, so a session id and a person never
     * share a slot.
     *
     * @param provider the key provider, or null
     * @param namespace what kind of identifier this is
     * @param id the identifier
     * @return the slot
     */
    public static String slot(CacheKeyProvider provider, String namespace, String id) {
        byte[] input = framed(namespace, id);
        try {
            if (provider == null) return b64(sha256(input));
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(provider.indexKey());
            return b64(mac.doFinal(input));
        } catch (GeneralSecurityException err) {
            Caught.error(err);
            throw new WsFedError("cache", "the cache could not compute a slot", err);
        } finally {
            Arrays.fill(input, (byte) 0);
        }
    }

    /**
     * Seals a plaintext under the provider's current key, with a fresh
     * random nonce. The caller wipes the plaintext afterwards.
     *
     * @param provider the key provider
     * @param namespace the store's namespace
     * @param slot the slot the envelope is written to
     * @param plaintext the entry
     * @return the envelope's JSON
     */
    public static String seal(CacheKeyProvider provider, String namespace, String slot, byte[] plaintext) {
        CacheKeyProvider.CacheKey key = provider.current();
        byte[] nonce = new byte[NONCE_BYTES];
        RANDOM.nextBytes(nonce);
        try {
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.ENCRYPT_MODE, key.key(), new GCMParameterSpec(TAG_BITS, nonce));
            cipher.updateAAD(aad(namespace, slot, key.kid()));
            byte[] ct = cipher.doFinal(plaintext);
            Map<String, Object> envelope = new LinkedHashMap<>();
            envelope.put("v", 1);
            envelope.put("kid", key.kid());
            envelope.put("nonce", b64(nonce));
            envelope.put("ct", b64(ct));
            return Json.stringify(envelope);
        } catch (GeneralSecurityException err) {
            Caught.error(err);
            throw new WsFedError("cache", "the cache could not seal an entry", err);
        }
    }

    /** What {@link #open} found. */
    public enum Status {
        /** The envelope opened; {@link Opened#plaintext} holds the entry. */
        OPENED,
        /**
         * The provider holds no key for the envelope's kid: another process
         * sealed it with a key this one does not have (yet). The entry is
         * kept, never deleted.
         */
        MISSING_KEY,
        /**
         * Not an envelope that can ever open here: malformed, a legacy
         * plaintext entry, or an authentication tag that fails under a key
         * the provider holds (a changed byte, another slot or store). The
         * caller may delete it.
         */
        BAD
    }

    /**
     * The result of {@link #open}. {@link #toString()} never prints the plaintext.
     *
     * @param status what was found
     * @param plaintext the entry when {@code status} is {@code OPENED}, which the caller wipes; otherwise null
     */
    public record Opened(Status status, byte[] plaintext) {
        @Override
        public String toString() {
            return "Opened[status=" + status + ", plaintext=<redacted>]";
        }
    }

    private static final Opened BAD = new Opened(Status.BAD, null);
    private static final Opened MISSING_KEY = new Opened(Status.MISSING_KEY, null);

    /**
     * Opens an envelope, telling apart an entry that is bad
     * ({@link Status#BAD}: malformed, plaintext, or failing its tag under a
     * key held here) from one sealed with a key this provider does not hold
     * ({@link Status#MISSING_KEY}). An exception from the provider's
     * {@code byId} propagates: a key store that cannot answer says nothing
     * about the entry.
     *
     * @param provider the key provider
     * @param namespace the store's namespace
     * @param slot the slot the envelope was read from
     * @param envelope the envelope's JSON
     * @return what was found
     */
    public static Opened open(CacheKeyProvider provider, String namespace, String slot, String envelope) {
        if (provider == null) throw new WsFedError("cache", "opening an envelope needs a key provider");
        if (envelope == null || !envelope.startsWith("{")) return BAD;
        String kid;
        byte[] iv;
        byte[] ct;
        try {
            Map<String, Object> parsed = Json.object(Json.parse(envelope));
            if (parsed == null || !(parsed.get("v") instanceof Number v) || v.doubleValue() != 1) return BAD;
            if (!(parsed.get("kid") instanceof String k) || !(parsed.get("nonce") instanceof String nonce)
                    || !(parsed.get("ct") instanceof String text)) {
                return BAD;
            }
            kid = k;
            iv = Base64.getUrlDecoder().decode(nonce);
            ct = Base64.getUrlDecoder().decode(text);
        } catch (RuntimeException err) {
            // Malformed JSON or base64. The message names a position or a
            // character, never the entry.
            Caught.warn(err);
            return BAD;
        }
        if (iv.length != NONCE_BYTES) return BAD;
        // Outside the try: a provider that throws is not a bad entry.
        SecretKey key = provider.byId(kid);
        if (key == null) return MISSING_KEY;
        try {
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.DECRYPT_MODE, key, new GCMParameterSpec(TAG_BITS, iv));
            cipher.updateAAD(aad(namespace, slot, kid));
            return new Opened(Status.OPENED, cipher.doFinal(ct));
        } catch (GeneralSecurityException err) {
            // The tag fails under a key held here ("Tag mismatch"): the entry
            // was changed or belongs to another slot. Nothing of it is logged.
            Caught.warn(err);
            return BAD;
        }
    }

    static byte[] aad(String namespace, String slot, String kid) {
        return framed(LABEL, namespace, slot, kid);
    }

    static String b64(byte[] bytes) {
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }

    static byte[] sha256(byte[] input) {
        try {
            return MessageDigest.getInstance("SHA-256").digest(input);
        } catch (GeneralSecurityException err) {
            Caught.error(err);
            throw new WsFedError("cache", "SHA-256 is not available", err);
        }
    }

    private static byte[] framed(String... parts) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        for (String part : parts) {
            byte[] bytes = (part == null ? "" : part).getBytes(StandardCharsets.UTF_8);
            out.writeBytes(ByteBuffer.allocate(4).putInt(bytes.length).array());
            out.writeBytes(bytes);
        }
        return out.toByteArray();
    }
}
