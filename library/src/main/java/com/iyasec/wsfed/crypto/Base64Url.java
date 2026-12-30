// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

package com.iyasec.wsfed.crypto;

import java.util.Base64;

/**
 * Strict base64url (RFC 4648 section 5, no padding, as RFC 7515 section 2 uses it). Every
 * base64url segment and JWK member is decoded through here, for both providers: the
 * alphabet only, no padding, no length of 1 mod 4, and the unused bits of the last
 * character zero, so each value has exactly one encoding (RFC 4648 section 3.5). Neither
 * the JDK's decoder nor Nimbus's {@code Base64URL} checks the last of these.
 */
public final class Base64Url {
    private static final Base64.Encoder ENCODER = Base64.getUrlEncoder().withoutPadding();

    private Base64Url() {}

    /** @throws IllegalArgumentException when the text is not the one canonical encoding of its octets */
    public static byte[] decode(String text) {
        if (text == null || !text.matches("[A-Za-z0-9_-]*") || text.length() % 4 == 1) {
            throw new IllegalArgumentException("not base64url");
        }
        byte[] out = Base64.getUrlDecoder().decode(text);
        if (!ENCODER.encodeToString(out).equals(text)) throw new IllegalArgumentException("not canonical base64url");
        return out;
    }

    /** @return whether the value is a string that {@link #decode} accepts */
    public static boolean isCanonical(Object value) {
        if (!(value instanceof String text)) return false;
        try {
            decode(text);
            return true;
        } catch (IllegalArgumentException err) {
            return false;
        }
    }
}
