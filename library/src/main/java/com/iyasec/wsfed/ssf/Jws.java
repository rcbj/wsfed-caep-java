// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

package com.iyasec.wsfed.ssf;

import com.iyasec.wsfed.Caught;
import com.iyasec.wsfed.Json;
import com.iyasec.wsfed.JwsAlgorithms;
import com.iyasec.wsfed.WsFedError;
import com.iyasec.wsfed.crypto.JoseVerifiers;
import com.nimbusds.jwt.SignedJWT;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.Map;

/**
 * Verify a Security Event Token (compact JWS). none and HMAC are refused. This class is
 * the policy (the algorithm allow-list, {@code crit}, which JWKS keys may be tried); Nimbus
 * JOSE+JWT parses the token and verifies it, through {@code crypto.JoseVerifiers}.
 */
public final class Jws {
    /** Every algorithm a Security Event Token may be signed with (JwsAlgorithms.ASYMMETRIC). */
    public static final List<String> SUPPORTED = JwsAlgorithms.ASYMMETRIC;

    public static final class Verified {
        public final Map<String, Object> header;
        public final Map<String, Object> payload;

        public Verified(Map<String, Object> header, Map<String, Object> payload) {
            this.header = header;
            this.payload = payload;
        }
    }

    private Jws() {}

    public static Verified verify(String token, List<Map<String, Object>> keys) {
        String[] parts = token == null ? new String[0] : token.split("\\.", -1);
        if (parts.length != 3 || parts[0].isEmpty() || parts[1].isEmpty() || parts[2].isEmpty()) {
            throw new WsFedError("signature", "the SET is not a compact JWS");
        }
        Map<String, Object> header = object(parts[0], "header");
        Map<String, Object> payload = object(parts[1], "payload");
        String name = header.get("alg") == null ? "" : String.valueOf(header.get("alg"));
        String kty = JwsAlgorithms.keyType(name);
        if (kty == null) {
            throw new WsFedError("signature", "the SET is signed with " + (name.isEmpty() ? "(no alg)" : name)
                    + ", which this receiver does not verify (" + String.join(", ", SUPPORTED) + ")");
        }
        if (header.get("crit") != null) {
            throw new WsFedError("signature", "the SET's header has a crit member this receiver does not understand");
        }
        String kid = header.get("kid") instanceof String text ? text : null;
        List<Map<String, Object>> candidates = new ArrayList<>();
        for (Map<String, Object> key : keys) {
            if (kid != null && !kid.equals(key.get("kid"))) continue;
            if (!JwsAlgorithms.keyFits(key, name)) continue;
            if (key.get("use") != null && !key.get("use").equals("sig")) continue;
            if (key.get("alg") != null && !key.get("alg").equals(name)) continue;
            candidates.add(key);
        }
        if (candidates.isEmpty()) {
            throw new WsFedError("signature", "the transmitter publishes no " + kty + " signing key" + (kid == null ? "" : " with kid " + kid));
        }
        b64(parts[2], "signature");
        SignedJWT jws;
        try {
            jws = SignedJWT.parse(token);
            jws.getJWTClaimsSet();
        } catch (java.text.ParseException err) {
            Caught.error(err);
            throw new WsFedError("signature", "the SET is not a valid JWS: " + err.getMessage(), err);
        }
        if (!name.equals(jws.getHeader().getAlgorithm().getName())) {
            throw new WsFedError("signature", "the SET is not a valid JWS");
        }
        if (JoseVerifiers.verify(jws, candidates)) return new Verified(header, payload);
        throw new WsFedError("signature", "the SET's signature does not verify against the transmitter's keys");
    }

    private static Map<String, Object> object(String part, String what) {
        Map<String, Object> out;
        try {
            out = Json.object(Json.parse(new String(b64(part, what), StandardCharsets.UTF_8)));
        } catch (WsFedError err) {
            throw err;
        } catch (Exception err) {
            Caught.error(err);
            throw new WsFedError("signature", "the SET's header or payload is not JSON", err);
        }
        if (out == null) throw new WsFedError("signature", "the SET's header or payload is not a JSON object");
        return out;
    }

    private static byte[] b64(String value, String what) {
        if (!value.matches("[A-Za-z0-9_-]*")) throw new WsFedError("signature", "the SET's " + what + " is not base64url");
        try {
            return Base64.getUrlDecoder().decode(value);
        } catch (IllegalArgumentException err) {
            Caught.error(err);
            throw new WsFedError("signature", "the SET's " + what + " is not base64url", err);
        }
    }
}
