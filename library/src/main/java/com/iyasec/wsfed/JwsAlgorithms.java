// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

package com.iyasec.wsfed;

import com.iyasec.wsfed.crypto.IyaJoseProvider;
import com.iyasec.wsfed.crypto.JoseVerifiers;
import com.iyasec.wsfed.crypto.NimbusJoseProvider;
import java.security.PublicKey;
import java.util.List;
import java.util.Map;

/**
 * The asymmetric JWS algorithms this library accepts, which key each one may use, and
 * verification through the provider {@code crypto.AlgorithmTable} names for it.
 *
 * <p>RSA (RS*, PS*) and ECDSA (ES256/384/512, ES256K) are Nimbus JOSE+JWT's. EdDSA,
 * Ed25519, ML-DSA, SLH-DSA and the composites are this library's own
 * ({@code crypto.IyaJoseProvider}), until a released Nimbus verifies them.
 *
 * <p>The algorithm comes from the verifier's allow-list; the key must be of
 * the type the algorithm names: an EC key on the algorithm's curve, an OKP key
 * on Ed25519 or Ed448 (for EdDSA the key's {@code crv} decides the curve), and
 * an AKP key (RFC 9964) whose {@code alg} is the algorithm.
 */
public final class JwsAlgorithms {
    /** Every asymmetric JWS algorithm this library verifies, in order of preference. */
    public static final List<String> ASYMMETRIC = List.of(
            "RS256", "RS384", "RS512", "PS256", "PS384", "PS512",
            "ES256", "ES384", "ES512", "ES256K", "EdDSA", "Ed25519",
            "ML-DSA-44", "ML-DSA-65", "ML-DSA-87",
            "SLH-DSA-SHA2-128s", "SLH-DSA-SHAKE-128s",
            "ML-DSA-44-ES256", "ML-DSA-65-ES256", "ML-DSA-65-ES384", "ML-DSA-87-ES384",
            "ML-DSA-44-Ed25519", "ML-DSA-65-Ed25519", "ML-DSA-87-Ed448");

    /** The smallest RSA modulus accepted, in bits. */
    public static final int MIN_RSA_BITS = NimbusJoseProvider.MIN_RSA_BITS;

    private static final List<String> AKP = ASYMMETRIC.subList(ASYMMETRIC.indexOf("ML-DSA-44"), ASYMMETRIC.size());

    private JwsAlgorithms() {}

    /** @return the JWK {@code kty} the algorithm needs, or null for an algorithm this class does not verify */
    public static String keyType(String alg) {
        if (alg == null) return null;
        return switch (alg) {
            case "RS256", "RS384", "RS512", "PS256", "PS384", "PS512" -> "RSA";
            case "ES256", "ES384", "ES512", "ES256K" -> "EC";
            case "EdDSA", "Ed25519" -> "OKP";
            default -> AKP.contains(alg) ? "AKP" : null;
        };
    }

    /**
     * @return whether the JWK is a key the algorithm may use: the right {@code kty}, the
     *     algorithm's curve, and for an AKP key the same {@code alg}
     */
    public static boolean keyFits(Map<String, ?> jwk, String alg) {
        String kty = keyType(alg);
        if (kty == null || jwk == null || !kty.equals(text(jwk.get("kty")))) return false;
        String crv = text(jwk.get("crv"));
        return switch (alg) {
            case "ES256" -> "P-256".equals(crv);
            case "ES384" -> "P-384".equals(crv);
            case "ES512" -> "P-521".equals(crv);
            case "ES256K" -> "secp256k1".equals(crv);
            case "EdDSA" -> "Ed25519".equals(crv) || "Ed448".equals(crv);
            case "Ed25519" -> "Ed25519".equals(crv);
            default -> !"AKP".equals(kty) || alg.equals(text(jwk.get("alg")));
        };
    }

    /**
     * Verifies a JWS signature over its signing input with one public JWK.
     *
     * @return true only when the key fits the algorithm and the signature verifies; a
     *     malformed key or signature is false, and the reason is logged
     */
    public static boolean verify(Map<String, ?> jwk, String alg, byte[] input, byte[] signature) {
        if (!keyFits(jwk, alg) || input == null || signature == null) return false;
        return JoseVerifiers.verify(jwk, alg, input, signature);
    }

    /**
     * The composite message representative M' = Prefix || Label || 0x00 || PH(M)
     * (draft-ietf-jose-pq-composite-sigs, RFC 10073 with an empty application context).
     */
    public static byte[] compositeMessage(String alg, byte[] input) {
        return IyaJoseProvider.compositeMessage(alg, input);
    }

    /** Pure ML-DSA (FIPS 204 ML-DSA.Verify) with the given context string. */
    public static boolean verifyMlDsa(String alg, byte[] publicKey, byte[] context, byte[] message, byte[] signature) {
        return IyaJoseProvider.verifyMlDsa(alg, publicKey, context, message, signature);
    }

    /** Pure SLH-DSA (FIPS 205 slh_verify) with an empty context. */
    public static boolean verifySlhDsa(String alg, byte[] publicKey, byte[] message, byte[] signature) {
        return IyaJoseProvider.verifySlhDsa(alg, publicKey, message, signature);
    }

    /** RS* (PKCS #1 v1.5) or PS* (PSS, MGF1 with the same hash, salt = hash length) with a JDK key, on Nimbus. */
    public static boolean rsa(PublicKey key, String alg, byte[] input, byte[] signature) throws Exception {
        return NimbusJoseProvider.rsa(key, alg, input, signature);
    }

    private static String text(Object value) {
        return value instanceof String text ? text : null;
    }
}
