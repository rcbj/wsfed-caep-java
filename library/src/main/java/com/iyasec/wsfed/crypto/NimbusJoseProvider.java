// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

package com.iyasec.wsfed.crypto;

import com.iyasec.wsfed.Caught;
import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.JWSVerifier;
import com.nimbusds.jose.crypto.ECDSAVerifier;
import com.nimbusds.jose.crypto.RSASSAVerifier;
import com.nimbusds.jose.jwk.Curve;
import com.nimbusds.jose.jwk.ECKey;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.util.Base64URL;
import java.security.Key;
import java.security.PublicKey;
import java.security.interfaces.ECPublicKey;
import java.security.interfaces.RSAPublicKey;
import java.util.LinkedHashMap;
import java.util.Map;
import org.bouncycastle.jce.provider.BouncyCastleProvider;

/**
 * The standard JOSE provider: Nimbus JOSE+JWT's {@link RSASSAVerifier} and
 * {@link ECDSAVerifier}. secp256k1 (ES256K) is not in the JDK since 16, so its key and
 * its {@code Signature} come from a Bouncy Castle provider instance handed to Nimbus's
 * JCA context; it is never added to {@code java.security.Security}.
 */
public final class NimbusJoseProvider implements JoseProvider {
    /** The smallest RSA modulus accepted, in bits. */
    public static final int MIN_RSA_BITS = 2048;

    static final NimbusJoseProvider INSTANCE = new NimbusJoseProvider();

    // Thread-safe and stateless for verification; never registered globally.
    private static final java.security.Provider SECP256K1 = new BouncyCastleProvider();

    private NimbusJoseProvider() {}

    @Override
    public Key importKey(Map<String, ?> jwk, String alg) {
        if (!com.iyasec.wsfed.JwsAlgorithms.keyFits(jwk, alg)) return null;
        try {
            String kty = String.valueOf(jwk.get("kty"));
            // Nimbus's Base64URL ignores the unused bits of the last character; the key's
            // members must be the one canonical encoding before Nimbus reads them.
            for (String member : "RSA".equals(kty) ? new String[] {"n", "e"} : new String[] {"x", "y"}) {
                if (!Base64Url.isCanonical(jwk.get(member))) {
                    Caught.warn(new IllegalArgumentException("the JWK member " + member + " is not base64url"));
                    return null;
                }
            }
            if ("RSA".equals(kty)) {
                // Only the public members: a JWK's other members (x5c, key_ops) are not this check's business.
                RSAPublicKey key = RSAKey.parse(members(jwk, "kty", "n", "e")).toRSAPublicKey();
                if (key.getModulus().bitLength() < MIN_RSA_BITS) {
                    Caught.warn(new IllegalArgumentException("the RSA key is " + key.getModulus().bitLength()
                            + " bits; at least " + MIN_RSA_BITS + " are required"));
                    return null;
                }
                return key;
            }
            if ("EC".equals(kty)) {
                ECKey ec = ECKey.parse(members(jwk, "kty", "crv", "x", "y"));
                int size = (ec.getCurve().toECParameterSpec().getCurve().getField().getFieldSize() + 7) / 8;
                // Fixed-length coordinates, as RFC 7518 section 6.2.1.2 requires.
                if (ec.getX().decode().length != size || ec.getY().decode().length != size) return null;
                return Curve.SECP256K1.equals(ec.getCurve()) ? ec.toECPublicKey(SECP256K1) : ec.toECPublicKey();
            }
            return null;
        } catch (Exception err) {
            Caught.warn(err);
            return null;
        }
    }

    @Override
    public JWSVerifier verifier(JWSHeader header, Key key) throws JOSEException {
        JWSAlgorithm alg = header.getAlgorithm();
        if (RSASSAVerifier.SUPPORTED_ALGORITHMS.contains(alg) && key instanceof RSAPublicKey rsa) {
            return new RSASSAVerifier(rsa);
        }
        if (ECDSAVerifier.SUPPORTED_ALGORITHMS.contains(alg) && key instanceof ECPublicKey ec) {
            ECDSAVerifier verifier = new ECDSAVerifier(ec);
            if (JWSAlgorithm.ES256K.equals(alg)) verifier.getJCAContext().setProvider(SECP256K1);
            return verifier;
        }
        throw new JOSEException("no standard verifier for " + alg + " with a " + (key == null ? "missing" : key.getAlgorithm()) + " key");
    }

    /**
     * RS* (PKCS #1 v1.5) or PS* (PSS, MGF1 with the same hash, salt = hash length) over raw
     * input with a JDK key, as Nimbus verifies them; an RSA key under 2048 bits is false.
     */
    public static boolean rsa(PublicKey key, String alg, byte[] input, byte[] signature) throws JOSEException {
        if (!(key instanceof RSAPublicKey rsa) || rsa.getModulus().bitLength() < MIN_RSA_BITS) return false;
        JWSHeader header = new JWSHeader(JWSAlgorithm.parse(alg));
        if (!RSASSAVerifier.SUPPORTED_ALGORITHMS.contains(header.getAlgorithm())) return false;
        return new RSASSAVerifier(rsa).verify(header, input, Base64URL.encode(signature));
    }

    private static Map<String, Object> members(Map<String, ?> jwk, String... names) {
        Map<String, Object> out = new LinkedHashMap<>();
        for (String name : names) {
            if (jwk.get(name) != null) out.put(name, jwk.get(name));
        }
        return out;
    }
}
