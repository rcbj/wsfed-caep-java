// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

package com.iyasec.wsfed.crypto;

import com.iyasec.wsfed.Caught;
import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.JWSVerifier;
import com.nimbusds.jose.jca.JCAContext;
import com.nimbusds.jose.proc.BadJOSEException;
import com.nimbusds.jose.proc.JWSVerifierFactory;
import com.nimbusds.jose.proc.SecurityContext;
import com.nimbusds.jose.util.Base64URL;
import com.nimbusds.jwt.SignedJWT;
import com.nimbusds.jwt.proc.DefaultJWTProcessor;
import java.security.Key;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * The {@link JWSVerifierFactory} Nimbus's {@code DefaultJWTProcessor} is given: it sends
 * each algorithm to the provider {@link AlgorithmTable} names, so Nimbus parses the token,
 * runs its {@code crit} rule and tries each key, and this library's own verifier is used
 * only for an {@link Provider#IYA} row. Stateless and immutable, so one instance serves
 * every thread.
 */
public final class JoseVerifiers implements JWSVerifierFactory {
    public static final JoseVerifiers FACTORY = new JoseVerifiers();

    private static final Set<JWSAlgorithm> SUPPORTED;

    static {
        Set<JWSAlgorithm> algs = new LinkedHashSet<>();
        for (AlgorithmTable.Row row : AlgorithmTable.rows()) {
            if (row.kind() == AlgorithmTable.Kind.JWS) algs.add(JWSAlgorithm.parse(row.name()));
        }
        SUPPORTED = Collections.unmodifiableSet(algs);
    }

    private final JCAContext jca = new JCAContext();

    private JoseVerifiers() {}

    /** @return the provider of a JWS algorithm, or null when it is not accepted */
    public static JoseProvider provider(String alg) {
        Provider provider = AlgorithmTable.provider(AlgorithmTable.Kind.JWS, alg);
        if (provider == null) return null;
        return provider == Provider.STANDARD ? NimbusJoseProvider.INSTANCE : IyaJoseProvider.INSTANCE;
    }

    @Override
    public JWSVerifier createJWSVerifier(JWSHeader header, Key key) throws JOSEException {
        JoseProvider provider = provider(header.getAlgorithm().getName());
        if (provider == null) throw new JOSEException(header.getAlgorithm() + " is not accepted");
        return quiet(provider.verifier(header, key));
    }

    @Override
    public Set<JWSAlgorithm> supportedJWSAlgorithms() {
        return SUPPORTED;
    }

    @Override
    public JCAContext getJCAContext() {
        return jca;
    }

    /**
     * Verifies a parsed JWS through Nimbus's processor with the given public JWKs, each of
     * which the caller has already chosen by its policy. A key that cannot be imported, or a
     * verifier that throws, counts as one that does not verify, and the next key is tried.
     *
     * @return true when the signature verifies with one of the keys
     */
    public static boolean verify(SignedJWT jws, List<? extends Map<String, ?>> jwks) {
        String alg = jws.getHeader().getAlgorithm().getName();
        JoseProvider provider = provider(alg);
        if (provider == null) return false;
        List<Key> keys = new ArrayList<>();
        for (Map<String, ?> jwk : jwks) {
            Key key = provider.importKey(jwk, alg);
            if (key != null) keys.add(key);
        }
        if (keys.isEmpty()) return false;
        DefaultJWTProcessor<SecurityContext> processor = new DefaultJWTProcessor<>();
        // The receiver checks typ, iss, aud and the event itself; this is the signature only.
        processor.setJWSTypeVerifier((type, context) -> { });
        processor.setJWTClaimsSetVerifier((claims, context) -> { });
        processor.setJWSKeySelector((header, context) -> keys);
        processor.setJWSVerifierFactory(FACTORY);
        try {
            processor.process(jws, null);
            return true;
        } catch (BadJOSEException | JOSEException err) {
            Caught.warn(err);
            return false;
        }
    }

    /** Verifies raw JWS signing input with one public JWK, through the same providers. */
    public static boolean verify(Map<String, ?> jwk, String alg, byte[] input, byte[] signature) {
        JoseProvider provider = provider(alg);
        if (provider == null || jwk == null || input == null || signature == null) return false;
        try {
            Key key = provider.importKey(jwk, alg);
            if (key == null) return false;
            JWSHeader header = new JWSHeader(JWSAlgorithm.parse(alg));
            return quiet(provider.verifier(header, key)).verify(header, input, Base64URL.encode(signature));
        } catch (JOSEException err) {
            Caught.warn(err);
            return false;
        }
    }

    private static JWSVerifier quiet(JWSVerifier verifier) {
        return new JWSVerifier() {
            @Override
            public boolean verify(JWSHeader header, byte[] input, Base64URL signature) {
                try {
                    return verifier.verify(header, input, signature);
                } catch (JOSEException | RuntimeException err) {
                    Caught.warn(err);
                    return false;
                }
            }

            @Override
            public Set<JWSAlgorithm> supportedJWSAlgorithms() {
                return verifier.supportedJWSAlgorithms();
            }

            @Override
            public JCAContext getJCAContext() {
                return verifier.getJCAContext();
            }
        };
    }
}
