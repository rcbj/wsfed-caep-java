// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

package com.iyasec.wsfed.crypto;

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.JWSVerifier;
import java.security.Key;
import java.util.Map;

/**
 * A JOSE provider: imports a public JWK and verifies a JWS with it. This library
 * receives no JWE and signs no JWS, so verification and key import are the whole of it.
 * {@link AlgorithmTable} decides which provider an algorithm goes to; the policy (which
 * keys may be tried, which headers are refused) stays above both, in {@code ssf.Jws} and
 * {@code JwsAlgorithms}.
 */
public interface JoseProvider {
    /**
     * @param jwk a public JWK that already fits the algorithm ({@code JwsAlgorithms.keyFits})
     * @param alg the JWS algorithm
     * @return the key, or null when the JWK cannot verify that algorithm (the reason is logged)
     */
    Key importKey(Map<String, ?> jwk, String alg);

    /** @return a verifier for the header's algorithm with a key this provider imported */
    JWSVerifier verifier(JWSHeader header, Key key) throws JOSEException;
}
