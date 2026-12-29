// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

package com.iyasec.wsfed.crypto;

import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * The one place a provider is chosen. Every algorithm this library accepts has one row,
 * and nothing else decides whether the standard library or this library's own code runs it.
 *
 * <p>An {@link Provider#IYA} row names, in {@code expectedIn}, the release of the standard
 * library expected to add the algorithm. Moving it is one edit here, once that release is
 * out and the row's interoperability vectors pass through it ({@code AlgorithmTableTest}
 * lists every such row).
 */
public final class AlgorithmTable {
    /** What an algorithm identifier names. */
    public enum Kind {
        JWS,
        XML_SIGNATURE,
        XML_DIGEST,
        XML_KEY_TRANSPORT,
        XML_KEY_AGREEMENT,
        XML_KEY_WRAP,
        XML_KEY_DERIVATION,
        XML_CONTENT
    }

    /**
     * One algorithm.
     *
     * @param name the JWS {@code alg} or the XML algorithm URI
     * @param kind what the name identifies
     * @param provider what runs it
     * @param expectedIn for an IYA row, the standard library release expected to add it; null for STANDARD
     */
    public record Row(String name, Kind kind, Provider provider, String expectedIn) {}

    private static final String NIMBUS_11 = "nimbus-jose-jwt 11.0 (unreleased)";
    private static final String NIMBUS_EDDSA = "nimbus-jose-jwt without Google Tink (none announced; 10.x verifies Ed25519 only through Tink)";
    private static final String NIMBUS_NONE = "none announced (draft-ietf-jose-pq-composite-sigs)";
    private static final String XMLSEC_ML_DSA = "xmlsec 4.1.0 (ML-DSA is on Santuario main, unreleased)";
    private static final String XMLSEC_ECDH = "an xmlsec release whose ConcatKDF accepts an empty bit string (\"00\"); 4.0.4 refuses it";
    private static final String XMLSEC_NONE = "none announced (draft-eastlake-rfc9231bis-xmlsec-uris)";

    private static final String MORE = "http://www.w3.org/2001/04/xmldsig-more#";
    private static final String MORE_2026 = "http://www.w3.org/2026/08/xmldsig-more#";
    private static final String XENC = "http://www.w3.org/2001/04/xmlenc#";
    private static final String XENC11 = "http://www.w3.org/2009/xmlenc11#";

    private static final Map<String, Row> ROWS;

    static {
        List<Row> rows = new ArrayList<>();
        for (String alg : List.of("RS256", "RS384", "RS512", "PS256", "PS384", "PS512", "ES256", "ES384", "ES512", "ES256K")) {
            rows.add(new Row(alg, Kind.JWS, Provider.STANDARD, null));
        }
        rows.add(new Row("EdDSA", Kind.JWS, Provider.IYA, NIMBUS_EDDSA));
        rows.add(new Row("Ed25519", Kind.JWS, Provider.IYA, NIMBUS_EDDSA));
        for (String alg : List.of("ML-DSA-44", "ML-DSA-65", "ML-DSA-87")) rows.add(new Row(alg, Kind.JWS, Provider.IYA, NIMBUS_11));
        for (String alg : List.of("SLH-DSA-SHA2-128s", "SLH-DSA-SHAKE-128s")) {
            rows.add(new Row(alg, Kind.JWS, Provider.IYA, "none announced (SLH-DSA JWS names are a draft)"));
        }
        for (String alg : List.of("ML-DSA-44-ES256", "ML-DSA-65-ES256", "ML-DSA-65-ES384", "ML-DSA-87-ES384",
                "ML-DSA-44-Ed25519", "ML-DSA-65-Ed25519", "ML-DSA-87-Ed448")) {
            rows.add(new Row(alg, Kind.JWS, Provider.IYA, NIMBUS_NONE));
        }

        for (String uri : List.of(MORE + "rsa-sha256", MORE + "rsa-sha384", MORE + "rsa-sha512", MORE + "ecdsa-sha256", MORE + "ecdsa-sha384")) {
            rows.add(new Row(uri, Kind.XML_SIGNATURE, Provider.STANDARD, null));
        }
        for (String uri : List.of(MORE_2026 + "ml-dsa-44", MORE_2026 + "ml-dsa-65", MORE_2026 + "ml-dsa-87")) {
            rows.add(new Row(uri, Kind.XML_SIGNATURE, Provider.IYA, XMLSEC_ML_DSA));
        }
        rows.add(new Row(MORE_2026 + "slh-dsa-sha2-128s", Kind.XML_SIGNATURE, Provider.IYA, XMLSEC_NONE));

        for (String uri : List.of(XENC + "sha256", MORE + "sha384", XENC + "sha512")) {
            rows.add(new Row(uri, Kind.XML_DIGEST, Provider.STANDARD, null));
        }

        rows.add(new Row(XENC + "rsa-oaep-mgf1p", Kind.XML_KEY_TRANSPORT, Provider.STANDARD, null));
        rows.add(new Row(XENC11 + "rsa-oaep", Kind.XML_KEY_TRANSPORT, Provider.STANDARD, null));
        for (String uri : List.of(MORE_2026 + "ml-kem-512", MORE_2026 + "ml-kem-768", MORE_2026 + "ml-kem-1024")) {
            rows.add(new Row(uri, Kind.XML_KEY_TRANSPORT, Provider.IYA, XMLSEC_NONE));
        }
        // Santuario 4.0.4 has ECDH-ES, but refuses the empty ConcatKDF bit string iya-sts sends
        // (PartyUInfo="00": "Key derivation parameter 00 is too short"), so the vectors fail on it.
        rows.add(new Row(XENC11 + "ECDH-ES", Kind.XML_KEY_AGREEMENT, Provider.IYA, XMLSEC_ECDH));
        for (String uri : List.of(XENC + "kw-aes128", XENC + "kw-aes192", XENC + "kw-aes256")) {
            rows.add(new Row(uri, Kind.XML_KEY_WRAP, Provider.IYA, XMLSEC_ECDH + " (used only after ECDH-ES here)"));
        }
        rows.add(new Row(XENC11 + "ConcatKDF", Kind.XML_KEY_DERIVATION, Provider.IYA, XMLSEC_ECDH));
        rows.add(new Row("http://www.w3.org/2021/04/xmldsig-more#hkdf", Kind.XML_KEY_DERIVATION, Provider.IYA,
                XMLSEC_NONE + " (only with ML-KEM here)"));

        for (String uri : List.of(XENC11 + "aes128-gcm", XENC11 + "aes192-gcm", XENC11 + "aes256-gcm",
                XENC + "aes128-cbc", XENC + "aes192-cbc", XENC + "aes256-cbc")) {
            rows.add(new Row(uri, Kind.XML_CONTENT, Provider.STANDARD, null));
        }

        Map<String, Row> byName = new LinkedHashMap<>();
        for (Row row : rows) {
            if (row.provider() == Provider.IYA && (row.expectedIn() == null || row.expectedIn().isBlank())) {
                throw new IllegalStateException(row.name() + " is IYA and names no expected release");
            }
            if (byName.put(row.name(), row) != null) throw new IllegalStateException(row.name() + " has two rows");
        }
        ROWS = Collections.unmodifiableMap(byName);
    }

    private AlgorithmTable() {}

    /** @return the row for the name, or null for an algorithm this library does not accept */
    public static Row row(String name) {
        return name == null ? null : ROWS.get(name);
    }

    /** @return the provider of an algorithm of that kind, or null when it is not accepted as that kind */
    public static Provider provider(Kind kind, String name) {
        Row row = row(name);
        return row == null || row.kind() != kind ? null : row.provider();
    }

    /** @return every row, in table order */
    public static List<Row> rows() {
        return List.copyOf(ROWS.values());
    }
}
