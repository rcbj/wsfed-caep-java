// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

package com.iyasec.wsfed.crypto;

import java.security.Key;
import java.security.interfaces.ECKey;
import java.security.interfaces.RSAKey;
import java.util.Map;
import java.util.Set;
import org.w3c.dom.Element;
import org.w3c.dom.NodeList;

/**
 * The checks every XML provider applies itself, whoever calls it: the algorithm is a row of
 * {@link AlgorithmTable} of the right kind and provider, and the key fits it. The facades
 * ({@code XmlSignature}, {@code XmlEncryption}) apply the same rules first, with their own
 * messages; these make a provider called directly refuse the same things.
 */
final class XmlPolicy {
    static final String DSIG = "http://www.w3.org/2000/09/xmldsig#";
    static final Set<String> CANONICALIZATIONS = Set.of(
            "http://www.w3.org/2001/10/xml-exc-c14n#", "http://www.w3.org/2001/10/xml-exc-c14n#WithComments",
            "http://www.w3.org/TR/2001/REC-xml-c14n-20010315", "http://www.w3.org/TR/2001/REC-xml-c14n-20010315#WithComments");
    static final String ENVELOPED = DSIG + "enveloped-signature";
    static final int MIN_RSA_BITS = 2048;
    static final String RSA_OAEP_MGF1P = "http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p";
    static final String RSA_OAEP = "http://www.w3.org/2009/xmlenc11#rsa-oaep";
    /** RSA-OAEP's DigestMethod: SHA-1 (the default), SHA-256, SHA-384 or SHA-512. */
    static final Set<String> OAEP_DIGESTS = Set.of(
            DSIG + "sha1", "http://www.w3.org/2001/04/xmlenc#sha256",
            "http://www.w3.org/2001/04/xmldsig-more#sha384", "http://www.w3.org/2001/04/xmlenc#sha512");
    /** xmlenc11#rsa-oaep's MGF: MGF1 with SHA-1 (the default), SHA-256, SHA-384 or SHA-512. */
    static final Set<String> OAEP_MGFS = Set.of(
            "http://www.w3.org/2009/xmlenc11#mgf1sha1", "http://www.w3.org/2009/xmlenc11#mgf1sha256",
            "http://www.w3.org/2009/xmlenc11#mgf1sha384", "http://www.w3.org/2009/xmlenc11#mgf1sha512");
    private static final Map<String, Integer> CONTENT_KEY_LENGTHS = Map.of(
            "http://www.w3.org/2009/xmlenc11#aes128-gcm", 16, "http://www.w3.org/2009/xmlenc11#aes192-gcm", 24,
            "http://www.w3.org/2009/xmlenc11#aes256-gcm", 32, "http://www.w3.org/2001/04/xmlenc#aes128-cbc", 16,
            "http://www.w3.org/2001/04/xmlenc#aes192-cbc", 24, "http://www.w3.org/2001/04/xmlenc#aes256-cbc", 32);

    private XmlPolicy() {}

    /** @return whether the URI is a row of that kind that this provider runs */
    static boolean routed(AlgorithmTable.Kind kind, String uri, Provider provider) {
        return AlgorithmTable.provider(kind, uri) == provider;
    }

    /** RSA of 2048 bits or more for an RSA method, EC on P-256 or stronger for ECDSA; a post-quantum method checks its OID itself. */
    static boolean signatureKeyFits(Key key, String method) {
        if (method.contains("#rsa-")) return key instanceof RSAKey rsa && rsa.getModulus().bitLength() >= MIN_RSA_BITS;
        if (method.contains("#ecdsa-")) return key instanceof ECKey ec && ec.getParams().getCurve().getField().getFieldSize() >= 256;
        return true;
    }

    /** @return the content key length of an accepted content cipher, or -1 */
    static int contentKeyLength(String uri) {
        Integer length = CONTENT_KEY_LENGTHS.get(uri);
        return length == null ? -1 : length;
    }

    static boolean isCbc(String uri) {
        return uri.endsWith("-cbc");
    }

    /** @return how many elements in the element's tree carry an {@code ID} attribute with this value */
    static int sameId(Element element, String id) {
        Element root = element;
        while (root.getParentNode() instanceof Element parent) root = parent;
        int count = root.hasAttributeNS(null, "ID") && id.equals(root.getAttributeNS(null, "ID")) ? 1 : 0;
        NodeList all = root.getElementsByTagName("*");
        for (int i = 0; i < all.getLength(); i++) {
            Element el = (Element) all.item(i);
            if (el.hasAttributeNS(null, "ID") && id.equals(el.getAttributeNS(null, "ID"))) count++;
        }
        return count;
    }

    static void require(boolean condition, String what) {
        if (!condition) throw new IllegalArgumentException(what);
    }
}
