// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

package com.iyasec.wsfed;

import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.Signature;
import java.security.interfaces.ECPublicKey;
import java.security.cert.X509Certificate;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.Set;
import org.apache.xml.security.c14n.Canonicalizer;
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo;
import org.w3c.dom.Element;
import org.w3c.dom.Node;

/**
 * Enveloped XML Signature. The signed bytes are what is read afterwards. KeyInfo is not
 * trusted. Canonicalization is Santuario's; RSA and ECDSA are the JDK's; ML-DSA and SLH-DSA
 * are Bouncy Castle's lightweight API (JwsAlgorithms).
 */
public final class XmlSignature {
    public static final String EXC_C14N = "http://www.w3.org/2001/10/xml-exc-c14n#";
    public static final String EXC_C14N_COMMENTS = "http://www.w3.org/2001/10/xml-exc-c14n#WithComments";
    public static final String C14N = "http://www.w3.org/TR/2001/REC-xml-c14n-20010315";
    public static final String C14N_COMMENTS = "http://www.w3.org/TR/2001/REC-xml-c14n-20010315#WithComments";
    public static final String ENVELOPED = "http://www.w3.org/2000/09/xmldsig#enveloped-signature";
    public static final String RSA_SHA256 = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256";

    public static final String ECDSA_SHA256 = "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256";
    public static final String ECDSA_SHA384 = "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha384";
    // draft-eastlake-rfc9231bis-xmlsec-uris-11 (an individual draft; iya-sts emits these).
    public static final String ML_DSA_44 = "http://www.w3.org/2026/08/xmldsig-more#ml-dsa-44";
    public static final String ML_DSA_65 = "http://www.w3.org/2026/08/xmldsig-more#ml-dsa-65";
    public static final String ML_DSA_87 = "http://www.w3.org/2026/08/xmldsig-more#ml-dsa-87";
    public static final String SLH_DSA_SHA2_128S = "http://www.w3.org/2026/08/xmldsig-more#slh-dsa-sha2-128s";

    /**
     * The SignatureMethod URIs accepted, and what verifies each: a JDK RSA or ECDSA
     * name, or the ML-DSA / SLH-DSA parameter set (pure, empty context).
     */
    public static final Map<String, String> SIGNATURES = Map.of(
            RSA_SHA256, "SHA256withRSA",
            "http://www.w3.org/2001/04/xmldsig-more#rsa-sha384", "SHA384withRSA",
            "http://www.w3.org/2001/04/xmldsig-more#rsa-sha512", "SHA512withRSA",
            ECDSA_SHA256, "SHA256withECDSA",
            ECDSA_SHA384, "SHA384withECDSA",
            ML_DSA_44, "ML-DSA-44",
            ML_DSA_65, "ML-DSA-65",
            ML_DSA_87, "ML-DSA-87",
            SLH_DSA_SHA2_128S, "SLH-DSA-SHA2-128s");
    private static final Map<String, String> PUBLIC_KEY_OIDS = Map.of(
            "ML-DSA-44", "2.16.840.1.101.3.4.3.17",
            "ML-DSA-65", "2.16.840.1.101.3.4.3.18",
            "ML-DSA-87", "2.16.840.1.101.3.4.3.19",
            "SLH-DSA-SHA2-128s", "2.16.840.1.101.3.4.3.20");
    private static final Map<String, String> DIGESTS = Map.of(
            "http://www.w3.org/2001/04/xmlenc#sha256", "SHA-256",
            "http://www.w3.org/2001/04/xmldsig-more#sha384", "SHA-384",
            "http://www.w3.org/2001/04/xmlenc#sha512", "SHA-512");
    private static final Set<String> TRANSFORMS = Set.of(ENVELOPED, EXC_C14N, EXC_C14N_COMMENTS, C14N, C14N_COMMENTS);
    private static final Set<String> CANONICALIZATIONS = Set.of(EXC_C14N, EXC_C14N_COMMENTS, C14N, C14N_COMMENTS);

    static {
        org.apache.xml.security.Init.init();
    }

    private XmlSignature() {}

    public static byte[] canonicalize(Node node, String algorithm, String inclusivePrefixes) {
        try {
            Canonicalizer canonicalizer = Canonicalizer.getInstance(algorithm);
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            if (algorithm.startsWith(EXC_C14N)) {
                canonicalizer.canonicalizeSubtree(node, inclusivePrefixes == null ? "" : inclusivePrefixes, out);
            } else {
                canonicalizer.canonicalizeSubtree(node, out);
            }
            return out.toByteArray();
        } catch (Exception err) {
            Caught.error(err);
            throw new WsFedError("signature", "canonicalization failed: " + err.getMessage(), err);
        }
    }

    /** @return the canonical XML that was signed, or null when the element is unsigned */
    public static String verify(Element element, List<X509Certificate> certs, String what) {
        Element signature = Xmls.child(element, Xmls.DS, "Signature");
        if (signature == null) return null;
        String elementId = Xmls.attr(element, "ID");
        if (elementId == null || elementId.isEmpty()) {
            throw new WsFedError("signature", what + " is signed but has no ID for the signature to refer to");
        }
        Element signedInfo = Xmls.child(signature, Xmls.DS, "SignedInfo");
        if (signedInfo == null) throw new WsFedError("signature", what + "'s signature has no SignedInfo");
        String c14nAlg = algorithmOf(signedInfo, "CanonicalizationMethod");
        if (!CANONICALIZATIONS.contains(c14nAlg)) {
            throw new WsFedError("signature", what + "'s signature uses the canonicalization " + (c14nAlg.isEmpty() ? "(none)" : c14nAlg) + ", which is refused");
        }
        String sigAlg = algorithmOf(signedInfo, "SignatureMethod");
        String jca = SIGNATURES.get(sigAlg);
        if (jca == null) {
            throw new WsFedError("signature", what + "'s signature uses " + (sigAlg.isEmpty() ? "(none)" : sigAlg) + ", which is refused (accepted: rsa-sha256/384/512, ecdsa-sha256/384, ml-dsa-44/65/87, slh-dsa-sha2-128s; SHA-1 is not)");
        }
        List<Element> refs = Xmls.children(signedInfo, Xmls.DS, "Reference");
        if (refs.size() != 1) {
            throw new WsFedError("signature", what + "'s signature has " + refs.size() + " references; exactly one is accepted");
        }
        Element ref = refs.get(0);
        if (!("#" + elementId).equals(Xmls.attr(ref, "URI"))) {
            throw new WsFedError("signature", what + "'s signature refers to " + (Xmls.attr(ref, "URI") == null ? "(nothing)" : Xmls.attr(ref, "URI")) + ", not to " + what + " itself (#" + elementId + ")");
        }
        String digestAlg = algorithmOf(ref, "DigestMethod");
        if (!DIGESTS.containsKey(digestAlg)) {
            throw new WsFedError("signature", what + "'s signature digests with " + (digestAlg.isEmpty() ? "(none)" : digestAlg) + ", which is refused");
        }
        Element transforms = Xmls.child(ref, Xmls.DS, "Transforms");
        List<Element> transformEls = transforms == null ? List.of() : Xmls.children(transforms, Xmls.DS, "Transform");
        // XMLDSig 4.4.3.2: with no canonicalization Transform the node-set is serialized
        // with inclusive Canonical XML 1.0 (iya-sts's ECDSA signatures list none).
        String refAlgorithm = C14N;
        String prefixes = null;
        boolean enveloped = false;
        for (Element transform : transformEls) {
            String alg = Xmls.attr(transform, "Algorithm");
            if (alg == null || !TRANSFORMS.contains(alg)) {
                throw new WsFedError("signature", what + "'s signature uses the transform " + (alg == null || alg.isEmpty() ? "(none)" : alg) + ", which is refused");
            }
            if (ENVELOPED.equals(alg)) enveloped = true;
            else if (CANONICALIZATIONS.contains(alg)) {
                refAlgorithm = alg;
                prefixes = prefixesOf(transform);
            }
        }
        if (certs == null || certs.isEmpty()) {
            throw new WsFedError("signature", "no signing certificate is known for the identity provider, so " + what + " cannot be verified");
        }
        byte[] refC14n = referenceC14n(element, signature, enveloped, refAlgorithm, prefixes);
        byte[] got;
        try {
            got = MessageDigest.getInstance(DIGESTS.get(digestAlg)).digest(refC14n);
        } catch (Exception err) {
            Caught.error(err);
            throw new WsFedError("signature", what + "'s digest could not be computed", err);
        }
        if (!java.util.Arrays.equals(got, b64(Xmls.child(ref, Xmls.DS, "DigestValue")))) {
            throw new WsFedError("signature", what + "'s signature does not verify against the identity provider's certificate: the signature does not verify");
        }
        byte[] info = canonicalize(signedInfo, c14nAlg, prefixesOf(Xmls.child(signedInfo, Xmls.DS, "CanonicalizationMethod")));
        byte[] signatureBytes = b64(Xmls.child(signature, Xmls.DS, "SignatureValue"));
        for (X509Certificate cert : certs) {
            if (verifyValue(cert, jca, info, signatureBytes)) return new String(refC14n, StandardCharsets.UTF_8);
        }
        throw new WsFedError("signature", what + "'s signature does not verify against the identity provider's certificate: the signature does not verify");
    }

    /**
     * Verifies a SignatureValue over the canonical SignedInfo with the configured
     * certificate's key. RSA needs at least 2048 bits. ECDSA is raw r||s (XML Signature
     * 1.1), and DER is also read, on P-256 or stronger. ML-DSA and SLH-DSA are pure with
     * an empty context, and the certificate's key must carry the method's OID.
     */
    static boolean verifyValue(X509Certificate cert, String method, byte[] data, byte[] sig) {
        try {
            if (method.endsWith("withRSA")) {
                return JwsAlgorithms.rsa(cert.getPublicKey(), "RS" + method.substring(3, 6), data, sig);
            }
            if (method.endsWith("withECDSA")) {
                if (!(cert.getPublicKey() instanceof ECPublicKey ec)) return false;
                int bits = ec.getParams().getCurve().getField().getFieldSize();
                if (bits < 256) return false;
                int size = (bits + 7) / 8;
                Signature verifier = Signature.getInstance(sig.length == 2 * size ? method + "inP1363Format" : method);
                verifier.initVerify(ec);
                verifier.update(data);
                return verifier.verify(sig);
            }
            String oid = PUBLIC_KEY_OIDS.get(method);
            if (oid == null) return false;
            SubjectPublicKeyInfo spki = org.bouncycastle.asn1.x509.Certificate.getInstance(cert.getEncoded()).getSubjectPublicKeyInfo();
            if (!oid.equals(spki.getAlgorithm().getAlgorithm().getId()) || spki.getAlgorithm().getParameters() != null) return false;
            byte[] key = spki.getPublicKeyData().getOctets();
            if (method.startsWith("ML-DSA")) return JwsAlgorithms.verifyMlDsa(method, key, new byte[0], data, sig);
            return JwsAlgorithms.verifySlhDsa(method, key, data, sig);
        } catch (Exception err) {
            Caught.warn(err);
            return false;
        }
    }

    private static byte[] referenceC14n(Element element, Element signature, boolean enveloped, String algorithm, String prefixes) {
        Node parent = signature.getParentNode();
        Node next = signature.getNextSibling();
        if (enveloped && parent != null) parent.removeChild(signature);
        try {
            return canonicalize(element, algorithm, prefixes);
        } finally {
            if (enveloped && parent != null && signature.getParentNode() == null) {
                if (next != null) parent.insertBefore(signature, next);
                else parent.appendChild(signature);
            }
        }
    }

    private static String algorithmOf(Element parent, String local) {
        Element element = Xmls.child(parent, Xmls.DS, local);
        String value = element == null ? null : Xmls.attr(element, "Algorithm");
        return value == null ? "" : value;
    }

    private static String prefixesOf(Element method) {
        if (method == null) return null;
        Node node = method.getFirstChild();
        while (node != null) {
            if (node instanceof Element el && "InclusiveNamespaces".equals(el.getLocalName())) {
                return el.getAttribute("PrefixList");
            }
            node = node.getNextSibling();
        }
        return null;
    }

    private static byte[] b64(Element element) {
        String raw = element == null || element.getTextContent() == null ? "" : element.getTextContent().replaceAll("\\s+", "");
        return Base64.getMimeDecoder().decode(raw);
    }
}
