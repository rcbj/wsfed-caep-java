// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

package com.iyasec.wsfed;

import com.iyasec.wsfed.crypto.XmlProvider;
import com.iyasec.wsfed.crypto.XmlProviders;
import com.nimbusds.jose.crypto.impl.ECDSA;
import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.security.PublicKey;
import java.security.interfaces.ECPublicKey;
import java.security.interfaces.RSAPublicKey;
import java.security.cert.X509Certificate;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.Set;
import org.apache.xml.security.c14n.Canonicalizer;
import org.w3c.dom.Element;
import org.w3c.dom.Node;
import org.w3c.dom.NodeList;

/**
 * Enveloped XML Signature. The signed bytes are what is read afterwards. KeyInfo is not
 * trusted. This class is the policy: the allow-lists, exactly one Reference and it to the
 * element being read, no second element with that ID, the key sizes. Apache Santuario
 * verifies (secure validation on), through the provider {@code crypto.AlgorithmTable}
 * names: RSA and ECDSA are Santuario's own; ML-DSA and SLH-DSA are this library's
 * SignatureMethods registered into Santuario ({@code crypto.IyaXmlProvider}).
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
    private static final Map<String, String> DIGESTS = Map.of(
            "http://www.w3.org/2001/04/xmlenc#sha256", "SHA-256",
            "http://www.w3.org/2001/04/xmldsig-more#sha384", "SHA-384",
            "http://www.w3.org/2001/04/xmlenc#sha512", "SHA-512");
    private static final Set<String> TRANSFORMS = Set.of(ENVELOPED, EXC_C14N, EXC_C14N_COMMENTS, C14N, C14N_COMMENTS);
    private static final Set<String> CANONICALIZATIONS = Set.of(EXC_C14N, EXC_C14N_COMMENTS, C14N, C14N_COMMENTS);

    static {
        org.apache.xml.security.Init.init();
    }

    private static final String SIGNATURE_FAILED = "'s signature does not verify against the identity provider's certificate: the signature does not verify";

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

    /**
     * Verifies the element's enveloped signature against the configured certificates.
     *
     * <p>The caller's DOM is modified during the check: the element's {@code ID} attribute
     * is marked as the DOM's ID (it stays marked), and a DER ECDSA SignatureValue is rewritten
     * to {@code r || s} for the duration of one certificate's check and then put back. So one
     * document must not be verified from two threads at once.
     *
     * @return the canonical XML that was signed, or null when the element is unsigned
     */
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
        // with inclusive Canonical XML 1.0 (iya-sts's ECDSA signatures list none); Santuario
        // does exactly that, and returns those octets as what it verified.
        for (Element transform : transformEls) {
            String alg = Xmls.attr(transform, "Algorithm");
            if (alg == null || !TRANSFORMS.contains(alg)) {
                throw new WsFedError("signature", what + "'s signature uses the transform " + (alg == null || alg.isEmpty() ? "(none)" : alg) + ", which is refused");
            }
        }
        if (certs == null || certs.isEmpty()) {
            throw new WsFedError("signature", "no signing certificate is known for the identity provider, so " + what + " cannot be verified");
        }
        if (sameId(element, elementId) != 1) {
            throw new WsFedError("signature", what + "'s ID " + elementId + " is not unique in the document");
        }
        // Santuario resolves "#ID" by the DOM's ID attribute; it is this element's, and only its.
        element.setIdAttributeNS(null, "ID", true);
        XmlProvider provider = XmlProviders.signature(sigAlg);
        Element value = Xmls.child(signature, Xmls.DS, "SignatureValue");
        for (X509Certificate cert : certs) {
            PublicKey key = cert.getPublicKey();
            if (!keyFits(key, jca)) continue;
            String original = value == null ? null : value.getTextContent();
            String raw = jca.endsWith("withECDSA") ? rawEcdsa(original, (ECPublicKey) key) : null;
            try {
                if (raw != null) value.setTextContent(raw);
                byte[] signed = provider.verify(signature, element, key);
                if (signed != null) return new String(signed, StandardCharsets.UTF_8);
            } finally {
                if (raw != null) value.setTextContent(original);
            }
        }
        throw new WsFedError("signature", what + SIGNATURE_FAILED);
    }

    /**
     * Whether the configured certificate's key may verify the method: RSA of at least 2048
     * bits, ECDSA on P-256 or stronger. A post-quantum method checks its OID itself.
     */
    static boolean keyFits(PublicKey key, String method) {
        if (method.endsWith("withRSA")) {
            return key instanceof RSAPublicKey rsa && rsa.getModulus().bitLength() >= JwsAlgorithms.MIN_RSA_BITS;
        }
        if (method.endsWith("withECDSA")) {
            return key instanceof ECPublicKey ec && ec.getParams().getCurve().getField().getFieldSize() >= 256;
        }
        return true;
    }

    /**
     * XML Signature 1.1 ECDSA is raw r||s, which is what Santuario reads. A DER
     * Ecdsa-Sig-Value is also accepted, as before: it is rewritten to r||s for the check.
     * SignatureValue is outside SignedInfo, so this changes nothing that is signed.
     *
     * @return the raw form to verify with, or null when the value is already raw or not DER
     */
    private static String rawEcdsa(String text, ECPublicKey key) {
        if (text == null) return null;
        try {
            byte[] sig = Base64.getMimeDecoder().decode(text.replaceAll("\\s+", ""));
            int size = (key.getParams().getCurve().getField().getFieldSize() + 7) / 8;
            if (sig.length == 2 * size || sig.length < 8 || sig[0] != 0x30) return null;
            return Base64.getEncoder().encodeToString(ECDSA.transcodeSignatureToConcat(sig, 2 * size));
        } catch (Exception err) {
            Caught.warn(err);
            return null;
        }
    }

    /** @return how many elements in the element's document carry an {@code ID} attribute with this value */
    private static int sameId(Element element, String id) {
        Element root = element;
        while (root.getParentNode() instanceof Element parent) root = parent;
        int count = id.equals(root.getAttributeNS(null, "ID")) && root.hasAttributeNS(null, "ID") ? 1 : 0;
        NodeList all = root.getElementsByTagName("*");
        for (int i = 0; i < all.getLength(); i++) {
            Element el = (Element) all.item(i);
            if (el.hasAttributeNS(null, "ID") && id.equals(el.getAttributeNS(null, "ID"))) count++;
        }
        return count;
    }

    private static String algorithmOf(Element parent, String local) {
        Element element = Xmls.child(parent, Xmls.DS, local);
        String value = element == null ? null : Xmls.attr(element, "Algorithm");
        return value == null ? "" : value;
    }
}
