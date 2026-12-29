// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT
package com.iyasec.wsfed;

import com.iyasec.wsfed.crypto.RecipientKey;
import com.iyasec.wsfed.crypto.XmlProvider;
import com.iyasec.wsfed.crypto.XmlProviders;
import java.security.KeyFactory;
import java.security.PrivateKey;
import java.security.cert.X509Certificate;
import java.security.spec.PKCS8EncodedKeySpec;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.pkcs.PrivateKeyInfo;
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo;
import org.bouncycastle.asn1.x9.X9ObjectIdentifiers;
import org.bouncycastle.crypto.Digest;
import org.bouncycastle.crypto.digests.SHA1Digest;
import org.bouncycastle.crypto.digests.SHA256Digest;
import org.bouncycastle.crypto.digests.SHA384Digest;
import org.bouncycastle.crypto.digests.SHA512Digest;
import org.bouncycastle.crypto.params.AsymmetricKeyParameter;
import org.bouncycastle.crypto.params.ECNamedDomainParameters;
import org.bouncycastle.crypto.params.ECPrivateKeyParameters;
import org.bouncycastle.crypto.params.MLKEMPrivateKeyParameters;
import org.bouncycastle.crypto.params.RSAKeyParameters;
import org.w3c.dom.Element;
import org.w3c.dom.Node;

/**
 * Decrypting an encrypted token, EncryptedID or EncryptedAttribute (XML Encryption 1.1, in
 * the shapes iya-sts sends to a SAML SP: sig-interop-vectors/OUTBOUND_SPEC.md section 10).
 *
 * <ul>
 *   <li>Key transport: RSA-OAEP ({@code xmlenc#rsa-oaep-mgf1p}, {@code xmlenc11#rsa-oaep} with
 *       any of SHA-1/256/384/512 as digest and MGF1 hash, independently); ECDH-ES key agreement
 *       ({@code xmlenc11#ECDH-ES}, ConcatKDF with SHA-256/384/512, then {@code kw-aes128/192/256});
 *       ML-KEM-512/768/1024 ({@code 2026/08 xmldsig-more#ml-kem-*}, HKDF with HMAC-SHA-256/384/512,
 *       the output is the content key). RSA PKCS#1 v1.5 is refused.</li>
 *   <li>Content: AES-128/192/256-GCM; AES-CBC only when the caller allows it.</li>
 *   <li>Every failure of the cryptography itself (wrong key, a tag or padding that does not check,
 *       a ciphertext of the wrong length) is the one message {@link #FAILED}.</li>
 * </ul>
 *
 * <p>This class is the policy: the allow-lists, the key type each method needs, the shape
 * of the ECDH-ES and ML-KEM parameters, a CipherValue and never a CipherReference, the one
 * error. Apache Santuario's {@code XMLCipher} decrypts RSA-OAEP key transport and the content
 * (AES-GCM, AES-CBC); ML-KEM with HKDF, and ECDH-ES with ConcatKDF and AES key wrap (which
 * Santuario 4.0.4 refuses in the form iya-sts sends), are this library's own
 * ({@code crypto.IyaXmlProvider}), chosen by {@code crypto.AlgorithmTable}.
 */
public final class XmlEncryption {
    /** The one message for every cryptographic failure, so that no failure tells one cause from another. */
    public static final String FAILED = "the encrypted content could not be decrypted";
    static final String XENC = "http://www.w3.org/2001/04/xmlenc#";
    static final String XENC11 = "http://www.w3.org/2009/xmlenc11#";
    static final String DS = "http://www.w3.org/2000/09/xmldsig#";
    static final String DSIG11 = "http://www.w3.org/2009/xmldsig11#";
    static final String DSIG_MORE_2021 = "http://www.w3.org/2021/04/xmldsig-more#";
    public static final String RSA_OAEP_MGF1P = XENC + "rsa-oaep-mgf1p";
    public static final String RSA_OAEP = XENC11 + "rsa-oaep";
    public static final String ECDH_ES = XENC11 + "ECDH-ES";
    public static final String CONCAT_KDF = XENC11 + "ConcatKDF";
    public static final String HKDF = DSIG_MORE_2021 + "hkdf";
    public static final String ML_KEM_512 = "http://www.w3.org/2026/08/xmldsig-more#ml-kem-512";
    public static final String ML_KEM_768 = "http://www.w3.org/2026/08/xmldsig-more#ml-kem-768";
    public static final String ML_KEM_1024 = "http://www.w3.org/2026/08/xmldsig-more#ml-kem-1024";
    public static final String AES128_GCM = XENC11 + "aes128-gcm";
    public static final String AES192_GCM = XENC11 + "aes192-gcm";
    public static final String AES256_GCM = XENC11 + "aes256-gcm";
    public static final String AES128_CBC = XENC + "aes128-cbc";
    public static final String AES192_CBC = XENC + "aes192-cbc";
    public static final String AES256_CBC = XENC + "aes256-cbc";
    private static final Map<String, Integer> WRAPS = Map.of(XENC + "kw-aes128", 16, XENC + "kw-aes192", 24, XENC + "kw-aes256", 32);
    private static final Map<String, CipherSpec> CIPHERS = Map.of(
        AES128_GCM, new CipherSpec(true, 16), AES192_GCM, new CipherSpec(true, 24), AES256_GCM, new CipherSpec(true, 32),
        AES128_CBC, new CipherSpec(false, 16), AES192_CBC, new CipherSpec(false, 24), AES256_CBC, new CipherSpec(false, 32));
    private static final Map<String, String> DIGESTS = Map.of(
        "http://www.w3.org/2000/09/xmldsig#sha1", "SHA-1",
        XENC + "sha256", "SHA-256",
        "http://www.w3.org/2001/04/xmldsig-more#sha384", "SHA-384",
        XENC + "sha512", "SHA-512");
    private static final Map<String, String> MGFS = Map.of(
        XENC11 + "mgf1sha1", "SHA-1", XENC11 + "mgf1sha256", "SHA-256",
        XENC11 + "mgf1sha384", "SHA-384", XENC11 + "mgf1sha512", "SHA-512");
    private static final Map<String, ASN1ObjectIdentifier> CURVES = Map.of(
        "urn:oid:1.2.840.10045.3.1.7", X9ObjectIdentifiers.prime256v1,
        "urn:oid:1.3.132.0.34", new ASN1ObjectIdentifier("1.3.132.0.34"),
        "urn:oid:1.3.132.0.35", new ASN1ObjectIdentifier("1.3.132.0.35"));
    /** The key transport and agreement methods accepted, by recipient key type, for metadata and docs. */
    public static final Map<String, List<String>> KEY_METHODS = Map.of(
        "RSA", List.of(RSA_OAEP, RSA_OAEP_MGF1P),
        "EC", List.of(ECDH_ES),
        "ML-KEM-512", List.of(ML_KEM_512),
        "ML-KEM-768", List.of(ML_KEM_768),
        "ML-KEM-1024", List.of(ML_KEM_1024));
    /** The content ciphers accepted without the CBC opt-in. */
    public static final List<String> GCM_CIPHERS = List.of(AES256_GCM, AES192_GCM, AES128_GCM);
    /** The CBC content ciphers, accepted only with the opt-in. */
    public static final List<String> CBC_CIPHERS = List.of(AES256_CBC, AES192_CBC, AES128_CBC);

    private record CipherSpec(boolean gcm, int keyLength) {}

    private XmlEncryption() {}

    /**
     * A key that decrypts: RSA (2048 bits or more), EC on P-256/P-384/P-521, or ML-KEM-512/768/1024.
     */
    public static final class DecryptionKey {
        private final AsymmetricKeyParameter key;
        private final String type;
        private final RecipientKey recipient;

        private DecryptionKey(AsymmetricKeyParameter key) {
            this.key = key;
            if (key instanceof RSAKeyParameters rsa) {
                if (rsa.getModulus().bitLength() < 2048) {
                    throw new WsFedError("config", "the decryption key is RSA with " + rsa.getModulus().bitLength() + " bits; at least 2048 are required");
                }
                type = "RSA";
            } else if (key instanceof ECPrivateKeyParameters ec) {
                if (!(ec.getParameters() instanceof ECNamedDomainParameters named) || !CURVES.containsValue(named.getName())) {
                    throw new WsFedError("config", "the decryption key is EC on a curve other than P-256, P-384 and P-521");
                }
                type = "EC";
            } else if (key instanceof MLKEMPrivateKeyParameters kem) {
                type = kem.getParameters().getName().toUpperCase(java.util.Locale.ROOT);
            } else {
                throw new WsFedError("config", "the decryption key is " + key.getClass().getSimpleName().replace("PrivateKeyParameters", "")
                    + "; an RSA, EC (P-256/P-384/P-521) or ML-KEM key decrypts");
            }
            recipient = new RecipientKey(key, "RSA".equals(type) || "EC".equals(type) ? jdk(key, type) : null);
        }

        // The JDK form Santuario decrypts with, made once per key.
        private static PrivateKey jdk(AsymmetricKeyParameter key, String type) {
            try {
                PrivateKeyInfo info = org.bouncycastle.crypto.util.PrivateKeyInfoFactory.createPrivateKeyInfo(key);
                return KeyFactory.getInstance(type).generatePrivate(new PKCS8EncodedKeySpec(info.getEncoded()));
            } catch (Exception err) {
                Caught.error(err);
                throw new WsFedError("config", "the decryption key cannot be read: " + err.getMessage(), err);
            }
        }

        /** Reads a PEM private key: PKCS#8, PKCS#1 RSA or SEC 1 EC. */
        public static DecryptionKey fromPem(String pem) {
            return new DecryptionKey(KeyParams.readPrivate(pem));
        }

        /** A JDK private key (RSA or EC). */
        public static DecryptionKey of(PrivateKey key) {
            try {
                return new DecryptionKey(KeyParams.parameter(PrivateKeyInfo.getInstance(key.getEncoded())));
            } catch (WsFedError err) {
                throw err;
            } catch (Exception err) {
                Caught.error(err);
                throw new WsFedError("config", "the decryption key cannot be read: " + err.getMessage(), err);
            }
        }

        /** @return {@code RSA}, {@code EC}, {@code ML-KEM-512}, {@code ML-KEM-768} or {@code ML-KEM-1024} */
        public String type() {
            return type;
        }

        /** @return whether the certificate holds this key's public half */
        public boolean matches(X509Certificate certificate) {
            try {
                SubjectPublicKeyInfo spki = org.bouncycastle.asn1.x509.Certificate.getInstance(certificate.getEncoded()).getSubjectPublicKeyInfo();
                return Arrays.equals(spki.getEncoded(), KeyParams.publicInfo(key).getEncoded());
            } catch (Exception err) {
                Caught.warn(err);
                return false;
            }
        }
    }

    /** {@link #decryptElement(Element, DecryptionKey, boolean)} with a JDK key and CBC refused. */
    public static String decryptElement(Element encrypted, PrivateKey key) {
        return decryptElement(encrypted, DecryptionKey.of(key), false);
    }

    /**
     * Decrypts one encrypted element and returns the plaintext XML.
     *
     * @param encrypted the {@code EncryptedAssertion}, {@code EncryptedID} or {@code EncryptedAttribute}
     * @param key the service provider's decryption key
     * @param allowCbc whether AES-CBC content is accepted (it has no integrity of its own)
     * @return the decrypted XML
     */
    public static String decryptElement(Element encrypted, DecryptionKey key, boolean allowCbc) {
        Element data = XENC.equals(encrypted.getNamespaceURI()) && "EncryptedData".equals(encrypted.getLocalName())
            ? encrypted : child(encrypted, XENC, "EncryptedData");
        if (data == null) fail("<" + encrypted.getLocalName() + "> has no EncryptedData");
        String alg = algorithm(child(data, XENC, "EncryptionMethod"));
        CipherSpec cipher = CIPHERS.get(alg);
        if (cipher == null) fail("the content is encrypted with " + named(alg) + ", which is not supported (AES-GCM; AES-CBC only when allowed)");
        if (!cipher.gcm && !allowCbc) {
            fail("the content is encrypted with " + alg + "; AES-CBC is refused unless the configuration allows it (allowCbcDecryption)");
        }
        List<Element> encryptedKeys = descendants(encrypted, XENC, "EncryptedKey");
        if (encryptedKeys.isEmpty()) fail("<" + encrypted.getLocalName() + "> carries no EncryptedKey");
        base64(text(cipherValue(data)));
        byte[] contentKey = contentKey(encryptedKeys.get(0), key, alg, cipher.keyLength);
        XmlProvider provider = XmlProviders.content(alg);
        byte[] plain = crypto(() -> provider.decrypt(data, alg, contentKey, allowCbc));
        return new String(plain, java.nio.charset.StandardCharsets.UTF_8);
    }

    /**
     * The CipherValue, which is the only CipherData read: a CipherReference would make the
     * decryptor dereference a URI from the message, so its absence is the one error.
     */
    private static Element cipherValue(Element encrypted) {
        Element cipherData = child(encrypted, XENC, "CipherData");
        Element value = child(cipherData, XENC, "CipherValue");
        if (value == null || child(cipherData, XENC, "CipherReference") != null) throw new WsFedError("decryption", FAILED);
        return value;
    }

    private static byte[] contentKey(Element encryptedKey, DecryptionKey key, String contentAlg, int keyLength) {
        Element method = child(encryptedKey, XENC, "EncryptionMethod");
        String alg = algorithm(method);
        base64(text(cipherValue(encryptedKey)));
        if (RSA_OAEP_MGF1P.equals(alg) || RSA_OAEP.equals(alg)) {
            needs(key, "RSA", alg);
            String digest = DIGESTS.getOrDefault(algorithm(child(method, DS, "DigestMethod"), "http://www.w3.org/2000/09/xmldsig#sha1"), "");
            if (digest.isEmpty()) fail("the OAEP digest " + algorithm(child(method, DS, "DigestMethod")) + " is not supported");
            if (RSA_OAEP.equals(alg)) {
                Element mgfElement = child(method, XENC11, "MGF");
                if (mgfElement != null && !MGFS.containsKey(algorithm(mgfElement))) {
                    fail("the OAEP mask generation function " + algorithm(mgfElement) + " is not supported");
                }
            }
        } else if (WRAPS.containsKey(alg)) {
            Element agreement = descendant(child(encryptedKey, DS, "KeyInfo"), XENC, "AgreementMethod");
            if (agreement == null || !ECDH_ES.equals(algorithm(agreement))) {
                fail("the content key is wrapped with " + alg + " and no ECDH-ES AgreementMethod; nothing else derives the wrapping key");
            }
            needs(key, "EC", ECDH_ES);
            checkEcdhEs(agreement, (ECPrivateKeyParameters) key.key);
        } else if (KEY_METHODS.get("ML-KEM-512").contains(alg) || KEY_METHODS.get("ML-KEM-768").contains(alg) || KEY_METHODS.get("ML-KEM-1024").contains(alg)) {
            needs(key, "ML-KEM-" + alg.substring(alg.lastIndexOf('-') + 1), alg);
        } else {
            fail("the content key is protected with " + named(alg) + ", which is not supported (RSA-OAEP, ECDH-ES with AES key wrap, ML-KEM)");
        }
        XmlProvider provider = XmlProviders.keyTransport(alg);
        if (provider == null) fail("the content key is protected with " + named(alg) + ", which is not supported");
        byte[] out = crypto(() -> provider.unwrapKey(encryptedKey, key.recipient, contentAlg, keyLength));
        if (out.length != keyLength) throw new WsFedError("decryption", FAILED);
        return out;
    }

    /**
     * The shape of an ECDH-ES agreement with ConcatKDF (XML Encryption 1.1 sections 5.6.2 and
     * 5.4.1) that Santuario then computes: ConcatKDF with SHA-256/384/512, whole-octet bit
     * strings, and an originator ECKeyValue that is a point on the decryption key's curve.
     */
    private static void checkEcdhEs(Element agreement, ECPrivateKeyParameters key) {
        Element kdf = child(agreement, XENC11, "KeyDerivationMethod");
        if (kdf == null || !CONCAT_KDF.equals(algorithm(kdf))) fail("the ECDH-ES key derivation must be " + CONCAT_KDF);
        Element params = child(kdf, XENC11, "ConcatKDFParams");
        if (params == null) fail("the ConcatKDF has no ConcatKDFParams");
        String digest = DIGESTS.getOrDefault(algorithm(child(params, DS, "DigestMethod")), "");
        if (digest.isEmpty() || "SHA-1".equals(digest)) fail("the ConcatKDF digest " + named(algorithm(child(params, DS, "DigestMethod"))) + " is not supported (SHA-256/384/512)");
        for (String name : List.of("AlgorithmID", "PartyUInfo", "PartyVInfo", "SuppPubInfo", "SuppPrivInfo")) bitString(params, name);
        Element value = descendant(child(agreement, XENC, "OriginatorKeyInfo"), DSIG11, "ECKeyValue");
        if (value == null) fail("the AgreementMethod has no originator ECKeyValue");
        Element curve = child(value, DSIG11, "NamedCurve");
        ASN1ObjectIdentifier oid = curve == null ? null : CURVES.get(curve.getAttribute("URI"));
        ECNamedDomainParameters domain = (ECNamedDomainParameters) key.getParameters();
        if (oid == null || !oid.equals(domain.getName())) fail("the originator key is not on the decryption key's curve");
        byte[] point = base64(text(child(value, DSIG11, "PublicKey")));
        // Throws when the point is not on the curve: the one error, as any other bad key.
        crypto(() -> domain.getCurve().decodePoint(point).getEncoded(false));
    }

    /** A ConcatKDFParams attribute: hex, whose first octet counts the padding bits (it must be 0). */
    private static byte[] bitString(Element params, String name) {
        String hex = params.getAttribute(name);
        if (hex.isEmpty()) return new byte[0];
        if (hex.length() % 2 != 0 || hex.length() < 2 || !hex.startsWith("00")) fail("ConcatKDFParams " + name + " is not a whole-octet bit string");
        try {
            return java.util.HexFormat.of().parseHex(hex.substring(2));
        } catch (IllegalArgumentException err) {
            Caught.warn(err);
            fail("ConcatKDFParams " + name + " is not hex");
            return new byte[0];
        }
    }

    private interface Step {
        byte[] run() throws Exception;
    }

    private static byte[] crypto(Step step) {
        try {
            return step.run();
        } catch (WsFedError err) {
            throw err;
        } catch (Exception err) {
            Caught.warn(err);
            throw new WsFedError("decryption", FAILED, err);
        }
    }

    private static void needs(DecryptionKey key, String type, String alg) {
        if (!key.type.equals(type)) {
            fail("the content key is protected with " + alg + ", which needs a " + type + " decryption key; this service provider's is " + key.type);
        }
    }

    static Digest digest(String name) {
        return switch (name) {
            case "SHA-1" -> new SHA1Digest();
            case "SHA-256" -> new SHA256Digest();
            case "SHA-384" -> new SHA384Digest();
            default -> new SHA512Digest();
        };
    }

    private static Element child(Element parent, String ns, String local) {
        if (parent == null) return null;
        for (Node node = parent.getFirstChild(); node != null; node = node.getNextSibling()) {
            if (node instanceof Element element && ns.equals(element.getNamespaceURI()) && local.equals(element.getLocalName())) return element;
        }
        return null;
    }

    private static Element descendant(Element parent, String ns, String local) {
        List<Element> found = descendants(parent, ns, local);
        return found.isEmpty() ? null : found.get(0);
    }

    private static List<Element> descendants(Element parent, String ns, String local) {
        List<Element> out = new ArrayList<>();
        if (parent == null) return out;
        var nodes = parent.getElementsByTagNameNS(ns, local);
        for (int i = 0; i < nodes.getLength(); i++) out.add((Element) nodes.item(i));
        return out;
    }

    private static String algorithm(Element element) {
        return algorithm(element, "");
    }

    private static String algorithm(Element element, String absent) {
        if (element == null || !element.hasAttribute("Algorithm")) return absent;
        return element.getAttribute("Algorithm");
    }

    private static String text(Element element) {
        return element == null ? "" : element.getTextContent();
    }

    private static String named(String alg) {
        return alg == null || alg.isEmpty() ? "(none)" : alg;
    }

    private static byte[] base64(String value) {
        try {
            return Base64.getMimeDecoder().decode(value.replaceAll("\\s+", ""));
        } catch (IllegalArgumentException err) {
            Caught.warn(err);
            fail("a CipherValue is not base64");
            return new byte[0];
        }
    }

    private static void fail(String message) {
        throw new WsFedError("decryption", message);
    }
}
