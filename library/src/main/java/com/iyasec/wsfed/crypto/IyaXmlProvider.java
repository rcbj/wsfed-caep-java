// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

package com.iyasec.wsfed.crypto;

import com.iyasec.wsfed.Caught;
import com.iyasec.wsfed.WsFedError;
import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.security.Key;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.spec.AlgorithmParameterSpec;
import java.util.Arrays;
import java.util.Base64;
import java.util.Map;
import org.apache.xml.security.algorithms.SignatureAlgorithm;
import org.apache.xml.security.algorithms.SignatureAlgorithmSpi;
import org.apache.xml.security.signature.XMLSignatureException;
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo;
import org.bouncycastle.crypto.Digest;
import org.bouncycastle.crypto.digests.SHA256Digest;
import org.bouncycastle.crypto.digests.SHA384Digest;
import org.bouncycastle.crypto.digests.SHA512Digest;
import org.bouncycastle.crypto.generators.HKDFBytesGenerator;
import org.bouncycastle.crypto.kems.MLKEMExtractor;
import org.bouncycastle.crypto.params.HKDFParameters;
import org.bouncycastle.crypto.params.MLKEMParameters;
import org.bouncycastle.crypto.params.MLKEMPrivateKeyParameters;
import org.w3c.dom.Element;
import org.w3c.dom.Node;

/**
 * This library's own XML Security code, for what no released Santuario supports:
 *
 * <ul>
 *   <li>the ML-DSA-44/65/87 and SLH-DSA-SHA2-128s SignatureMethods
 *       (draft-eastlake-rfc9231bis-xmlsec-uris), registered into Santuario's
 *       {@link SignatureAlgorithm} registry once, so Santuario still parses the signature,
 *       canonicalizes SignedInfo, dereferences and digests the Reference, and only the
 *       signature value is checked here (pure, empty context, on Bouncy Castle's
 *       lightweight API);</li>
 *   <li>ML-KEM-512/768/1024 key transport with HKDF: the HKDF output is the content key,
 *       which Santuario then decrypts the content with.</li>
 * </ul>
 */
public final class IyaXmlProvider implements XmlProvider {
    static final IyaXmlProvider INSTANCE = new IyaXmlProvider();

    private static final String MORE_2026 = "http://www.w3.org/2026/08/xmldsig-more#";
    static final String XENC11 = "http://www.w3.org/2009/xmlenc11#";
    static final String DSIG_MORE_2021 = "http://www.w3.org/2021/04/xmldsig-more#";
    static final String HKDF = DSIG_MORE_2021 + "hkdf";
    private static final Map<String, String> PRFS = Map.of(
        "http://www.w3.org/2001/04/xmldsig-more#hmac-sha256", "SHA-256",
        "http://www.w3.org/2001/04/xmldsig-more#hmac-sha384", "SHA-384",
        "http://www.w3.org/2001/04/xmldsig-more#hmac-sha512", "SHA-512");

    private static boolean registered;

    private IyaXmlProvider() {}

    /**
     * Registers the post-quantum SignatureMethods with Santuario. Idempotent and
     * synchronized: Santuario's registry is process-global, so it is written once, here,
     * and never per call.
     */
    static synchronized void register() {
        if (registered) return;
        try {
            SignatureAlgorithm.register(MORE_2026 + "ml-dsa-44", MlDsa44.class);
            SignatureAlgorithm.register(MORE_2026 + "ml-dsa-65", MlDsa65.class);
            SignatureAlgorithm.register(MORE_2026 + "ml-dsa-87", MlDsa87.class);
            SignatureAlgorithm.register(MORE_2026 + "slh-dsa-sha2-128s", SlhDsaSha2128s.class);
        } catch (Exception err) {
            Caught.error(err);
            throw new IllegalStateException("the post-quantum XML signature methods cannot be registered", err);
        }
        registered = true;
    }

    @Override
    public byte[] verify(Element signature, Element signed, PublicKey key) {
        // The SignatureMethod is registered into Santuario, which does everything else.
        return SantuarioXmlProvider.INSTANCE.verify(signature, signed, key);
    }

    /** ML-KEM decapsulation, then HKDF (no salt, Info "<kem URI>|<content URI>"). */
    @Override
    public byte[] unwrapKey(Element encryptedKey, RecipientKey key, String contentAlg, int keyLength) {
        Element method = child(encryptedKey, "http://www.w3.org/2001/04/xmlenc#", "EncryptionMethod");
        String alg = method == null ? "" : method.getAttribute("Algorithm");
        Element kdf = child(method, XENC11, "KeyDerivationMethod");
        if (kdf == null || !HKDF.equals(kdf.getAttribute("Algorithm"))) fail("the ML-KEM key derivation must be " + HKDF);
        Element params = child(kdf, DSIG_MORE_2021, "HKDFParams");
        Element prfElement = child(params, DSIG_MORE_2021, "PRF");
        String prfUri = prfElement == null || !prfElement.hasAttribute("Algorithm") ? "" : prfElement.getAttribute("Algorithm");
        String prf = PRFS.getOrDefault(prfUri, "");
        if (prf.isEmpty()) fail("the HKDF PRF " + (prfUri.isEmpty() ? "(none)" : prfUri) + " is not supported (hmac-sha256/384/512)");
        if (keyLengthOf(params) != keyLength) fail("the HKDF KeyLength is not the content cipher's key length (" + keyLength + ")");
        byte[] info = base64(text(child(params, DSIG_MORE_2021, "Info")));
        byte[] expected = (alg + "|" + contentAlg).getBytes(StandardCharsets.US_ASCII);
        if (!Arrays.equals(info, expected)) fail("the HKDF Info is not \"<kem URI>|<content cipher URI>\"");
        if (!(key.parameter() instanceof MLKEMPrivateKeyParameters dk)) {
            throw new IllegalStateException("not an ML-KEM key");
        }
        byte[] cipherValue = base64(text(child(child(encryptedKey, "http://www.w3.org/2001/04/xmlenc#", "CipherData"),
                "http://www.w3.org/2001/04/xmlenc#", "CipherValue")));
        if (cipherValue.length != kemCiphertextLength(dk.getParameters())) throw new IllegalArgumentException("ML-KEM ciphertext length");
        byte[] secret = new MLKEMExtractor(dk).extractSecret(cipherValue);
        HKDFBytesGenerator hkdf = new HKDFBytesGenerator(digest(prf));
        hkdf.init(new HKDFParameters(secret, null, info));
        byte[] derived = new byte[keyLength];
        hkdf.generateBytes(derived, 0, keyLength);
        return derived;
    }

    @Override
    public byte[] decrypt(Element encryptedData, String contentAlgorithm, byte[] contentKey) {
        throw new UnsupportedOperationException("every content cipher is Santuario's");
    }

    private static int kemCiphertextLength(MLKEMParameters parameters) {
        if (parameters == MLKEMParameters.ml_kem_512) return 768;
        if (parameters == MLKEMParameters.ml_kem_768) return 1088;
        return 1568;
    }

    private static int keyLengthOf(Element params) {
        try {
            return Integer.parseInt(text(child(params, DSIG_MORE_2021, "KeyLength")).strip());
        } catch (NumberFormatException err) {
            Caught.warn(err);
            return -1;
        }
    }

    private static Digest digest(String name) {
        return switch (name) {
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

    private static String text(Element element) {
        return element == null ? "" : element.getTextContent();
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

    /**
     * A post-quantum SignatureMethod for Santuario: verification only, pure with an empty
     * context, over the canonical SignedInfo Santuario feeds it. The certificate's key must
     * carry the method's OID with no parameters.
     */
    public abstract static class PostQuantumSignature extends SignatureAlgorithmSpi {
        private final String uri;
        private final String name;
        private final String oid;
        private final ByteArrayOutputStream data = new ByteArrayOutputStream();
        private byte[] publicKey;

        PostQuantumSignature(String uri, String name, String oid) {
            this.uri = uri;
            this.name = name;
            this.oid = oid;
        }

        @Override
        protected String engineGetURI() {
            return uri;
        }

        @Override
        protected String engineGetJCEAlgorithmString() {
            return name;
        }

        @Override
        protected String engineGetJCEProviderName() {
            return "iya (Bouncy Castle lightweight API)";
        }

        @Override
        protected void engineUpdate(byte[] input) {
            data.writeBytes(input);
        }

        @Override
        protected void engineUpdate(byte input) {
            data.write(input);
        }

        @Override
        protected void engineUpdate(byte[] buf, int offset, int len) {
            data.write(buf, offset, len);
        }

        @Override
        protected void engineInitVerify(Key key) throws XMLSignatureException {
            data.reset();
            publicKey = null;
            try {
                SubjectPublicKeyInfo spki = SubjectPublicKeyInfo.getInstance(key.getEncoded());
                if (oid.equals(spki.getAlgorithm().getAlgorithm().getId()) && spki.getAlgorithm().getParameters() == null) {
                    publicKey = spki.getPublicKeyData().getOctets();
                }
            } catch (RuntimeException err) {
                Caught.warn(err);
            }
        }

        @Override
        protected boolean engineVerify(byte[] signature) {
            if (publicKey == null) return false;
            byte[] message = data.toByteArray();
            if (name.startsWith("ML-DSA")) return IyaJoseProvider.verifyMlDsa(name, publicKey, new byte[0], message, signature);
            return IyaJoseProvider.verifySlhDsa(name, publicKey, message, signature);
        }

        @Override
        protected void engineInitSign(Key key) throws XMLSignatureException {
            throw new XMLSignatureException("empty", new Object[] {"this library verifies only"});
        }

        @Override
        protected void engineInitSign(Key key, SecureRandom random) throws XMLSignatureException {
            engineInitSign(key);
        }

        @Override
        protected void engineInitSign(Key key, AlgorithmParameterSpec spec) throws XMLSignatureException {
            engineInitSign(key);
        }

        @Override
        protected byte[] engineSign() throws XMLSignatureException {
            throw new XMLSignatureException("empty", new Object[] {"this library verifies only"});
        }

        @Override
        protected void engineSetParameter(AlgorithmParameterSpec params) throws XMLSignatureException {
            throw new XMLSignatureException("empty", new Object[] {"no parameters"});
        }

        @Override
        protected void engineSetHMACOutputLength(int length) throws XMLSignatureException {
            throw new XMLSignatureException("empty", new Object[] {"not an HMAC"});
        }
    }

    public static final class MlDsa44 extends PostQuantumSignature {
        public MlDsa44() {
            super(MORE_2026 + "ml-dsa-44", "ML-DSA-44", "2.16.840.1.101.3.4.3.17");
        }
    }

    public static final class MlDsa65 extends PostQuantumSignature {
        public MlDsa65() {
            super(MORE_2026 + "ml-dsa-65", "ML-DSA-65", "2.16.840.1.101.3.4.3.18");
        }
    }

    public static final class MlDsa87 extends PostQuantumSignature {
        public MlDsa87() {
            super(MORE_2026 + "ml-dsa-87", "ML-DSA-87", "2.16.840.1.101.3.4.3.19");
        }
    }

    public static final class SlhDsaSha2128s extends PostQuantumSignature {
        public SlhDsaSha2128s() {
            super(MORE_2026 + "slh-dsa-sha2-128s", "SLH-DSA-SHA2-128s", "2.16.840.1.101.3.4.3.20");
        }
    }
}
