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
import java.math.BigInteger;
import org.bouncycastle.crypto.Digest;
import org.bouncycastle.crypto.agreement.ECDHBasicAgreement;
import org.bouncycastle.crypto.engines.AESEngine;
import org.bouncycastle.crypto.engines.RFC3394WrapEngine;
import org.bouncycastle.crypto.params.ECNamedDomainParameters;
import org.bouncycastle.crypto.params.ECPrivateKeyParameters;
import org.bouncycastle.crypto.params.ECPublicKeyParameters;
import org.bouncycastle.crypto.params.KeyParameter;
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
 *       which Santuario then decrypts the content with;</li>
 *   <li>ECDH-ES with ConcatKDF and AES key wrap. Santuario 4.0.4 supports it, but refuses the
 *       empty ConcatKDF bit string iya-sts sends ({@code PartyUInfo="00"}: "Key derivation
 *       parameter 00 is too short"), so it fails the interoperability vectors and stays here.</li>
 * </ul>
 */
public final class IyaXmlProvider implements XmlProvider {
    static final IyaXmlProvider INSTANCE = new IyaXmlProvider();

    private static final String MORE_2026 = "http://www.w3.org/2026/08/xmldsig-more#";
    static final String XENC = "http://www.w3.org/2001/04/xmlenc#";
    static final String XENC11 = "http://www.w3.org/2009/xmlenc11#";
    static final String DS = "http://www.w3.org/2000/09/xmldsig#";
    static final String DSIG11 = "http://www.w3.org/2009/xmldsig11#";
    private static final Map<String, Integer> WRAPS = Map.of(XENC + "kw-aes128", 16, XENC + "kw-aes192", 24, XENC + "kw-aes256", 32);
    private static final Map<String, String> DIGESTS = Map.of(
        XENC + "sha256", "SHA-256",
        "http://www.w3.org/2001/04/xmldsig-more#sha384", "SHA-384",
        XENC + "sha512", "SHA-512");
    static final String DSIG_MORE_2021 = "http://www.w3.org/2021/04/xmldsig-more#";
    static final String HKDF = DSIG_MORE_2021 + "hkdf";
    private static final Map<String, String> PRFS = Map.of(
        "http://www.w3.org/2001/04/xmldsig-more#hmac-sha256", "SHA-256",
        "http://www.w3.org/2001/04/xmldsig-more#hmac-sha384", "SHA-384",
        "http://www.w3.org/2001/04/xmldsig-more#hmac-sha512", "SHA-512");

    private static boolean registered;

    private IyaXmlProvider() {}

    private static final Map<String, Class<? extends PostQuantumSignature>> METHODS = Map.of(
            MORE_2026 + "ml-dsa-44", MlDsa44.class,
            MORE_2026 + "ml-dsa-65", MlDsa65.class,
            MORE_2026 + "ml-dsa-87", MlDsa87.class,
            MORE_2026 + "slh-dsa-sha2-128s", SlhDsaSha2128s.class);

    /**
     * Registers the post-quantum SignatureMethods with Santuario. Idempotent and
     * synchronized, and written once, here, never per call. It never fails class
     * initialisation: a URI another class already holds is logged here and refused at each
     * use by {@link #ours(String)}, so the other methods are unaffected.
     *
     * <p><b>The registration is process-wide:</b> Santuario's {@code SignatureAlgorithm}
     * table is static, so these URIs are registered for every user of Santuario in the JVM.
     * The registered classes refuse to initialise for verification outside this library's own
     * check, and never sign.
     */
    static synchronized void register() {
        if (registered) return;
        register(METHODS);
        registered = true;
    }

    /** Registers each method; one already registered is left as it is, for {@link #ours} to judge. */
    static void register(Map<String, Class<? extends PostQuantumSignature>> methods) {
        for (Map.Entry<String, Class<? extends PostQuantumSignature>> method : methods.entrySet()) {
            try {
                SignatureAlgorithm.register(method.getKey(), method.getValue());
            } catch (org.apache.xml.security.exceptions.AlgorithmAlreadyRegisteredException err) {
                Caught.warn(err);
            } catch (Exception err) {
                Caught.error(err);
            }
        }
    }

    /** Checks, at each use, that Santuario holds this library's own class for the method; throws otherwise. */
    static void ours(String uri) {
        Class<? extends PostQuantumSignature> expected = METHODS.get(uri);
        if (expected == null) throw new IllegalStateException(uri + " is not one of this library's post-quantum SignatureMethods");
        ours(uri, expected);
    }

    static void ours(String uri, Class<? extends PostQuantumSignature> expected) {
        String registeredBy;
        try {
            javax.xml.parsers.DocumentBuilderFactory factory = javax.xml.parsers.DocumentBuilderFactory.newInstance();
            factory.setFeature(javax.xml.XMLConstants.FEATURE_SECURE_PROCESSING, true);
            org.w3c.dom.Document doc = factory.newDocumentBuilder().newDocument();
            registeredBy = new SignatureAlgorithm(doc, uri).getJCEProviderName();
        } catch (Exception err) {
            Caught.error(err);
            throw new IllegalStateException("the post-quantum XML signature method " + uri + " cannot be checked", err);
        }
        // By name, so a second copy of this library in another class loader is accepted.
        if (!expected.getName().equals(registeredBy)) {
            throw new IllegalStateException(uri + " is registered in Santuario to " + registeredBy
                    + ", not to this library's " + expected.getName());
        }
    }

    // Set only while this library's own verification runs on this thread: the registered
    // methods verify nothing for any other Santuario user in the process.
    private static final ThreadLocal<Boolean> WITHIN = ThreadLocal.withInitial(() -> Boolean.FALSE);

    interface Check {
        boolean run() throws Exception;
    }

    /** Runs a Santuario check during which this library's post-quantum methods may verify. */
    static boolean withinThisLibrary(Check check) throws Exception {
        boolean outer = WITHIN.get();
        WITHIN.set(Boolean.TRUE);
        try {
            return check.run();
        } finally {
            WITHIN.set(outer);
        }
    }

    @Override
    public byte[] verify(Element signature, Element signed, PublicKey key, String method) {
        // The SignatureMethod is registered into Santuario, which does everything else, under
        // the same policy checks as the standard rows.
        return SantuarioXmlProvider.verify(signature, signed, key, method, Provider.IYA);
    }

    /**
     * ML-KEM decapsulation then HKDF (no salt, Info "<kem URI>|<content URI>"), or ECDH-ES
     * with ConcatKDF then AES key unwrap.
     */
    @Override
    public byte[] unwrapKey(Element encryptedKey, RecipientKey key, String contentAlg, int keyLength) throws Exception {
        Element method = child(encryptedKey, XENC, "EncryptionMethod");
        String alg = method == null ? "" : method.getAttribute("Algorithm");
        XmlPolicy.require(XmlPolicy.contentKeyLength(contentAlg) == keyLength, "not an accepted content cipher and key length");
        if (WRAPS.containsKey(alg)) {
            XmlPolicy.require(XmlPolicy.routed(AlgorithmTable.Kind.XML_KEY_WRAP, alg, Provider.IYA), "not a key wrap this library runs");
            return ecdhEs(encryptedKey, key, alg);
        }
        XmlPolicy.require(XmlPolicy.routed(AlgorithmTable.Kind.XML_KEY_TRANSPORT, alg, Provider.IYA), "not a key transport this library runs");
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
        if (!(key.parameter() instanceof MLKEMPrivateKeyParameters dk)
                || !alg.endsWith("#" + dk.getParameters().getName().toLowerCase(java.util.Locale.ROOT))) {
            throw new IllegalStateException("not an ML-KEM key of the method's size");
        }
        byte[] cipherValue = base64(text(child(child(encryptedKey, XENC, "CipherData"), XENC, "CipherValue")));
        if (cipherValue.length != kemCiphertextLength(dk.getParameters())) throw new IllegalArgumentException("ML-KEM ciphertext length");
        byte[] secret = new MLKEMExtractor(dk).extractSecret(cipherValue);
        HKDFBytesGenerator hkdf = new HKDFBytesGenerator(digest(prf));
        hkdf.init(new HKDFParameters(secret, null, info));
        byte[] derived = new byte[keyLength];
        hkdf.generateBytes(derived, 0, keyLength);
        return derived;
    }

    /**
     * ECDH-ES with ConcatKDF (XML Encryption 1.1 sections 5.6.2 and 5.4.1) and AES key unwrap
     * (RFC 3394). {@code XmlEncryption} has already checked the shape: the KDF, its digest,
     * the bit strings and the originator key's curve.
     */
    private static byte[] ecdhEs(Element encryptedKey, RecipientKey recipient, String wrapAlg) throws Exception {
        if (!(recipient.parameter() instanceof ECPrivateKeyParameters key)
                || !(key.getParameters() instanceof ECNamedDomainParameters domain)) {
            throw new IllegalStateException("not a named-curve EC key");
        }
        Element agreement = descendant(child(encryptedKey, DS, "KeyInfo"), XENC, "AgreementMethod");
        XmlPolicy.require(agreement != null && (XENC11 + "ECDH-ES").equals(agreement.getAttribute("Algorithm")), "no ECDH-ES AgreementMethod");
        Element kdf = child(agreement, XENC11, "KeyDerivationMethod");
        XmlPolicy.require(kdf != null && (XENC11 + "ConcatKDF").equals(kdf.getAttribute("Algorithm")), "not ConcatKDF");
        Element params = child(kdf, XENC11, "ConcatKDFParams");
        Element digestMethod = child(params, DS, "DigestMethod");
        String digestName = digestMethod == null ? null : DIGESTS.get(digestMethod.getAttribute("Algorithm"));
        XmlPolicy.require(digestName != null, "the ConcatKDF digest is not SHA-256, SHA-384 or SHA-512");
        byte[] otherInfo = concat(bitString(params, "AlgorithmID"), bitString(params, "PartyUInfo"), bitString(params, "PartyVInfo"),
            bitString(params, "SuppPubInfo"), bitString(params, "SuppPrivInfo"));
        Element value = descendant(child(agreement, XENC, "OriginatorKeyInfo"), DSIG11, "ECKeyValue");
        Element curve = child(value, DSIG11, "NamedCurve");
        String curveUri = curve == null ? "" : curve.getAttribute("URI");
        XmlPolicy.require(curveUri.equals("urn:oid:" + domain.getName().getId()), "the originator key is not on the decryption key's curve");
        byte[] point = base64(text(child(value, DSIG11, "PublicKey")));
        ECPublicKeyParameters originator = new ECPublicKeyParameters(domain.getCurve().decodePoint(point), domain);
        ECDHBasicAgreement ecdh = new ECDHBasicAgreement();
        ecdh.init(key);
        BigInteger shared = ecdh.calculateAgreement(originator);
        byte[] z = fixed(shared, (domain.getCurve().getFieldSize() + 7) / 8);
        int length = WRAPS.get(wrapAlg);
        Digest hash = digest(digestName);
        byte[] kek = new byte[length];
        byte[] block = new byte[hash.getDigestSize()];
        for (int counter = 1, offset = 0; offset < length; counter++, offset += block.length) {
            hash.update(new byte[] {(byte) (counter >>> 24), (byte) (counter >>> 16), (byte) (counter >>> 8), (byte) counter}, 0, 4);
            hash.update(z, 0, z.length);
            hash.update(otherInfo, 0, otherInfo.length);
            hash.doFinal(block, 0);
            System.arraycopy(block, 0, kek, offset, Math.min(block.length, length - offset));
        }
        byte[] cipherValue = base64(text(child(child(encryptedKey, XENC, "CipherData"), XENC, "CipherValue")));
        RFC3394WrapEngine wrap = new RFC3394WrapEngine(AESEngine.newInstance());
        wrap.init(false, new KeyParameter(kek));
        return wrap.unwrap(cipherValue, 0, cipherValue.length);
    }

    /** A ConcatKDFParams attribute: hex, whose first octet counts the padding bits (it must be 0). */
    private static byte[] bitString(Element params, String name) {
        String hex = params.getAttribute(name);
        if (hex.isEmpty()) return new byte[0];
        XmlPolicy.require(hex.length() % 2 == 0 && hex.startsWith("00"), "ConcatKDFParams " + name + " is not a whole-octet bit string");
        return java.util.HexFormat.of().parseHex(hex.substring(2));
    }

    private static byte[] fixed(BigInteger value, int size) {
        byte[] raw = value.toByteArray();
        if (raw.length == size) return raw;
        byte[] out = new byte[size];
        if (raw.length > size) System.arraycopy(raw, raw.length - size, out, 0, size);
        else System.arraycopy(raw, 0, out, size - raw.length, raw.length);
        return out;
    }

    private static byte[] concat(byte[]... parts) {
        int length = 0;
        for (byte[] part : parts) length += part.length;
        byte[] out = new byte[length];
        int offset = 0;
        for (byte[] part : parts) {
            System.arraycopy(part, 0, out, offset, part.length);
            offset += part.length;
        }
        return out;
    }

    private static Element descendant(Element parent, String ns, String local) {
        if (parent == null) return null;
        var nodes = parent.getElementsByTagNameNS(ns, local);
        return nodes.getLength() == 0 ? null : (Element) nodes.item(0);
    }

    @Override
    public byte[] decrypt(Element encryptedData, String contentAlgorithm, byte[] contentKey, boolean allowCbc) {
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

        // The class name: register() reads it back to tell this library's implementation
        // from anything else registered under the same URI.
        @Override
        protected String engineGetJCEProviderName() {
            return getClass().getName();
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
            // Registered process-wide, but usable only inside this library's own check.
            if (!WITHIN.get()) throw new XMLSignatureException("empty", new Object[] {"only this library's own verification uses this method"});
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
            // Registered process-wide, but it verifies only inside this library's own check.
            if (publicKey == null || !WITHIN.get()) return false;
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
