// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT
package com.iyasec.wsfed.crypto;

import com.iyasec.wsfed.Json;
import com.iyasec.wsfed.Xmls;
import java.io.ByteArrayInputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyFactory;
import java.security.PublicKey;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.security.spec.PKCS8EncodedKeySpec;
import java.util.Arrays;
import java.util.Base64;
import java.util.Map;
import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import org.apache.xml.security.algorithms.SignatureAlgorithm;
import org.apache.xml.security.signature.XMLSignature;
import org.bouncycastle.crypto.util.PrivateKeyFactory;
import org.junit.jupiter.api.Test;
import org.w3c.dom.Element;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * The providers called directly, without the facades in front of them: each applies the
 * algorithm table and the key rules itself, and the XML it decrypts or verifies is the
 * element's own.
 */
class XmlProviderPolicyTest {
    private static final String DSIG = "http://www.w3.org/2000/09/xmldsig#";
    private static final String XENC = "http://www.w3.org/2001/04/xmlenc#";
    private static final String MORE = "http://www.w3.org/2001/04/xmldsig-more#";
    private static final String MORE_2026 = "http://www.w3.org/2026/08/xmldsig-more#";
    private static final String GCM256 = "http://www.w3.org/2009/xmlenc11#aes256-gcm";
    private static final String CBC256 = XENC + "aes256-cbc";
    private static final String DECOY = "<x:Decoy xmlns:x=\"urn:example:decoy\" xmlns:xenc=\"" + XENC + "\">";

    static {
        XmlProviders.content(GCM256);
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> vector(String path) throws Exception {
        return (Map<String, Object>) Json.parse(Files.readString(Path.of("src/test/resources/" + path + ".json")));
    }

    private static Element parse(String xml) {
        return Xmls.parse(xml, "the test XML").getDocumentElement();
    }

    private static Element first(Element root, String ns, String name) {
        return (Element) root.getElementsByTagNameNS(ns, name).item(0);
    }

    private static PublicKey certificateKey(Map<String, Object> vector) throws Exception {
        String pem = String.valueOf(vector.get("certificate_pem"));
        X509Certificate cert = (X509Certificate) CertificateFactory.getInstance("X.509")
                .generateCertificate(new ByteArrayInputStream(pem.getBytes(StandardCharsets.US_ASCII)));
        return cert.getPublicKey();
    }

    private static RecipientKey recipient(Map<String, Object> vector, String algorithm) throws Exception {
        String pem = String.valueOf(vector.get("recipient_private_key_pem"));
        byte[] der = Base64.getMimeDecoder().decode(pem.replaceAll("-----[A-Z ]+-----", ""));
        return new RecipientKey(PrivateKeyFactory.createKey(der), KeyFactory.getInstance(algorithm).generatePrivate(new PKCS8EncodedKeySpec(der)));
    }

    private static Element signedAssertion(String name) throws Exception {
        return parse(String.valueOf(vector("sig-interop-vectors/xml/" + name).get("assertion_xml")));
    }

    @Test
    void santuarioVerifiesOnlyTheMethodItWasAskedForAndOnlyStandardRows() throws Exception {
        Map<String, Object> v = vector("sig-interop-vectors/xml/rsa-sha256");
        PublicKey key = certificateKey(v);
        Element assertion = signedAssertion("rsa-sha256");
        Element signature = first(assertion, DSIG, "Signature");
        assertNotNull(SantuarioXmlProvider.INSTANCE.verify(signature, assertion, key, MORE + "rsa-sha256"));
        assertNull(SantuarioXmlProvider.INSTANCE.verify(signature, assertion, key, MORE + "rsa-sha512"), "not the method the signature names");
        assertNull(SantuarioXmlProvider.INSTANCE.verify(signature, assertion, key, DSIG + "rsa-sha1"), "not a row");
        assertNull(SantuarioXmlProvider.INSTANCE.verify(signature, assertion, key, MORE_2026 + "ml-dsa-44"), "not a standard row");
        assertNull(IyaXmlProvider.INSTANCE.verify(signature, assertion, key, MORE + "rsa-sha256"), "a standard row is not the own provider's");
    }

    @Test
    void santuarioRefusesARsaKeyUnder2048Bits() throws Exception {
        java.security.KeyPairGenerator generator = java.security.KeyPairGenerator.getInstance("RSA");
        generator.initialize(2048);
        java.security.interfaces.RSAPublicKey big = (java.security.interfaces.RSAPublicKey) generator.generateKeyPair().getPublic();
        // A modulus of 1024 bits built from the generated key's own bits: no key is generated at that size.
        java.math.BigInteger small = big.getModulus().shiftRight(1024).setBit(1023).setBit(0);
        PublicKey weak = KeyFactory.getInstance("RSA").generatePublic(new java.security.spec.RSAPublicKeySpec(small, big.getPublicExponent()));
        Element assertion = signedAssertion("rsa-sha256");
        assertNull(SantuarioXmlProvider.INSTANCE.verify(first(assertion, DSIG, "Signature"), assertion, weak, MORE + "rsa-sha256"));
    }

    @Test
    void aSignedIdThatIsNotUniqueVerifiesNothing() throws Exception {
        String xml = String.valueOf(vector("sig-interop-vectors/xml/rsa-sha256").get("assertion_xml"));
        PublicKey key = certificateKey(vector("sig-interop-vectors/xml/rsa-sha256"));
        Element root = parse("<w>" + xml + xml + "</w>");
        Element second = (Element) root.getChildNodes().item(1);
        assertNull(SantuarioXmlProvider.INSTANCE.verify(first(second, DSIG, "Signature"), second, key, MORE + "rsa-sha256"));
    }

    @Test
    void theOwnProviderVerifiesOnlyItsOwnRowsAndTheNamedMethod() throws Exception {
        Map<String, Object> v = vector("sig-interop-vectors/xml/ml-dsa-44");
        PublicKey key = certificateKey(v);
        Element assertion = signedAssertion("ml-dsa-44");
        Element signature = first(assertion, DSIG, "Signature");
        assertNotNull(IyaXmlProvider.INSTANCE.verify(signature, assertion, key, MORE_2026 + "ml-dsa-44"));
        assertNull(IyaXmlProvider.INSTANCE.verify(signature, assertion, key, MORE_2026 + "ml-dsa-65"));
        assertNull(SantuarioXmlProvider.INSTANCE.verify(signature, assertion, key, MORE_2026 + "ml-dsa-44"));
    }

    /** The post-quantum methods registered into Santuario verify nothing outside this library's own check. */
    @Test
    void outsideThisLibraryThePostQuantumMethodsVerifyNothing() throws Exception {
        Map<String, Object> v = vector("sig-interop-vectors/xml/ml-dsa-44");
        PublicKey key = certificateKey(v);
        Element assertion = signedAssertion("ml-dsa-44");
        assertion.setIdAttributeNS(null, "ID", true);
        XMLSignature direct = new XMLSignature(first(assertion, DSIG, "Signature"), "", true);
        boolean verified;
        try {
            verified = direct.checkSignatureValue(key);
        } catch (Exception err) {
            verified = false;
        }
        assertTrue(!verified, "a Santuario caller outside this library verified with the registered method");
        assertNotNull(IyaXmlProvider.INSTANCE.verify(first(assertion, DSIG, "Signature"), assertion, key, MORE_2026 + "ml-dsa-44"));
    }

    /**
     * A URI Santuario already holds for another class is refused at its use, and registering
     * over it fails nothing else: Santuario's own RSA class registered for one of this
     * library's URIs is never verified with as that method.
     */
    @Test
    void aMethodRegisteredToAnotherClassIsRefusedAtUse() throws Exception {
        String uri = "urn:example:iya-test:foreign-registration";
        SignatureAlgorithm.register(uri, org.apache.xml.security.algorithms.implementations.SignatureBaseRSA.SignatureRSASHA256.class);
        IyaXmlProvider.register(Map.of(uri, IyaXmlProvider.MlDsa44.class));
        IllegalStateException refused = assertThrows(IllegalStateException.class, () -> IyaXmlProvider.ours(uri, IyaXmlProvider.MlDsa44.class));
        assertTrue(refused.getMessage().contains("is registered in Santuario to")
                && refused.getMessage().contains(IyaXmlProvider.MlDsa44.class.getName()), refused.getMessage());
        for (String own : new String[] {"ml-dsa-44", "ml-dsa-65", "ml-dsa-87", "slh-dsa-sha2-128s"}) {
            IyaXmlProvider.ours(MORE_2026 + own);
        }
        assertThrows(IllegalStateException.class, () -> IyaXmlProvider.ours(MORE + "rsa-sha256"));
    }

    /** Santuario on its own, with no check of this library's: what a decoy would give if nothing stopped it. */
    private static byte[] santuarioAloneDecrypts(Element encryptedData, byte[] contentKey) throws Exception {
        org.apache.xml.security.encryption.XMLCipher cipher = org.apache.xml.security.encryption.XMLCipher.getInstance();
        cipher.init(org.apache.xml.security.encryption.XMLCipher.DECRYPT_MODE, new SecretKeySpec(contentKey, "AES"));
        return cipher.decryptToByteArray(encryptedData);
    }

    private static byte[] santuarioAloneUnwraps(Element encryptedKey, RecipientKey key) throws Exception {
        org.apache.xml.security.encryption.XMLCipher cipher = org.apache.xml.security.encryption.XMLCipher.getInstance();
        cipher.init(org.apache.xml.security.encryption.XMLCipher.UNWRAP_MODE, key.jdk());
        org.apache.xml.security.encryption.EncryptedKey loaded = cipher.loadEncryptedKey(encryptedKey.getOwnerDocument(), encryptedKey);
        return cipher.decryptKey(loaded, GCM256).getEncoded();
    }

    private static final String RSA_VECTOR = "outbound-vectors/xmlenc/enc-rsa__aes256-gcm__rsa-oaep-mgf1p";

    private static byte[] contentKey(Element encryptedData, RecipientKey key) throws Exception {
        Element encryptedKey = first(encryptedData, XENC, "EncryptedKey");
        return SantuarioXmlProvider.INSTANCE.unwrapKey(encryptedKey, key, GCM256, 32);
    }

    private static String cipherValue(byte[] contentKey, String transformation, byte[] plain) throws Exception {
        Cipher cipher = Cipher.getInstance(transformation);
        byte[] iv = new byte[transformation.contains("GCM") ? 12 : 16];
        new java.security.SecureRandom().nextBytes(iv);
        SecretKeySpec key = new SecretKeySpec(contentKey, "AES");
        if (transformation.contains("GCM")) cipher.init(Cipher.ENCRYPT_MODE, key, new GCMParameterSpec(128, iv));
        else cipher.init(Cipher.ENCRYPT_MODE, key, new IvParameterSpec(iv));
        byte[] body = cipher.doFinal(plain);
        byte[] out = Arrays.copyOf(iv, iv.length + body.length);
        System.arraycopy(body, 0, out, iv.length, body.length);
        return Base64.getEncoder().encodeToString(out);
    }

    @Test
    void santuarioUnwrapsAndDecryptsOnlyAcceptedRowsAndLengths() throws Exception {
        Map<String, Object> v = vector(RSA_VECTOR);
        RecipientKey key = recipient(v, "RSA");
        Element data = first(parse(String.valueOf(v.get("encrypted_xml"))), XENC, "EncryptedData");
        Element encryptedKey = first(data, XENC, "EncryptedKey");
        byte[] content = contentKey(data, key);
        assertEquals(32, content.length);
        assertEquals(v.get("plaintext_xml"), new String(SantuarioXmlProvider.INSTANCE.decrypt(data, GCM256, content, false), StandardCharsets.UTF_8));
        assertThrows(IllegalArgumentException.class, () -> SantuarioXmlProvider.INSTANCE.unwrapKey(encryptedKey, key, GCM256, 16));
        assertThrows(IllegalArgumentException.class, () -> SantuarioXmlProvider.INSTANCE.unwrapKey(encryptedKey, key, "urn:example:cipher", 32));
        assertThrows(IllegalArgumentException.class, () -> SantuarioXmlProvider.INSTANCE.decrypt(data, CBC256, content, false));
        assertThrows(IllegalArgumentException.class, () -> SantuarioXmlProvider.INSTANCE.decrypt(data, GCM256, Arrays.copyOf(content, 16), false));
        assertThrows(IllegalArgumentException.class, () -> SantuarioXmlProvider.INSTANCE.decrypt(data, XENC + "tripledes-cbc", content, true));
    }

    @Test
    void santuarioUnwrapsOnlyAcceptedOaepParameters() throws Exception {
        Map<String, Object> v = vector(RSA_VECTOR);
        RecipientKey key = recipient(v, "RSA");
        String xml = String.valueOf(v.get("encrypted_xml"));
        String sha1 = "<ds:DigestMethod xmlns:ds=\"http://www.w3.org/2000/09/xmldsig#\" Algorithm=\"http://www.w3.org/2000/09/xmldsig#sha1\"/>";
        assertTrue(xml.contains(sha1));
        String md5 = xml.replace(sha1, sha1.replace("http://www.w3.org/2000/09/xmldsig#sha1", "http://www.w3.org/2001/04/xmldsig-more#md5"));
        assertThrows(IllegalArgumentException.class, () -> SantuarioXmlProvider.INSTANCE.unwrapKey(first(parse(md5), XENC, "EncryptedKey"), key, GCM256, 32));
        String mgf = xml.replace(sha1, sha1 + "<xenc11:MGF xmlns:xenc11=\"http://www.w3.org/2009/xmlenc11#\" Algorithm=\"http://www.w3.org/2009/xmlenc11#mgf1sha256\"/>");
        assertThrows(IllegalArgumentException.class, () -> SantuarioXmlProvider.INSTANCE.unwrapKey(first(parse(mgf), XENC, "EncryptedKey"), key, GCM256, 32),
                "rsa-oaep-mgf1p takes no MGF");
    }

    /**
     * A decoy aes256-cbc EncryptionMethod first in the EncryptedData, and a CipherValue that
     * really is that CBC encryption under the same content key last: read by position, the
     * pair would decrypt. The EncryptedData's own method and CipherData are the ones used.
     */
    @Test
    void aDecoyCbcMethodAndItsCipherValueAreNotUsed() throws Exception {
        Map<String, Object> v = vector(RSA_VECTOR);
        RecipientKey key = recipient(v, "RSA");
        String xml = String.valueOf(v.get("encrypted_xml"));
        byte[] content = contentKey(first(parse(xml), XENC, "EncryptedData"), key);
        String decoyPlain = "<saml:Assertion xmlns:saml=\"urn:oasis:names:tc:SAML:2.0:assertion\" ID=\"_decoy\"/>";
        String cbc = cipherValue(content, "AES/CBC/PKCS5Padding", decoyPlain.getBytes(StandardCharsets.UTF_8));
        int start = xml.indexOf(">", xml.indexOf("<xenc:EncryptedData")) + 1;
        int end = xml.lastIndexOf("</xenc:EncryptedData>");
        String decoyed = xml.substring(0, start) + DECOY + "<xenc:EncryptionMethod Algorithm=\"" + CBC256 + "\"/></x:Decoy>"
                + xml.substring(start, end) + DECOY + "<xenc:CipherData><xenc:CipherValue>" + cbc + "</xenc:CipherValue></xenc:CipherData></x:Decoy>"
                + xml.substring(end);
        Element data = first(parse(decoyed), XENC, "EncryptedData");
        assertEquals(decoyPlain, new String(santuarioAloneDecrypts(first(parse(decoyed), XENC, "EncryptedData"), content), StandardCharsets.UTF_8),
                "Santuario alone decrypts the decoy");
        IllegalStateException refused = assertThrows(IllegalStateException.class, () -> SantuarioXmlProvider.INSTANCE.decrypt(data, GCM256, content, true));
        assertTrue(refused.getMessage().contains("method"), refused.getMessage());
    }

    /** A decoy CipherData last in the EncryptedData, a real GCM encryption under the same content key, is not decrypted. */
    @Test
    void aDecoyCipherDataUnderTheSameKeyIsNotUsed() throws Exception {
        Map<String, Object> v = vector(RSA_VECTOR);
        RecipientKey key = recipient(v, "RSA");
        String xml = String.valueOf(v.get("encrypted_xml"));
        byte[] content = contentKey(first(parse(xml), XENC, "EncryptedData"), key);
        String gcm = cipherValue(content, "AES/GCM/NoPadding", "<decoy/>".getBytes(StandardCharsets.UTF_8));
        int end = xml.lastIndexOf("</xenc:EncryptedData>");
        String decoyed = xml.substring(0, end) + DECOY + "<xenc:CipherData><xenc:CipherValue>" + gcm + "</xenc:CipherValue></xenc:CipherData></x:Decoy>" + xml.substring(end);
        Element data = first(parse(decoyed), XENC, "EncryptedData");
        assertEquals("<decoy/>", new String(santuarioAloneDecrypts(first(parse(decoyed), XENC, "EncryptedData"), content), StandardCharsets.UTF_8),
                "Santuario alone decrypts the decoy");
        IllegalStateException refused = assertThrows(IllegalStateException.class, () -> SantuarioXmlProvider.INSTANCE.decrypt(data, GCM256, content, false));
        assertTrue(refused.getMessage().contains("not the element's own"), refused.getMessage());
    }

    /**
     * Inside the EncryptedKey: a decoy RSA-OAEP EncryptionMethod first (with the same
     * parameters, so it would unwrap), and a decoy CipherData last holding another key
     * wrapped to the same recipient. Neither is used.
     */
    @Test
    void decoysInsideTheEncryptedKeyAreNotUsed() throws Exception {
        Map<String, Object> v = vector(RSA_VECTOR);
        RecipientKey key = recipient(v, "RSA");
        String xml = String.valueOf(v.get("encrypted_xml"));
        int keyStart = xml.indexOf(">", xml.indexOf("<xenc:EncryptedKey")) + 1;
        String method = xml.substring(0, keyStart) + DECOY + "<xenc:EncryptionMethod Algorithm=\"http://www.w3.org/2009/xmlenc11#rsa-oaep\"/></x:Decoy>"
                + xml.substring(keyStart);
        Element withMethod = first(parse(method), XENC, "EncryptedKey");
        byte[] real = contentKey(first(parse(xml), XENC, "EncryptedData"), key);
        assertArrayEquals(real, santuarioAloneUnwraps(first(parse(method), XENC, "EncryptedKey"), key), "Santuario alone unwraps with the decoy method");
        IllegalStateException refusedMethod = assertThrows(IllegalStateException.class,
                () -> SantuarioXmlProvider.INSTANCE.unwrapKey(withMethod, key, GCM256, 32));
        assertTrue(refusedMethod.getMessage().contains("method"), refusedMethod.getMessage());

        PublicKey recipientPublic = CertificateFactory.getInstance("X.509").generateCertificate(new ByteArrayInputStream(
                String.valueOf(v.get("recipient_certificate_pem")).getBytes(StandardCharsets.US_ASCII))).getPublicKey();
        Cipher oaep = Cipher.getInstance("RSA/ECB/OAEPWithSHA-1AndMGF1Padding");
        oaep.init(Cipher.ENCRYPT_MODE, recipientPublic);
        byte[] other = new byte[32];
        Arrays.fill(other, (byte) 7);
        String wrapped = Base64.getEncoder().encodeToString(oaep.doFinal(other));
        int keyEnd = xml.indexOf("</xenc:EncryptedKey>");
        String data = xml.substring(0, keyEnd) + DECOY + "<xenc:CipherData><xenc:CipherValue>" + wrapped + "</xenc:CipherValue></xenc:CipherData></x:Decoy>"
                + xml.substring(keyEnd);
        Element withData = first(parse(data), XENC, "EncryptedKey");
        assertArrayEquals(other, santuarioAloneUnwraps(first(parse(data), XENC, "EncryptedKey"), key), "Santuario alone unwraps the decoy key");
        IllegalStateException refusedData = assertThrows(IllegalStateException.class,
                () -> SantuarioXmlProvider.INSTANCE.unwrapKey(withData, key, GCM256, 32));
        assertTrue(refusedData.getMessage().contains("not the element's own"), refusedData.getMessage());
    }

    private static final String EC_VECTOR = "outbound-vectors/xmlenc/enc-ec-p256__aes256-gcm";

    private static Element ecKey(String xml) {
        return first(parse(xml), XENC, "EncryptedKey");
    }

    @Test
    void ecdhEsAppliesItsOwnRules() throws Exception {
        Map<String, Object> v = vector(EC_VECTOR);
        RecipientKey key = recipient(v, "EC");
        String xml = String.valueOf(v.get("encrypted_xml"));
        byte[] unwrapped = IyaXmlProvider.INSTANCE.unwrapKey(ecKey(xml), key, GCM256, 32);
        assertEquals(32, unwrapped.length);
        assertArrayEquals(unwrapped, IyaXmlProvider.INSTANCE.unwrapKey(ecKey(xml), key, GCM256, 32));
        String sha1 = xml.replace("<ds:DigestMethod Algorithm=\"http://www.w3.org/2001/04/xmlenc#sha256\"/></xenc11:ConcatKDFParams>",
                "<ds:DigestMethod Algorithm=\"http://www.w3.org/2000/09/xmldsig#sha1\"/></xenc11:ConcatKDFParams>");
        String unknown = sha1.replace("http://www.w3.org/2000/09/xmldsig#sha1", "urn:example:digest");
        String padded = xml.replace("PartyUInfo=\"00\"", "PartyUInfo=\"0100\"");
        String odd = xml.replace("PartyUInfo=\"00\"", "PartyUInfo=\"000\"");
        String curve = xml.replace("urn:oid:1.2.840.10045.3.1.7", "urn:oid:1.3.132.0.34");
        for (String changed : new String[] {sha1, unknown, padded, odd, curve}) {
            assertTrue(!changed.equals(xml));
            assertThrows(IllegalArgumentException.class, () -> IyaXmlProvider.INSTANCE.unwrapKey(ecKey(changed), key, GCM256, 32));
        }
        assertThrows(IllegalArgumentException.class, () -> IyaXmlProvider.INSTANCE.unwrapKey(ecKey(xml), key, GCM256, 16));
        assertThrows(IllegalArgumentException.class, () -> IyaXmlProvider.INSTANCE.unwrapKey(ecKey(xml), key, CBC256 + "x", 32));
        RecipientKey rsa = recipient(vector(RSA_VECTOR), "RSA");
        assertThrows(IllegalStateException.class, () -> IyaXmlProvider.INSTANCE.unwrapKey(ecKey(xml), rsa, GCM256, 32));
    }
}
