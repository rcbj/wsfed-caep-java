// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT
package com.iyasec.wsfed;

import com.iyasec.wsfed.ssf.Jws;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CyclicBarrier;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.Test;
import org.w3c.dom.Element;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * The standard and this library's own providers side by side: the policy above them still
 * refuses what it refused, and both run at once from many threads (Santuario's algorithm
 * registry and Nimbus's verifier factory are shared by every call).
 */
class CryptoProvidersTest {
    private static final int THREADS = 12;
    private static final int ROUNDS = 8;

    private static Map<String, Object> xmlenc(String name) throws Exception {
        @SuppressWarnings("unchecked")
        Map<String, Object> vector = (Map<String, Object>) Json.parse(Files.readString(Path.of("src/test/resources/outbound-vectors/xmlenc/" + name + ".json")));
        return vector;
    }

    private static Element element(String xml) {
        return Xmls.parse(xml, "the test XML").getDocumentElement();
    }

    private static Runnable jws(String file) {
        Map<String, Object> vector = SignatureVectorsTest.load("jws/" + file + ".json");
        String token = String.valueOf(vector.get("token"));
        List<Map<String, Object>> keys = SignatureVectorsTest.keys(vector);
        Object jti = SignatureVectorsTest.map(vector.get("payload")).get("jti");
        return () -> assertEquals(jti, Jws.verify(token, keys).payload.get("jti"), file);
    }

    private static Runnable xmlSignature(String file) {
        Map<String, Object> vector = SignatureVectorsTest.load("xml/" + file + ".json");
        String xml = XmlSignatureVectorsTest.xmlOf(vector);
        List<X509Certificate> certs = List.of(XmlSignatureVectorsTest.certificate(String.valueOf(vector.get("certificate_pem"))));
        return () -> assertTrue(XmlSignatureVectorsTest.verify(xml, certs).contains("Assertion"), file);
    }

    private static Runnable xmlDecryption(String file) throws Exception {
        Map<String, Object> vector = xmlenc(file);
        XmlEncryption.DecryptionKey key = XmlEncryption.DecryptionKey.fromPem(String.valueOf(vector.get("recipient_private_key_pem")));
        String xml = String.valueOf(vector.get("encrypted_xml"));
        String plain = String.valueOf(vector.get("plaintext_xml"));
        return () -> assertEquals(plain, XmlEncryption.decryptElement(element(xml), key, false), file);
    }

    @Test
    void standardAndOwnProvidersRunTogetherFromManyThreads() throws Exception {
        List<Runnable> work = List.of(
                jws("ES256"), jws("RS256"), jws("ES256K"), jws("PS384"),
                jws("ML-DSA-44"), jws("EdDSA-ed448"), jws("ML-DSA-65-ES256-draft07"), jws("SLH-DSA-SHA2-128s"),
                xmlSignature("rsa-sha256"), xmlSignature("ecdsa-sha256"), xmlSignature("ml-dsa-44"), xmlSignature("slh-dsa-sha2-128s"),
                xmlDecryption("enc-rsa__aes256-gcm__rsa-oaep"), xmlDecryption("enc-ec-p256__aes256-gcm"),
                xmlDecryption("ml-kem-768__aes256-gcm"));
        CyclicBarrier start = new CyclicBarrier(THREADS);
        ExecutorService pool = Executors.newFixedThreadPool(THREADS);
        try {
            List<Future<?>> done = new ArrayList<>();
            for (int t = 0; t < THREADS; t++) {
                int offset = t;
                done.add(pool.submit(() -> {
                    start.await(30, TimeUnit.SECONDS);
                    for (int round = 0; round < ROUNDS; round++) {
                        for (int i = 0; i < work.size(); i++) work.get((i + offset + round) % work.size()).run();
                    }
                    return null;
                }));
            }
            for (Future<?> future : done) future.get(5, TimeUnit.MINUTES);
        } finally {
            pool.shutdownNow();
        }
    }

    @Test
    void rsaPkcs1v15KeyTransportIsRefusedByName() throws Exception {
        Map<String, Object> vector = xmlenc("enc-rsa__aes256-gcm__rsa-oaep-mgf1p");
        String xml = String.valueOf(vector.get("encrypted_xml")).replace(XmlEncryption.RSA_OAEP_MGF1P, "http://www.w3.org/2001/04/xmlenc#rsa-1_5");
        XmlEncryption.DecryptionKey key = XmlEncryption.DecryptionKey.fromPem(String.valueOf(vector.get("recipient_private_key_pem")));
        WsFedError refused = assertThrows(WsFedError.class, () -> XmlEncryption.decryptElement(element(xml), key, false));
        assertTrue(refused.getMessage().contains("rsa-1_5") && refused.getMessage().contains("not supported"), refused.getMessage());
    }

    @Test
    void aCipherReferenceIsNeverDereferenced() throws Exception {
        Map<String, Object> vector = xmlenc("enc-rsa__aes256-gcm__rsa-oaep");
        String xml = String.valueOf(vector.get("encrypted_xml"));
        int last = xml.lastIndexOf("<xenc:CipherValue>");
        int end = xml.indexOf("</xenc:CipherValue>", last) + "</xenc:CipherValue>".length();
        String referenced = xml.substring(0, last) + "<xenc:CipherReference URI=\"http://127.0.0.1:9/never\"/>" + xml.substring(end);
        XmlEncryption.DecryptionKey key = XmlEncryption.DecryptionKey.fromPem(String.valueOf(vector.get("recipient_private_key_pem")));
        assertEquals(XmlEncryption.FAILED, assertThrows(WsFedError.class, () -> XmlEncryption.decryptElement(element(referenced), key, false)).getMessage());
    }

    private static final String DECOY = "<x:Decoy xmlns:x=\"urn:example:decoy\" xmlns:xenc=\"http://www.w3.org/2001/04/xmlenc#\">";

    /** The EncryptionMethod decrypted with is the EncryptedData's own, the one the policy checked. */
    @Test
    void anotherEncryptionMethodInsideTheEncryptedDataIsNotUsed() throws Exception {
        Map<String, Object> vector = xmlenc("enc-rsa__aes256-gcm__rsa-oaep");
        String xml = String.valueOf(vector.get("encrypted_xml"));
        int start = xml.indexOf(">", xml.indexOf("<xenc:EncryptedData")) + 1;
        String decoyed = xml.substring(0, start) + DECOY
                + "<xenc:EncryptionMethod Algorithm=\"" + XmlEncryption.AES256_CBC + "\"/></x:Decoy>" + xml.substring(start);
        XmlEncryption.DecryptionKey key = XmlEncryption.DecryptionKey.fromPem(String.valueOf(vector.get("recipient_private_key_pem")));
        assertEquals(vector.get("plaintext_xml"), XmlEncryption.decryptElement(element(xml), key, false));
        assertEquals(XmlEncryption.FAILED, assertThrows(WsFedError.class, () -> XmlEncryption.decryptElement(element(decoyed), key, false)).getMessage());
        assertEquals(XmlEncryption.FAILED, assertThrows(WsFedError.class, () -> XmlEncryption.decryptElement(element(decoyed), key, true)).getMessage());
    }

    /** The CipherData decrypted is the EncryptedData's own CipherValue, never another CipherData below it. */
    @Test
    void anotherCipherDataInsideTheEncryptedDataIsNotUsed() throws Exception {
        Map<String, Object> vector = xmlenc("enc-rsa__aes256-gcm__rsa-oaep");
        String xml = String.valueOf(vector.get("encrypted_xml"));
        int end = xml.lastIndexOf("</xenc:EncryptedData>");
        String decoyed = xml.substring(0, end) + DECOY
                + "<xenc:CipherData><xenc:CipherReference URI=\"http://127.0.0.1:9/never\"/></xenc:CipherData></x:Decoy>" + xml.substring(end);
        XmlEncryption.DecryptionKey key = XmlEncryption.DecryptionKey.fromPem(String.valueOf(vector.get("recipient_private_key_pem")));
        assertEquals(XmlEncryption.FAILED, assertThrows(WsFedError.class, () -> XmlEncryption.decryptElement(element(decoyed), key, false)).getMessage());
        String other = xml.substring(0, end) + DECOY + "<xenc:CipherData><xenc:CipherValue>AAAA</xenc:CipherValue></xenc:CipherData></x:Decoy>" + xml.substring(end);
        assertEquals(XmlEncryption.FAILED, assertThrows(WsFedError.class, () -> XmlEncryption.decryptElement(element(other), key, false)).getMessage());
    }

    /** Santuario's SignatureMethod table names this library's own class for each post-quantum URI. */
    @Test
    void thePostQuantumSignatureMethodsAreThisLibrarysOwn() throws Exception {
        Class.forName("com.iyasec.wsfed.crypto.XmlProviders");
        javax.xml.parsers.DocumentBuilderFactory factory = javax.xml.parsers.DocumentBuilderFactory.newInstance();
        factory.setFeature(javax.xml.XMLConstants.FEATURE_SECURE_PROCESSING, true);
        org.w3c.dom.Document doc = factory.newDocumentBuilder().newDocument();
        for (String uri : List.of(XmlSignature.ML_DSA_44, XmlSignature.ML_DSA_65, XmlSignature.ML_DSA_87, XmlSignature.SLH_DSA_SHA2_128S)) {
            String name = new org.apache.xml.security.algorithms.SignatureAlgorithm(doc, uri).getJCEProviderName();
            assertTrue(name.startsWith("com.iyasec.wsfed.crypto.IyaXmlProvider$"), uri + " -> " + name);
        }
    }

    /** A JWK that does not fit the algorithm is not imported by either provider. */
    @Test
    void aKeyThatDoesNotFitTheAlgorithmVerifiesNothing() {
        Map<String, Object> es256 = SignatureVectorsTest.load("jws/ES256.json");
        Map<String, Object> mlDsa = SignatureVectorsTest.load("jws/ML-DSA-44.json");
        Map<String, Object> ecKey = SignatureVectorsTest.keys(es256).get(0);
        Map<String, Object> akpKey = SignatureVectorsTest.keys(mlDsa).get(0);
        String[] es = String.valueOf(es256.get("token")).split("\\.");
        byte[] input = (es[0] + "." + es[1]).getBytes(java.nio.charset.StandardCharsets.US_ASCII);
        byte[] sig = java.util.Base64.getUrlDecoder().decode(es[2]);
        assertTrue(com.iyasec.wsfed.crypto.JoseVerifiers.verify(ecKey, "ES256", input, sig));
        assertTrue(!com.iyasec.wsfed.crypto.JoseVerifiers.verify(ecKey, "ES384", input, sig));
        assertTrue(!com.iyasec.wsfed.crypto.JoseVerifiers.verify(akpKey, "ES256", input, sig));
        String[] ml = String.valueOf(mlDsa.get("token")).split("\\.");
        byte[] mlInput = (ml[0] + "." + ml[1]).getBytes(java.nio.charset.StandardCharsets.US_ASCII);
        byte[] mlSig = java.util.Base64.getUrlDecoder().decode(ml[2]);
        assertTrue(com.iyasec.wsfed.crypto.JoseVerifiers.verify(akpKey, "ML-DSA-44", mlInput, mlSig));
        Map<String, Object> relabelled = new java.util.LinkedHashMap<>(akpKey);
        relabelled.put("alg", "ML-DSA-65");
        assertTrue(!com.iyasec.wsfed.crypto.JoseVerifiers.verify(relabelled, "ML-DSA-44", mlInput, mlSig));
    }

    @Test
    void aSecondElementWithTheSignedIdIsRefused() {
        Map<String, Object> vector = SignatureVectorsTest.load("xml/rsa-sha256.json");
        String assertion = XmlSignatureVectorsTest.xmlOf(vector);
        List<X509Certificate> certs = List.of(XmlSignatureVectorsTest.certificate(String.valueOf(vector.get("certificate_pem"))));
        Element root = element("<w>" + assertion + assertion + "</w>");
        Element second = (Element) root.getChildNodes().item(1);
        WsFedError refused = assertThrows(WsFedError.class, () -> XmlSignature.verify(second, certs, "the assertion"));
        assertEquals("signature", refused.code);
        assertTrue(refused.getMessage().contains("not unique"), refused.getMessage());
        Element alone = element("<w>" + assertion + "</w>");
        assertTrue(XmlSignature.verify((Element) alone.getFirstChild(), certs, "the assertion").contains("Assertion"));
    }

    @Test
    void aRsaJwkUnder2048BitsVerifiesNothing() throws Exception {
        // TestKeys, as DecryptionSettingsTest does: the point is a key that is too small.
        TestKeys.Generated small = TestKeys.generate("rsa", 1024);
        java.security.KeyFactory rsa = java.security.KeyFactory.getInstance("RSA");
        java.security.interfaces.RSAPublicKey pub = (java.security.interfaces.RSAPublicKey) rsa.generatePublic(
                new java.security.spec.X509EncodedKeySpec(small.subjectPublicKeyInfo()));
        java.security.PrivateKey priv = rsa.generatePrivate(new java.security.spec.PKCS8EncodedKeySpec(
                java.util.Base64.getMimeDecoder().decode(small.privateKeyPem().replaceAll("-----[A-Z ]+-----", ""))));
        java.util.Base64.Encoder b64 = java.util.Base64.getUrlEncoder().withoutPadding();
        Map<String, Object> jwk = Map.of("kty", "RSA", "kid", "small",
                "n", b64.encodeToString(unsigned(pub.getModulus())), "e", b64.encodeToString(unsigned(pub.getPublicExponent())));
        String input = b64.encodeToString("{\"alg\":\"RS256\",\"kid\":\"small\"}".getBytes()) + "." + b64.encodeToString("{\"a\":1}".getBytes());
        java.security.Signature signer = java.security.Signature.getInstance("SHA256withRSA");
        signer.initSign(priv);
        signer.update(input.getBytes());
        String token = input + "." + b64.encodeToString(signer.sign());
        assertThrows(WsFedError.class, () -> Jws.verify(token, List.of(jwk)));
    }

    /**
     * Base64url segments are decoded strictly: a last character that differs only in its
     * unused bits encodes the same octets and is refused, in every segment and in a JWK
     * member, through both providers.
     */
    @Test
    void base64urlSegmentsAreDecodedStrictly() {
        int refused = 0;
        for (String file : List.of("ES256", "RS256", "ES256K", "ML-DSA-44", "EdDSA-ed25519", "ML-DSA-44-ES256-draft07")) {
            Map<String, Object> vector = SignatureVectorsTest.load("jws/" + file + ".json");
            String token = String.valueOf(vector.get("token"));
            List<Map<String, Object>> keys = SignatureVectorsTest.keys(vector);
            assertEquals(SignatureVectorsTest.map(vector.get("payload")).get("jti"), Jws.verify(token, keys).payload.get("jti"), file);
            String[] parts = token.split("\\.");
            for (int segment = 0; segment < 3; segment++) {
                String other = sameOctetsOtherText(parts[segment]);
                if (other == null) continue;
                String[] changed = parts.clone();
                changed[segment] = other;
                String bad = String.join(".", changed);
                assertThrows(WsFedError.class, () -> Jws.verify(bad, keys), file + " segment " + segment);
                refused++;
            }
            for (String member : List.of("x", "y", "n", "e", "pub")) {
                Object value = keys.get(0).get(member);
                String other = value instanceof String text ? sameOctetsOtherText(text) : null;
                if (other == null) continue;
                Map<String, Object> key = new java.util.LinkedHashMap<>(keys.get(0));
                key.put(member, other);
                assertThrows(WsFedError.class, () -> Jws.verify(token, List.of(key)), file + " JWK " + member);
                refused++;
            }
        }
        assertTrue(refused >= 8, "only " + refused + " non-canonical encodings were tried");
    }

    /** @return the same octets with another last character, or null when the length leaves no unused bits */
    private static String sameOctetsOtherText(String text) {
        if (text.length() % 4 == 0) return null;
        byte[] octets = java.util.Base64.getUrlDecoder().decode(text);
        String alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
        String head = text.substring(0, text.length() - 1);
        for (char c : alphabet.toCharArray()) {
            String candidate = head + c;
            if (candidate.equals(text)) continue;
            if (java.util.Arrays.equals(java.util.Base64.getUrlDecoder().decode(candidate), octets)) return candidate;
        }
        return null;
    }

    private static byte[] unsigned(java.math.BigInteger value) {
        byte[] raw = value.toByteArray();
        return raw[0] == 0 ? java.util.Arrays.copyOfRange(raw, 1, raw.length) : raw;
    }
}
