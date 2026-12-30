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

    /** An RS256 SET really signed with a 1024-bit RSA key (a checked-in vector) is refused. */
    @Test
    void aSetSignedWithA1024BitRsaKeyIsRefused() throws Exception {
        @SuppressWarnings("unchecked")
        Map<String, Object> vector = (Map<String, Object>) Json.parse(Files.readString(Path.of("src/test/resources/local-vectors/jws-rs256-rsa-1024.json")));
        assertEquals(1024L, ((Number) vector.get("modulus_bits")).longValue());
        List<Map<String, Object>> keys = SignatureVectorsTest.keys(vector);
        String token = String.valueOf(vector.get("token"));
        String[] parts = token.split("\\.");
        java.security.interfaces.RSAPublicKey key = (java.security.interfaces.RSAPublicKey) java.security.KeyFactory.getInstance("RSA")
                .generatePublic(new java.security.spec.RSAPublicKeySpec(
                        new java.math.BigInteger(1, java.util.Base64.getUrlDecoder().decode(String.valueOf(keys.get(0).get("n")))),
                        new java.math.BigInteger(1, java.util.Base64.getUrlDecoder().decode(String.valueOf(keys.get(0).get("e"))))));
        assertEquals(1024, key.getModulus().bitLength());
        java.security.Signature check = java.security.Signature.getInstance("SHA256withRSA");
        check.initVerify(key);
        check.update((parts[0] + "." + parts[1]).getBytes(java.nio.charset.StandardCharsets.US_ASCII));
        assertTrue(check.verify(java.util.Base64.getUrlDecoder().decode(parts[2])), "the vector's signature is a real one");
        assertThrows(WsFedError.class, () -> Jws.verify(token, keys));
        assertTrue(!com.iyasec.wsfed.crypto.JoseVerifiers.verify(keys.get(0), "RS256",
                (parts[0] + "." + parts[1]).getBytes(java.nio.charset.StandardCharsets.US_ASCII), java.util.Base64.getUrlDecoder().decode(parts[2])));
    }

    /**
     * Base64url is decoded strictly: a last character that differs only in its unused bits
     * encodes the same octets and is refused. Each vector below has a signature segment with
     * unused bits (RSA's do not, at these key sizes), through both providers; and each JWK
     * member that has them is refused as a key.
     */
    @Test
    void base64urlSegmentsAreDecodedStrictly() {
        List<String> standard = List.of("ES256", "ES256K");
        List<String> own = List.of("EdDSA-ed25519", "ML-DSA-44", "ML-DSA-87", "SLH-DSA-SHA2-128s", "ML-DSA-87-ES384-draft03", "ML-DSA-44-ES256-draft07");
        int members = 0;
        for (String file : concat(standard, own)) {
            Map<String, Object> vector = SignatureVectorsTest.load("jws/" + file + ".json");
            String token = String.valueOf(vector.get("token"));
            List<Map<String, Object>> keys = SignatureVectorsTest.keys(vector);
            assertEquals(SignatureVectorsTest.map(vector.get("payload")).get("jti"), Jws.verify(token, keys).payload.get("jti"), file);
            String[] parts = token.split("\\.");
            String other = sameOctetsOtherText(parts[2]);
            assertTrue(other != null, file + "'s signature segment has no unused bits");
            String bad = parts[0] + "." + parts[1] + "." + other;
            WsFedError refused = assertThrows(WsFedError.class, () -> Jws.verify(bad, keys), file);
            assertEquals("the SET's signature is not base64url", refused.getMessage(), file);
            for (String member : List.of("x", "y", "n", "e", "pub")) {
                Object value = keys.get(0).get(member);
                String changed = value instanceof String text ? sameOctetsOtherText(text) : null;
                if (changed == null) continue;
                assertTrue(!com.iyasec.wsfed.crypto.Base64Url.isCanonical(changed), file + " " + member);
                assertThrows(IllegalArgumentException.class, () -> com.iyasec.wsfed.crypto.Base64Url.decode(changed), file + " " + member);
                Map<String, Object> key = new java.util.LinkedHashMap<>(keys.get(0));
                key.put(member, changed);
                assertThrows(WsFedError.class, () -> Jws.verify(token, List.of(key)), file + " JWK " + member);
                members++;
            }
        }
        assertTrue(members >= 6, "only " + members + " JWK members were tried");
    }

    private static List<String> concat(List<String> a, List<String> b) {
        List<String> out = new ArrayList<>(a);
        out.addAll(b);
        return out;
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
}
