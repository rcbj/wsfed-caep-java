// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT
package com.iyasec.wsfed;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** The decryption key and what metadata advertises (issue #84). */
class DecryptionSettingsTest {
    private static Map<String, Object> config(X509Material pair) {
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("realm", StubIdp.REALM);
        out.put("replyUrl", StubIdp.REPLY);
        out.put("idpMetadata", StubIdp.idpMetadata());
        out.put("privateKey", pair.privateKeyPem);
        out.put("certificate", pair.certificatePem);
        return out;
    }

    @Test
    void metadataAdvertisesExactlyWhatIsAccepted() {
        X509Material pair = X509Material.createSelfSignedKeyPair("rp", 30, 2048);
        String metadata = RelyingParty.create(config(pair)).metadata();
        for (String method : List.of(XmlEncryption.AES256_GCM, XmlEncryption.AES192_GCM, XmlEncryption.AES128_GCM, XmlEncryption.RSA_OAEP, XmlEncryption.RSA_OAEP_MGF1P)) {
            assertTrue(metadata.contains("Algorithm=\"" + method + "\""), method);
        }
        assertFalse(metadata.contains("-cbc"), "CBC is advertised only with the opt-in");
        Map<String, Object> cbc = config(pair);
        cbc.put("allowCbcDecryption", true);
        assertTrue(RelyingParty.create(cbc).metadata().contains(XmlEncryption.AES128_CBC));
        assertEquals(List.of(XmlEncryption.AES256_GCM, XmlEncryption.AES192_GCM, XmlEncryption.AES128_GCM, XmlEncryption.ML_KEM_768),
            IdpMetadata.encryptionMethods("ML-KEM-768", false));
        assertEquals(XmlEncryption.ECDH_ES, IdpMetadata.encryptionMethods("EC", false).get(3));
        String kem = IdpMetadata.writeRp(StubIdp.REALM, StubIdp.REPLY, pair.certificate, "ML-KEM-1024", false);
        assertTrue(kem.contains(XmlEncryption.ML_KEM_1024) && !kem.contains("rsa-oaep"));
    }

    @Test
    void theDecryptionKeyIsChecked() {
        X509Material small = X509Material.createSelfSignedKeyPair("rp", 30, 2048);
        Map<String, Object> weak = config(small);
        weak.put("privateKey", TestKeys.generate("rsa", 1024).privateKeyPem());
        WsFedError err = assertThrows(WsFedError.class, () -> RelyingParty.create(weak));
        assertTrue(err.getMessage().contains("at least 2048"), err.getMessage());
        Map<String, Object> mismatch = config(small);
        mismatch.put("privateKey", TestKeys.generate("rsa", 2048).privateKeyPem());
        assertTrue(assertThrows(WsFedError.class, () -> RelyingParty.create(mismatch)).getMessage().contains("not for the private key"));
        Map<String, Object> signing = config(small);
        signing.put("privateKey", TestKeys.generate("ml-dsa-65", 0).privateKeyPem());
        assertThrows(WsFedError.class, () -> RelyingParty.create(signing));
    }

    @Test
    void oaepErrorNamesNoOtherRuntime() throws Exception {
        String source = new String(java.nio.file.Files.readAllBytes(java.nio.file.Path.of("src/main/java/com/iyasec/wsfed/XmlEncryption.java")));
        assertFalse(source.contains("node:crypto"));
    }
}
