// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT
package com.iyasec.wsfed;

import java.math.BigInteger;
import java.security.SecureRandom;

/** Test-only key generation (Bouncy Castle's lightweight API) for the XML decryption tests. */
final class TestKeys {
    private TestKeys() {}

    /** A generated private key (PKCS#8 PEM) and its SubjectPublicKeyInfo (DER). */
    public record Generated(String privateKeyPem, byte[] subjectPublicKeyInfo) {}

    /**
     * A new key of one of {@link #KEY_TYPES} (RSA is {@code bits} long), made with Bouncy Castle's
     * lightweight API. ML-KEM keys decrypt; the others sign.
     */
    public static Generated generate(String type, int bits) {
        SecureRandom random = new SecureRandom();
        org.bouncycastle.crypto.AsymmetricCipherKeyPair pair;
        switch (type) {
            case "rsa" -> {
                var generator = new org.bouncycastle.crypto.generators.RSAKeyPairGenerator();
                generator.init(new org.bouncycastle.crypto.params.RSAKeyGenerationParameters(BigInteger.valueOf(65537), random, bits, 100));
                pair = generator.generateKeyPair();
            }
            case "ec-p256", "ec-p384", "ec-p521" -> {
                var oid = switch (type) {
                    case "ec-p256" -> org.bouncycastle.asn1.x9.X9ObjectIdentifiers.prime256v1;
                    case "ec-p384" -> org.bouncycastle.asn1.sec.SECObjectIdentifiers.secp384r1;
                    default -> org.bouncycastle.asn1.sec.SECObjectIdentifiers.secp521r1;
                };
                var generator = new org.bouncycastle.crypto.generators.ECKeyPairGenerator();
                generator.init(new org.bouncycastle.crypto.params.ECKeyGenerationParameters(
                    new org.bouncycastle.crypto.params.ECNamedDomainParameters(oid, org.bouncycastle.asn1.x9.ECNamedCurveTable.getByOID(oid)), random));
                pair = generator.generateKeyPair();
            }
            case "ml-dsa-44", "ml-dsa-65", "ml-dsa-87" -> {
                var generator = new org.bouncycastle.crypto.generators.MLDSAKeyPairGenerator();
                generator.init(new org.bouncycastle.crypto.params.MLDSAKeyGenerationParameters(random, switch (type) {
                    case "ml-dsa-44" -> org.bouncycastle.crypto.params.MLDSAParameters.ml_dsa_44;
                    case "ml-dsa-65" -> org.bouncycastle.crypto.params.MLDSAParameters.ml_dsa_65;
                    default -> org.bouncycastle.crypto.params.MLDSAParameters.ml_dsa_87;
                }));
                pair = generator.generateKeyPair();
            }
            case "slh-dsa-sha2-128s", "slh-dsa-shake-128s" -> {
                var generator = new org.bouncycastle.crypto.generators.SLHDSAKeyPairGenerator();
                generator.init(new org.bouncycastle.crypto.params.SLHDSAKeyGenerationParameters(random,
                    type.contains("sha2") ? org.bouncycastle.crypto.params.SLHDSAParameters.sha2_128s : org.bouncycastle.crypto.params.SLHDSAParameters.shake_128s));
                pair = generator.generateKeyPair();
            }
            case "ml-kem-512", "ml-kem-768", "ml-kem-1024" -> {
                var generator = new org.bouncycastle.crypto.generators.MLKEMKeyPairGenerator();
                generator.init(new org.bouncycastle.crypto.params.MLKEMKeyGenerationParameters(random, switch (type) {
                    case "ml-kem-512" -> org.bouncycastle.crypto.params.MLKEMParameters.ml_kem_512;
                    case "ml-kem-768" -> org.bouncycastle.crypto.params.MLKEMParameters.ml_kem_768;
                    default -> org.bouncycastle.crypto.params.MLKEMParameters.ml_kem_1024;
                }));
                pair = generator.generateKeyPair();
            }
            default -> throw new WsFedError("config", "the key type " + type + " is not one of " + "a test key type");
        }
        try {
            return new Generated(pem(pkcs8(pair.getPrivate())), KeyParams.publicInfo(pair.getPrivate()).getEncoded());
        } catch (java.io.IOException err) {
            Caught.error(err);
            throw new WsFedError("config", "the key could not be encoded: " + err.getMessage(), err);
        }
    }

    private static byte[] pkcs8(org.bouncycastle.crypto.params.AsymmetricKeyParameter key) {
        try {
            try {
                return org.bouncycastle.crypto.util.PrivateKeyInfoFactory.createPrivateKeyInfo(key).getEncoded();
            } catch (RuntimeException | java.io.IOException err) {
                return org.bouncycastle.pqc.crypto.util.PrivateKeyInfoFactory.createPrivateKeyInfo(key).getEncoded();
            }
        } catch (java.io.IOException err) {
            throw new IllegalStateException(err);
        }
    }

    private static String pem(byte[] der) {
        return "-----BEGIN PRIVATE KEY-----\n" + java.util.Base64.getMimeEncoder(64, new byte[] {'\n'}).encodeToString(der) + "\n-----END PRIVATE KEY-----\n";
    }
}
