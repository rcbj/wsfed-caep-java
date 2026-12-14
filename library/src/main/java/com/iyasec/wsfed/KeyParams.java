// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT
package com.iyasec.wsfed;

import java.math.BigInteger;
import java.util.Base64;
import org.bouncycastle.asn1.ASN1Primitive;
import org.bouncycastle.asn1.pkcs.PKCSObjectIdentifiers;
import org.bouncycastle.asn1.pkcs.PrivateKeyInfo;
import org.bouncycastle.asn1.x509.AlgorithmIdentifier;
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo;
import org.bouncycastle.asn1.x9.X9ObjectIdentifiers;
import org.bouncycastle.crypto.params.AsymmetricKeyParameter;
import org.bouncycastle.crypto.params.ECPrivateKeyParameters;
import org.bouncycastle.crypto.params.ECPublicKeyParameters;
import org.bouncycastle.crypto.params.MLDSAPrivateKeyParameters;
import org.bouncycastle.crypto.params.MLKEMPrivateKeyParameters;
import org.bouncycastle.crypto.params.RSAKeyParameters;
import org.bouncycastle.crypto.params.RSAPrivateCrtKeyParameters;
import org.bouncycastle.crypto.params.SLHDSAPrivateKeyParameters;
import org.bouncycastle.crypto.params.SLHDSAPublicKeyParameters;

/** Private keys as Bouncy Castle's lightweight parameters (no provider registered): reading PEM, the public half. */
final class KeyParams {
    private KeyParams() {}

    /** Reads a PEM private key into Bouncy Castle's parameters: PKCS#8, PKCS#1 RSA or SEC 1 EC. */
    static AsymmetricKeyParameter readPrivate(String pem) {
        try {
            String body = pem.replaceAll("-----[A-Z0-9 ]+-----", "").replaceAll("\\s+", "");
            byte[] der = Base64.getDecoder().decode(body);
            PrivateKeyInfo info;
            if (pem.contains("BEGIN RSA PRIVATE KEY")) {
                info = new PrivateKeyInfo(new AlgorithmIdentifier(PKCSObjectIdentifiers.rsaEncryption, org.bouncycastle.asn1.DERNull.INSTANCE), ASN1Primitive.fromByteArray(der));
            } else if (pem.contains("BEGIN EC PRIVATE KEY")) {
                org.bouncycastle.asn1.sec.ECPrivateKey sec1 = org.bouncycastle.asn1.sec.ECPrivateKey.getInstance(der);
                var params = sec1.getParametersObject();
                if (params == null) throw new WsFedError("config", "the SEC 1 EC key does not name its curve");
                info = new PrivateKeyInfo(new AlgorithmIdentifier(X9ObjectIdentifiers.id_ecPublicKey, params), sec1);
            } else {
                info = PrivateKeyInfo.getInstance(der);
            }
            return parameter(info);
        } catch (WsFedError err) {
            throw err;
        } catch (Exception err) {
            Caught.error(err);
            throw new WsFedError("config", "the private key cannot be read: " + err.getMessage(), err);
        }
    }

    static AsymmetricKeyParameter parameter(PrivateKeyInfo info) throws java.io.IOException {
        try {
            return org.bouncycastle.crypto.util.PrivateKeyFactory.createKey(info);
        } catch (RuntimeException | java.io.IOException err) {
            Caught.warn(err);
            return org.bouncycastle.pqc.crypto.util.PrivateKeyFactory.createKey(info);
        }
    }

    static SubjectPublicKeyInfo publicInfo(AsymmetricKeyParameter key) throws java.io.IOException {
        AsymmetricKeyParameter pub;
        if (key instanceof RSAPrivateCrtKeyParameters rsa) pub = new RSAKeyParameters(false, rsa.getModulus(), rsa.getPublicExponent());
        else if (key instanceof ECPrivateKeyParameters ec) pub = new ECPublicKeyParameters(ec.getParameters().getG().multiply(ec.getD()).normalize(), ec.getParameters());
        else if (key instanceof MLDSAPrivateKeyParameters ml) pub = ml.getPublicKeyParameters();
        else if (key instanceof SLHDSAPrivateKeyParameters slh) pub = new SLHDSAPublicKeyParameters(slh.getParameters(), slh.getPublicKey());
        else if (key instanceof MLKEMPrivateKeyParameters kem) pub = kem.getPublicKeyParameters();
        else throw new java.io.IOException("no public key for " + key.getClass().getSimpleName());
        try {
            return org.bouncycastle.crypto.util.SubjectPublicKeyInfoFactory.createSubjectPublicKeyInfo(pub);
        } catch (RuntimeException | java.io.IOException err) {
            Caught.warn(err);
            return org.bouncycastle.pqc.crypto.util.SubjectPublicKeyInfoFactory.createSubjectPublicKeyInfo(pub);
        }
    }

    static byte[] fixed(BigInteger value, int size) {
        byte[] raw = value.toByteArray();
        if (raw.length == size) return raw;
        byte[] out = new byte[size];
        if (raw.length > size) System.arraycopy(raw, raw.length - size, out, 0, size);
        else System.arraycopy(raw, 0, out, size - raw.length, raw.length);
        return out;
    }
}
