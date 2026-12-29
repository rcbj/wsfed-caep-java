// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

package com.iyasec.wsfed.crypto;

import com.iyasec.wsfed.Caught;
import java.security.Key;
import java.security.PublicKey;
import javax.crypto.spec.SecretKeySpec;
import org.apache.xml.security.encryption.EncryptedKey;
import org.apache.xml.security.encryption.XMLCipher;
import org.apache.xml.security.signature.Reference;
import org.apache.xml.security.signature.XMLSignature;
import org.apache.xml.security.signature.XMLSignatureInput;
import org.w3c.dom.Element;

/**
 * The standard XML Security provider: Apache Santuario xmlsec, with secure validation on.
 * XML Signature runs through {@link XMLSignature} (the post-quantum SignatureMethods are
 * registered into it by {@link IyaXmlProvider}); key transport, ECDH-ES key agreement and
 * the content ciphers through {@link XMLCipher}. Every call builds its own objects, so the
 * one process-global state is Santuario's algorithm registry, filled once at class load.
 */
public final class SantuarioXmlProvider implements XmlProvider {
    static final SantuarioXmlProvider INSTANCE = new SantuarioXmlProvider();

    private SantuarioXmlProvider() {}

    @Override
    public byte[] verify(Element signature, Element signed, PublicKey key) {
        try {
            XMLSignature xml = new XMLSignature(signature, "", true);
            xml.setFollowNestedManifests(false);
            if (!xml.checkSignatureValue(key)) return null;
            Reference reference = xml.getSignedInfo().item(0);
            XMLSignatureInput input = reference.getContentsBeforeTransformation();
            // The element the Reference resolved to must be the one the caller reads.
            if (input == null || input.getSubNode() != signed) return null;
            return reference.getReferencedBytes();
        } catch (Exception err) {
            Caught.warn(err);
            return null;
        }
    }

    @Override
    public byte[] unwrapKey(Element encryptedKey, RecipientKey key, String contentAlgorithm, int keyLength) throws Exception {
        String method = algorithm(encryptedKey);
        XMLCipher cipher = XMLCipher.getInstance();
        cipher.setSecureValidation(true);
        cipher.init(XMLCipher.UNWRAP_MODE, key.jdk());
        EncryptedKey loaded = cipher.loadEncryptedKey(encryptedKey.getOwnerDocument(), encryptedKey);
        // The method Santuario will use is the one the caller allowed, never another.
        if (loaded.getEncryptionMethod() == null || !method.equals(loaded.getEncryptionMethod().getAlgorithm())) {
            throw new IllegalStateException("the EncryptedKey's method changed");
        }
        Key out = cipher.decryptKey(loaded, contentAlgorithm);
        return out.getEncoded();
    }

    @Override
    public byte[] decrypt(Element encryptedData, String contentAlgorithm, byte[] contentKey) throws Exception {
        if (!contentAlgorithm.equals(algorithm(encryptedData))) throw new IllegalStateException("the EncryptedData's method changed");
        XMLCipher cipher = XMLCipher.getInstance(contentAlgorithm);
        cipher.setSecureValidation(true);
        cipher.init(XMLCipher.DECRYPT_MODE, new SecretKeySpec(contentKey, "AES"));
        return cipher.decryptToByteArray(encryptedData);
    }

    private static String algorithm(Element encrypted) {
        for (org.w3c.dom.Node node = encrypted.getFirstChild(); node != null; node = node.getNextSibling()) {
            if (node instanceof Element element && "EncryptionMethod".equals(element.getLocalName())
                    && "http://www.w3.org/2001/04/xmlenc#".equals(element.getNamespaceURI())) {
                return element.getAttribute("Algorithm");
            }
        }
        return "";
    }
}
