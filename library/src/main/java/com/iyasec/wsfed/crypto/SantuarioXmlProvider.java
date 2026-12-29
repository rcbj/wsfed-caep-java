// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

package com.iyasec.wsfed.crypto;

import com.iyasec.wsfed.Caught;
import java.security.Key;
import java.security.PublicKey;
import javax.crypto.spec.SecretKeySpec;
import org.apache.xml.security.encryption.CipherData;
import org.apache.xml.security.encryption.EncryptedData;
import org.apache.xml.security.encryption.EncryptedKey;
import org.apache.xml.security.encryption.XMLCipher;
import org.apache.xml.security.signature.Reference;
import org.apache.xml.security.signature.SignedInfo;
import org.apache.xml.security.transforms.Transforms;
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
    public byte[] verify(Element signature, Element signed, PublicKey key, String method) {
        return verify(signature, signed, key, method, Provider.STANDARD);
    }

    /** Santuario's verification, with the policy checks of {@link XmlProvider#verify}, for the rows of {@code provider}. */
    static byte[] verify(Element signature, Element signed, PublicKey key, String method, Provider provider) {
        try {
            if (signature == null || signed == null || key == null || method == null) return null;
            if (!XmlPolicy.routed(AlgorithmTable.Kind.XML_SIGNATURE, method, provider)) return null;
            if (!XmlPolicy.signatureKeyFits(key, method)) return null;
            if (provider == Provider.IYA) IyaXmlProvider.ours(method);
            String id = signed.getAttributeNS(null, "ID");
            if (id.isEmpty() || XmlPolicy.sameId(signed, id) != 1) return null;
            signed.setIdAttributeNS(null, "ID", true);
            XMLSignature xml = new XMLSignature(signature, "", true);
            xml.setFollowNestedManifests(false);
            SignedInfo info = xml.getSignedInfo();
            if (!method.equals(info.getSignatureMethodURI())) return null;
            if (!XmlPolicy.CANONICALIZATIONS.contains(info.getCanonicalizationMethodURI())) return null;
            if (info.getLength() != 1) return null;
            Reference reference = info.item(0);
            if (!("#" + id).equals(reference.getURI())) return null;
            if (!XmlPolicy.routed(AlgorithmTable.Kind.XML_DIGEST, reference.getMessageDigestAlgorithm().getAlgorithmURI(), Provider.STANDARD)) {
                return null;
            }
            Transforms transforms = reference.getTransforms();
            for (int i = 0; transforms != null && i < transforms.getLength(); i++) {
                String uri = transforms.item(i).getURI();
                if (!XmlPolicy.ENVELOPED.equals(uri) && !XmlPolicy.CANONICALIZATIONS.contains(uri)) return null;
            }
            boolean valid = provider == Provider.IYA
                    ? IyaXmlProvider.withinThisLibrary(() -> xml.checkSignatureValue(key))
                    : xml.checkSignatureValue(key);
            if (!valid) return null;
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
        XmlPolicy.require(XmlPolicy.routed(AlgorithmTable.Kind.XML_KEY_TRANSPORT, method, Provider.STANDARD), "not a key transport Santuario runs here");
        XmlPolicy.require(XmlPolicy.contentKeyLength(contentAlgorithm) == keyLength, "not an accepted content cipher and key length");
        XmlPolicy.require(key != null && key.jdk() instanceof java.security.interfaces.RSAPrivateCrtKey rsa
                && rsa.getModulus().bitLength() >= XmlPolicy.MIN_RSA_BITS, "RSA-OAEP needs an RSA key of 2048 bits or more");
        XMLCipher cipher = XMLCipher.getInstance();
        cipher.setSecureValidation(true);
        cipher.init(XMLCipher.UNWRAP_MODE, key.jdk());
        EncryptedKey loaded = cipher.loadEncryptedKey(encryptedKey.getOwnerDocument(), encryptedKey);
        // The method Santuario will use is the one the caller allowed, never another.
        if (loaded.getEncryptionMethod() == null || !method.equals(loaded.getEncryptionMethod().getAlgorithm())) {
            throw new IllegalStateException("the EncryptedKey's method changed");
        }
        // OAEP's parameters as Santuario loaded them, against the same lists the policy uses.
        String digest = loaded.getEncryptionMethod().getDigestAlgorithm();
        XmlPolicy.require(digest == null || XmlPolicy.OAEP_DIGESTS.contains(digest), "not an accepted OAEP digest");
        String mgf = loaded.getEncryptionMethod().getMGFAlgorithm();
        XmlPolicy.require(mgf == null || (XmlPolicy.RSA_OAEP.equals(method) && XmlPolicy.OAEP_MGFS.contains(mgf)), "not an accepted OAEP mask generation function");
        checkCipherData(loaded.getCipherData(), encryptedKey);
        Key out = cipher.decryptKey(loaded, contentAlgorithm);
        return out.getEncoded();
    }

    @Override
    public byte[] decrypt(Element encryptedData, String contentAlgorithm, byte[] contentKey, boolean allowCbc) throws Exception {
        XmlPolicy.require(XmlPolicy.routed(AlgorithmTable.Kind.XML_CONTENT, contentAlgorithm, Provider.STANDARD), "not an accepted content cipher");
        XmlPolicy.require(allowCbc || !XmlPolicy.isCbc(contentAlgorithm), "AES-CBC is not allowed");
        XmlPolicy.require(contentKey != null && contentKey.length == XmlPolicy.contentKeyLength(contentAlgorithm), "the content key is not the cipher's length");
        if (!contentAlgorithm.equals(algorithm(encryptedData))) throw new IllegalStateException("the EncryptedData's method changed");
        XMLCipher cipher = XMLCipher.getInstance(contentAlgorithm);
        cipher.setSecureValidation(true);
        cipher.init(XMLCipher.DECRYPT_MODE, new SecretKeySpec(contentKey, "AES"));
        // What Santuario will read is what it loads, which need not be the direct children the
        // caller checked: the method and the cipher data it loads must be those, exactly.
        EncryptedData loaded = cipher.loadEncryptedData(encryptedData.getOwnerDocument(), encryptedData);
        if (loaded.getEncryptionMethod() == null || !contentAlgorithm.equals(loaded.getEncryptionMethod().getAlgorithm())) {
            throw new IllegalStateException("the EncryptedData's loaded method is not the one checked");
        }
        checkCipherData(loaded.getCipherData(), encryptedData);
        return cipher.decryptToByteArray(encryptedData);
    }

    /**
     * The loaded CipherData must be a CipherValue (never a CipherReference, which would be
     * dereferenced) and the same value as the element's own direct CipherData/CipherValue.
     */
    private static void checkCipherData(CipherData loaded, Element encrypted) {
        if (loaded == null || loaded.getDataType() != CipherData.VALUE_TYPE || loaded.getCipherValue() == null) {
            throw new IllegalStateException("the loaded CipherData is not a CipherValue");
        }
        Element own = child(child(encrypted, XENC, "CipherData"), XENC, "CipherValue");
        String expected = own == null ? null : own.getTextContent().replaceAll("\\s+", "");
        String got = loaded.getCipherValue().getValue() == null ? null : loaded.getCipherValue().getValue().replaceAll("\\s+", "");
        if (expected == null || !expected.equals(got)) throw new IllegalStateException("the loaded CipherValue is not the element's own");
    }

    private static final String XENC = "http://www.w3.org/2001/04/xmlenc#";

    private static Element child(Element parent, String ns, String local) {
        if (parent == null) return null;
        for (org.w3c.dom.Node node = parent.getFirstChild(); node != null; node = node.getNextSibling()) {
            if (node instanceof Element element && ns.equals(element.getNamespaceURI()) && local.equals(element.getLocalName())) return element;
        }
        return null;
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
