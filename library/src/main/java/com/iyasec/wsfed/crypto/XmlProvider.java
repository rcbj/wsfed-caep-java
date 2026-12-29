// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

package com.iyasec.wsfed.crypto;

import java.security.PublicKey;
import org.w3c.dom.Element;

/**
 * An XML Security provider: verifies an enveloped XML Signature, recovers a content key
 * from an {@code xenc:EncryptedKey}, and decrypts {@code xenc:EncryptedData}.
 * {@link AlgorithmTable} decides which provider runs an algorithm; the policy (the
 * allow-lists, exactly one Reference to the element being read, no duplicate IDs, the
 * one decryption error) stays above both, in {@code XmlSignature} and {@code XmlEncryption}.
 */
public interface XmlProvider {
    /**
     * Verifies the signature over {@code signed} with one key.
     *
     * @return the canonical octets of the Reference the library verified, when it resolved to
     *     {@code signed} itself; null when the signature does not verify or refers elsewhere
     */
    byte[] verify(Element signature, Element signed, PublicKey key);

    /**
     * Recovers the content key from an EncryptedKey whose method the caller has checked.
     *
     * @return the content key; it throws on every cryptographic failure
     * @throws Exception on any failure; the caller reports one uniform error
     */
    byte[] unwrapKey(Element encryptedKey, RecipientKey key, String contentAlgorithm, int keyLength) throws Exception;

    /**
     * Decrypts EncryptedData whose method the caller has checked.
     *
     * @throws Exception on any failure; the caller reports one uniform error
     */
    byte[] decrypt(Element encryptedData, String contentAlgorithm, byte[] contentKey) throws Exception;
}
