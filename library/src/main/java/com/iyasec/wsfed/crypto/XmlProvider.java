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
     * Verifies the signature over {@code signed} with one key. The provider applies the
     * policy itself as well: {@code method} must be a SignatureMethod it runs and the one the
     * signature names, the key must fit it (RSA of 2048 bits or more, EC on P-256 or
     * stronger), and there must be one Reference, to {@code signed}'s own {@code ID}, which no
     * other element in the document carries, with an accepted DigestMethod and Transforms.
     *
     * @return the canonical octets of the Reference the library verified, when it resolved to
     *     {@code signed} itself; null when the signature does not verify, refers elsewhere, or
     *     breaks a rule above
     */
    byte[] verify(Element signature, Element signed, PublicKey key, String method);

    /**
     * Recovers the content key from an EncryptedKey. The method must be one this provider
     * runs, the content cipher an accepted one with {@code keyLength} its key length, and the
     * key one the method fits.
     *
     * @return the content key; it throws on every cryptographic failure
     * @throws Exception on any failure; the caller reports one uniform error
     */
    byte[] unwrapKey(Element encryptedKey, RecipientKey key, String contentAlgorithm, int keyLength) throws Exception;

    /**
     * Decrypts EncryptedData with an accepted content cipher: AES-CBC only when
     * {@code allowCbc} is true.
     *
     * @throws Exception on any failure; the caller reports one uniform error
     */
    byte[] decrypt(Element encryptedData, String contentAlgorithm, byte[] contentKey, boolean allowCbc) throws Exception;
}
