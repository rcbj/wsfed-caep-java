// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

package com.iyasec.wsfed.crypto;

/**
 * Which {@link XmlProvider} runs an XML algorithm, from {@link AlgorithmTable}. Loading
 * this class initialises Santuario and registers this library's post-quantum
 * SignatureMethods with it, once, before any verification.
 */
public final class XmlProviders {
    static {
        org.apache.xml.security.Init.init();
        IyaXmlProvider.register();
    }

    private XmlProviders() {}

    /** @return the provider of a SignatureMethod URI, or null when it is not accepted */
    public static XmlProvider signature(String uri) {
        return of(AlgorithmTable.provider(AlgorithmTable.Kind.XML_SIGNATURE, uri));
    }

    /**
     * @param method the EncryptedKey's EncryptionMethod: a key transport, or the AES key
     *     wrap that follows an ECDH-ES agreement
     * @return its provider, or null when it is not accepted
     */
    public static XmlProvider keyTransport(String method) {
        Provider provider = AlgorithmTable.provider(AlgorithmTable.Kind.XML_KEY_TRANSPORT, method);
        if (provider == null) provider = AlgorithmTable.provider(AlgorithmTable.Kind.XML_KEY_WRAP, method);
        return of(provider);
    }

    /** @return the provider of a content cipher URI, or null when it is not accepted */
    public static XmlProvider content(String uri) {
        return of(AlgorithmTable.provider(AlgorithmTable.Kind.XML_CONTENT, uri));
    }

    private static XmlProvider of(Provider provider) {
        if (provider == null) return null;
        return provider == Provider.STANDARD ? SantuarioXmlProvider.INSTANCE : IyaXmlProvider.INSTANCE;
    }
}
