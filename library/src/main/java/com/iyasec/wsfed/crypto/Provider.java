// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

package com.iyasec.wsfed.crypto;

/**
 * What runs an algorithm: a maintained standard library, or this library's own
 * implementation of an algorithm no released standard library supports yet.
 */
public enum Provider {
    /** Nimbus JOSE+JWT for JWS, Apache Santuario xmlsec for XML Signature and XML Encryption. */
    STANDARD,
    /**
     * This library's own code (on Bouncy Castle's lightweight API or the JDK), reached
     * through the standard library's extension point where it has one.
     */
    IYA
}
