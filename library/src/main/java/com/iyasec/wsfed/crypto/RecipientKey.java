// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

package com.iyasec.wsfed.crypto;

import java.security.PrivateKey;
import org.bouncycastle.crypto.params.AsymmetricKeyParameter;

/**
 * A decryption key in both forms the providers need: Bouncy Castle's lightweight
 * parameters (this library's own ML-KEM code) and, for RSA and EC, the JDK key Santuario
 * decrypts with (null for ML-KEM).
 */
public record RecipientKey(AsymmetricKeyParameter parameter, PrivateKey jdk) {}
