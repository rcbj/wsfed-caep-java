// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT
package com.iyasec.wsfed.ssf;

import static org.junit.jupiter.api.Assertions.assertEquals;

import org.junit.jupiter.api.Test;

class BackoffTest {
    @Test
    void theWaitAfterAFailedPollIsBounded() {
        assertEquals(SignalsReceiver.MIN_BACKOFF_MS, SignalsReceiver.backoff(1));
        assertEquals(SignalsReceiver.MIN_BACKOFF_MS, SignalsReceiver.backoff(50));
        assertEquals(20_000, SignalsReceiver.backoff(5_000));
        assertEquals(60_000, SignalsReceiver.backoff(30_000));
        assertEquals(120_000, SignalsReceiver.backoff(120_000));
    }
}
