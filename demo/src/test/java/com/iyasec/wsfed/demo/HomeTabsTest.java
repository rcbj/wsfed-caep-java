// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT
package com.iyasec.wsfed.demo;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.Map;
import org.junit.jupiter.api.Test;

/** Tab markup and the policy rows. The HTTP fixture covers the signed-in page. */
class HomeTabsTest {
    @Test
    void tabsAndPolicyRows() {
        String nav = Demo.tabs("identity", 0);
        assertTrue(nav.contains("<nav class=\"page-tabs\" role=\"tablist\" aria-label=\"Sections\">"), nav);
        assertTrue(nav.contains(">Identity</a>"), nav);
        assertTrue(nav.contains("CAEP &amp; RISC events"), nav);
        assertTrue(nav.contains(">Policy enforcement</a>"), nav);
        assertTrue(nav.contains("href=\"/?tab=identity\" aria-selected=\"true\""), nav);
        assertTrue(nav.contains("href=\"/?tab=events\""), nav);
        assertTrue(nav.contains("href=\"/?tab=pep\""), nav);
        assertTrue(nav.contains("id=\"signal-count\"></span>"), nav);
        assertTrue(Demo.tabs("events", 2).contains("id=\"signal-count\">2</span>"));

        String sent = Demo.verifyNotice("sent");
        assertTrue(sent.contains("A verification event was requested; it appears below when the transmitter sends it."), sent);
        assertFalse(sent.contains("verification event requested"), sent);

        String rows = Demo.pepRows(Map.of("name", "demo", "decisions", 4, "allowed", 3, "refused", 1, "denied", 0));
        assertTrue(rows.contains("id=\"pep-decisions\""), rows);
        assertTrue(rows.contains("id=\"pep-cached-policy\""), rows);
        assertTrue(rows.contains("id=\"pep-the-pep\""), rows);
        assertTrue(rows.contains("id=\"pep-control-plane\""), rows);
        assertTrue(rows.contains("<th>Decisions</th><td>4</td>"), rows);
        assertTrue(rows.contains("<th>Allowed</th><td>3</td>"), rows);
        assertTrue(rows.contains("<th>Denied</th><td>1</td>"), rows);
        assertFalse(rows.contains("<td>0</td>"), rows);
    }
}
