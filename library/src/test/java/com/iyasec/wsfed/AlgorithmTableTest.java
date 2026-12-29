// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT
package com.iyasec.wsfed;

import com.iyasec.wsfed.crypto.AlgorithmTable;
import com.iyasec.wsfed.crypto.Provider;
import com.iyasec.wsfed.ssf.Jws;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * The algorithm table is the one place a provider is chosen, and the migration checklist:
 * every row still on this library's own code names the standard-library release expected to
 * take it, and docs/algorithms.md names the same provider for every algorithm it lists.
 */
class AlgorithmTableTest {
    private static final Pattern FIRST = Pattern.compile("^\\| `([^`]+)`");
    private static final Pattern PROVIDER = Pattern.compile("\\| (standard|iya) \\|");

    /** The checklist for a later switch: each IYA row and the release expected to add it. */
    @Test
    void everyIyaRowNamesTheReleaseExpectedToAddIt() {
        List<String> checklist = new ArrayList<>();
        for (AlgorithmTable.Row row : AlgorithmTable.rows()) {
            if (row.provider() == Provider.IYA) {
                assertNotNull(row.expectedIn(), row.name());
                assertTrue(!row.expectedIn().isBlank(), row.name());
                checklist.add(row.name() + " -> " + row.expectedIn());
            } else {
                assertEquals(null, row.expectedIn(), row.name() + " is STANDARD and names a release");
            }
        }
        System.out.println("IYA rows, and the release expected to add each:\n  " + String.join("\n  ", checklist));
        assertTrue(!checklist.isEmpty());
    }

    @Test
    void everyAcceptedAlgorithmHasARow() {
        for (String alg : Jws.SUPPORTED) {
            assertEquals(AlgorithmTable.Kind.JWS, AlgorithmTable.row(alg).kind(), alg);
        }
        for (String uri : XmlSignature.SIGNATURES.keySet()) {
            assertEquals(AlgorithmTable.Kind.XML_SIGNATURE, AlgorithmTable.row(uri).kind(), uri);
        }
        List<String> keyMethods = new ArrayList<>();
        XmlEncryption.KEY_METHODS.values().forEach(keyMethods::addAll);
        for (String uri : keyMethods) assertNotNull(AlgorithmTable.row(uri), uri);
        for (String uri : XmlEncryption.GCM_CIPHERS) assertEquals(AlgorithmTable.Kind.XML_CONTENT, AlgorithmTable.row(uri).kind(), uri);
        for (String uri : XmlEncryption.CBC_CIPHERS) assertEquals(AlgorithmTable.Kind.XML_CONTENT, AlgorithmTable.row(uri).kind(), uri);
        assertEquals(null, AlgorithmTable.row("http://www.w3.org/2001/04/xmlenc#rsa-1_5"));
        assertEquals(null, AlgorithmTable.row("none"));
        assertEquals(null, AlgorithmTable.row("HS256"));
    }

    /** Every table row of docs/algorithms.md that names an algorithm has a row here, with the same provider. */
    @Test
    void docsNameTheTablesProviderForEveryAlgorithm() throws Exception {
        List<String> lines = Files.readAllLines(Path.of("../docs/algorithms.md"));
        int checked = 0;
        for (String line : lines) {
            Matcher name = FIRST.matcher(line);
            if (!name.find()) continue;
            AlgorithmTable.Row row = AlgorithmTable.row(name.group(1));
            assertNotNull(row, "docs/algorithms.md lists " + name.group(1) + ", which has no row in AlgorithmTable");
            Matcher provider = PROVIDER.matcher(line);
            assertTrue(provider.find(), "docs/algorithms.md names no provider for " + name.group(1));
            assertEquals(row.provider().name().toLowerCase(java.util.Locale.ROOT), provider.group(1), name.group(1));
            checked++;
        }
        for (AlgorithmTable.Row row : AlgorithmTable.rows()) {
            if (row.kind() == AlgorithmTable.Kind.JWS || row.kind() == AlgorithmTable.Kind.XML_SIGNATURE) {
                assertTrue(lines.stream().anyMatch(line -> line.startsWith("| `" + row.name() + "`")), row.name() + " is not in docs/algorithms.md");
            }
        }
        assertTrue(checked >= 40, "only " + checked + " algorithms read from docs/algorithms.md");
    }
}
