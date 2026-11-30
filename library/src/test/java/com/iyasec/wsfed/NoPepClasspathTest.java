// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT
package com.iyasec.wsfed;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import org.junit.jupiter.api.Test;

/**
 * com.iyasec:iya-pep is optional. The library's classes, loaded without that
 * package as an application that never added it would load them, still link
 * and work, and a pep section is refused with a message naming how to enable
 * it (the Rust library's build without its pep feature).
 */
class NoPepClasspathTest {
    /** Classes used only once a PEP exists; they name the package's types. */
    private static final Set<String> PEP_ONLY = Set.of("com.iyasec.wsfed.pep.EmbeddedPep");

    @Test
    void theLibraryWorksWithoutThePackageAndRefusesAPepSection() throws Exception {
        ClassLoader loader = new WithoutPep("com.iyasec.wsfed.");
        assertThrows(ClassNotFoundException.class, () -> Class.forName(PepSupport.MARKER, false, loader));
        List<String> names = WithoutPep.libraryClasses(RelyingParty.class, PEP_ONLY);
        assertTrue(names.size() > 10, "found the library's classes: " + names);
        for (String name : names) {
            Class<?> loaded = Class.forName(name, true, loader);
            assertEquals(loader, loaded.getClassLoader(), name);
        }
        // Application code compiled against the library, run in that loader.
        Object said = Class.forName("com.iyasec.wsfed.NoPepDriver", true, loader).getMethod("run").invoke(null);
        assertEquals(List.of(
                "available false",
                "pep null",
                "metadata names the realm true",
                "login has a URL true",
                "refused config: pep is configured, and this build has no embedded PEP: add the optional dependency "
                        + "com.iyasec:iya-pep to the application (docs/remote-pep.md)"), said);
        assertTrue(PepSupport.available(), "this test's own class path has the package");
    }

    static Map<String, Object> config(Object pep) {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("realm", StubIdp.REALM);
        body.put("replyUrl", StubIdp.REPLY);
        body.put("privateKey", StubIdp.RP_KEY);
        body.put("certificate", StubIdp.RP_CERT);
        body.put("idpMetadata", StubIdp.idpMetadata());
        if (pep != null) body.put("pep", pep);
        return body;
    }
}
