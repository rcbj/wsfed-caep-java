// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

package com.iyasec.wsfed;

import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/** Who signed in. Optional fields stay null when the assertion did not carry them. */
public final class WsFedLogin {
    public String nameId;
    public String nameIdFormat;
    public String nameQualifier;
    public String spNameQualifier;
    public Instant authnInstant;
    public String sessionIndex;
    public Instant sessionNotOnOrAfter;
    public String authnContextClassRef;
    public Map<String, List<String>> attributes = new LinkedHashMap<>();
    public Map<String, String> attributeFriendlyNames = new LinkedHashMap<>();
    public String issuer;
    public String realm;
    public String trustVersion;
    public boolean encrypted;
    public String assertionId;
    public Instant notOnOrAfter;
    public String requestId;
    public String relayState;

    /**
     * Prints what kind of sign-in this is, never who: the name, the
     * attributes' values, the session index, the assertion id, the request
     * id and the relay state are {@code <redacted>}.
     */
    @Override
    public String toString() {
        return "WsFedLogin[issuer=" + issuer + ", realm=" + realm + ", trustVersion=" + trustVersion
                + ", nameId=<redacted>, nameIdFormat=" + nameIdFormat + ", authnInstant=" + authnInstant
                + ", sessionIndex=<redacted>, sessionNotOnOrAfter=" + sessionNotOnOrAfter
                + ", authnContextClassRef=" + authnContextClassRef
                + ", attributes=" + (attributes == null ? "null" : attributes.keySet() + "=<redacted>")
                + ", encrypted=" + encrypted + ", assertionId=<redacted>, notOnOrAfter=" + notOnOrAfter
                + ", requestId=<redacted>, relayState=<redacted>]";
    }
}
