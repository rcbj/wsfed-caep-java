// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

package com.iyasec.wsfed;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.iyasec.pep.Access;
import com.iyasec.pep.Decision;
import com.iyasec.wsfed.demo.Demo;
import com.iyasec.wsfed.ssf.SignalsReceiver;
import com.sun.net.httpserver.HttpServer;
import java.net.HttpURLConnection;
import java.net.InetSocketAddress;
import java.net.URI;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.Executors;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

class HttpDemoTest {
    private HttpServer server;
    private String base;
    private Demo.App app;

    @BeforeEach
    void start() throws Exception {
        RelyingParty rp = RelyingParty.create(config(
                "realm", StubIdp.REALM,
                "replyUrl", StubIdp.REPLY,
                "privateKey", StubIdp.RP_KEY,
                "certificate", StubIdp.RP_CERT,
                "idpMetadata", StubIdp.idpMetadata()));
        app = new Demo.App(rp);
        server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.setExecutor(Executors.newCachedThreadPool());
        server.createContext("/", exchange -> {
            byte[] body = exchange.getRequestBody().readAllBytes();
            Map<String, String> headers = new LinkedHashMap<>();
            exchange.getRequestHeaders().forEach((name, values) -> headers.put(name.toLowerCase(), values.isEmpty() ? "" : String.join(", ", values)));
            String target = exchange.getRequestURI().getRawPath();
            if (exchange.getRequestURI().getRawQuery() != null) target += "?" + exchange.getRequestURI().getRawQuery();
            Demo.Result result = app.handle(exchange.getRequestMethod(), target, headers, body);
            for (String[] header : result.headers) exchange.getResponseHeaders().add(header[0], header[1]);
            exchange.sendResponseHeaders(result.status, result.body.length);
            exchange.getResponseBody().write(result.body);
            exchange.close();
        });
        server.start();
        base = "http://127.0.0.1:" + server.getAddress().getPort();
    }

    @AfterEach
    void stop() {
        if (app != null) app.stop();
        if (server != null) server.stop(0);
    }

    @Test
    void protectedPagesNeedASignInAndFailClosedWithoutAPep() throws Exception {
        HttpURLConnection signedOut = open("GET", "/attribute-protected", null, null);
        assertEquals(401, signedOut.getResponseCode());
        assertTrue(errorBody(signedOut).contains("<h1>Sign in</h1>"));
        assertEquals(401, open("POST", "/orders/42", "", null).getResponseCode());

        HttpURLConnection login = open("GET", "/login", null, null);
        Map<String, String> params = query(URI.create(login.getHeaderField("Location")).getRawQuery());
        String pending = cookie(login, "wsfed_caep_java_pending");
        String form = "wa=wsignin1.0&wresult=" + URLEncoder.encode(StubIdp.wresult(), StandardCharsets.UTF_8)
                + "&wctx=" + URLEncoder.encode(params.get("wctx"), StandardCharsets.UTF_8);
        String sid = cookie(open("POST", "/wsfed", form, "wsfed_caep_java_pending=" + pending), "wsfed_caep_java_sid");
        HttpURLConnection denied = open("GET", "/orders/42", null, "wsfed_caep_java_sid=" + sid);
        assertEquals(403, denied.getResponseCode());
        String page = errorBody(denied);
        assertTrue(page.contains("<h1>No decision</h1>"));
        assertTrue(page.contains("could not decide"));
        assertTrue(page.contains("acct-menu"));
        assertTrue(page.contains("Attribute-protected"));
        assertEquals(403, open("POST", "/orders/42", "", "wsfed_caep_java_sid=" + sid).getResponseCode());
    }

    @Test
    void pepStatusIsForASignedInBrowserOnly() throws Exception {
        HttpURLConnection signedOut = open("GET", "/pep-status", null, null);
        assertEquals(401, signedOut.getResponseCode());
        assertEquals("sign in first", errorBody(signedOut));
        HttpURLConnection login = open("GET", "/login", null, null);
        Map<String, String> params = query(URI.create(login.getHeaderField("Location")).getRawQuery());
        String pending = cookie(login, "wsfed_caep_java_pending");
        String form = "wa=wsignin1.0&wresult=" + URLEncoder.encode(StubIdp.wresult(), StandardCharsets.UTF_8)
                + "&wctx=" + URLEncoder.encode(params.get("wctx"), StandardCharsets.UTF_8);
        String sid = cookie(open("POST", "/wsfed", form, "wsfed_caep_java_pending=" + pending), "wsfed_caep_java_sid");
        HttpURLConnection signedIn = open("GET", "/pep-status", null, "wsfed_caep_java_sid=" + sid);
        assertEquals(200, signedIn.getResponseCode());
        assertTrue(body(signedIn).contains("\"configured\":false"));
        assertEquals(401, open("GET", "/pep-status", null, "wsfed_caep_java_sid=forged.value").getResponseCode());
    }

    @Test
    void signInCleanupAndLogout() throws Exception {
        HttpURLConnection health = open("GET", "/healthz", null, null);
        assertEquals(200, health.getResponseCode());
        assertEquals("ok", new String(health.getInputStream().readAllBytes(), StandardCharsets.UTF_8));
        HttpURLConnection login = open("GET", "/login", null, null);
        assertEquals(302, login.getResponseCode());
        String location = login.getHeaderField("Location");
        URI uri = URI.create(location);
        assertEquals(StubIdp.PASSIVE, uri.getScheme() + "://" + uri.getRawAuthority() + uri.getRawPath());
        Map<String, String> params = query(uri.getRawQuery());
        assertEquals("wsignin1.0", params.get("wa"));
        String pending = cookie(login, "wsfed_caep_java_pending");
        String form = "wa=wsignin1.0&wresult=" + URLEncoder.encode(StubIdp.wresult(), StandardCharsets.UTF_8) + "&wctx=" + URLEncoder.encode(params.get("wctx"), StandardCharsets.UTF_8);
        HttpURLConnection reply = open("POST", "/wsfed", form, "wsfed_caep_java_pending=" + pending);
        assertEquals(303, reply.getResponseCode());
        String sid = cookie(reply, "wsfed_caep_java_sid");
        HttpURLConnection home = open("GET", "/", null, "wsfed_caep_java_sid=" + sid);
        String page = new String(home.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
        assertTrue(page.contains("Signed in as <strong>alice-1234</strong>"));
        assertTrue(page.contains("class=\"menu-name\""));
        assertTrue(page.contains("href=\"/login?prompt=login\""));
        assertTrue(page.contains("Sign in with another account"));
        assertTrue(page.contains("action=\"/logout\""));
        assertTrue(page.contains(">Attribute-protected</a>"));
        assertTrue(page.contains(">Order 42</a>"));
        assertTrue(page.contains(StubIdp.IDP_ENTITY));
        assertTrue(page.contains("role=\"tablist\""), page);
        assertTrue(page.contains(">Identity</a>") && page.contains("CAEP &amp; RISC events") && page.contains(">Policy enforcement</a>"), page);
        assertTrue(page.contains("data-tab=\"identity\""), page);
        SignalsReceiver.SignalEvent seen = new SignalsReceiver.SignalEvent();
        seen.type = "https://schemas.openid.net/secevent/caep/event-type/credential-change";
        seen.jti = "cred-home";
        app.remember(seen);
        String events = new String(open("GET", "/?tab=events", null, "wsfed_caep_java_sid=" + sid).getInputStream().readAllBytes(), StandardCharsets.UTF_8);
        assertTrue(events.contains("data-tab=\"events\""), events);
        assertTrue(events.contains(">Request verification event</button>"), events);
        assertTrue(events.contains("class=\"log-item\""), events);
        assertTrue(events.contains("cred-home"), events);
        assertFalse(events.contains("verification event requested"), events);
        String pep = new String(open("GET", "/?tab=pep", null, "wsfed_caep_java_sid=" + sid).getInputStream().readAllBytes(), StandardCharsets.UTF_8);
        assertTrue(pep.contains("data-tab=\"pep\""), pep);
        assertTrue(pep.contains("<h2>Policy enforcement</h2>"), pep);
        assertTrue(pep.contains("No policy enforcement point is configured."), pep);
        HttpURLConnection verify = open("POST", "/signals/verify", "", "wsfed_caep_java_sid=" + sid);
        assertEquals(303, verify.getResponseCode());
        assertTrue(verify.getHeaderField("Location").contains("tab=events"), verify.getHeaderField("Location"));
        HttpURLConnection cleanup = open("GET", "/wsfed?wa=wsignoutcleanup1.0", null, "wsfed_caep_java_sid=" + sid);
        assertEquals("image/gif", cleanup.getHeaderField("Content-Type"));
        cleanup.getInputStream().readAllBytes();
        HttpURLConnection signedOut = open("GET", "/", null, "wsfed_caep_java_sid=" + sid);
        assertTrue(new String(signedOut.getInputStream().readAllBytes(), StandardCharsets.UTF_8).contains("Sign in with WS-Federation"));
        HttpURLConnection logout = open("POST", "/logout", "", null);
        assertEquals("wsignout1.0", query(URI.create(logout.getHeaderField("Location")).getRawQuery()).get("wa"));
        HttpURLConnection refused = open("POST", "/wsfed", "wa=wsignin1.0&wresult=x&wctx=id%3Dabc", null);
        assertEquals(400, refused.getResponseCode());
    }

    @Test
    void liveStatusRecordsEventsAndSessionRevokedEndsThatPersonsSession() throws Exception {
        String idle = body(open("GET", "/live-status", null, null));
        Map<String, Object> before = Json.object(Json.parse(idle));
        assertEquals(Boolean.FALSE, before.get("signedIn"));
        assertEquals(List.of(), before.get("events"));
        assertEquals("not configured", before.get("receiver"));
        assertTrue(!idle.contains("token") && !idle.contains("wresult"));

        HttpURLConnection login = open("GET", "/login", null, null);
        Map<String, String> params = query(URI.create(login.getHeaderField("Location")).getRawQuery());
        String pending = cookie(login, "wsfed_caep_java_pending");
        String form = "wa=wsignin1.0&wresult=" + URLEncoder.encode(StubIdp.wresult(), StandardCharsets.UTF_8)
                + "&wctx=" + URLEncoder.encode(params.get("wctx"), StandardCharsets.UTF_8);
        HttpURLConnection reply = open("POST", "/wsfed", form, "wsfed_caep_java_pending=" + pending);
        String sid = cookie(reply, "wsfed_caep_java_sid");

        SignalsReceiver.SignalEvent credential = new SignalsReceiver.SignalEvent();
        credential.type = "https://schemas.openid.net/secevent/caep/event-type/credential-change";
        credential.jti = "cred-1";
        credential.sessions = List.of();
        app.remember(credential);
        Map<String, Object> signedIn = Json.object(Json.parse(body(open("GET", "/live-status", null, "wsfed_caep_java_sid=" + sid))));
        assertEquals(Boolean.TRUE, signedIn.get("signedIn"));
        assertEquals("alice-1234", signedIn.get("subject"));

        SignalsReceiver.SignalEvent matched = new SignalsReceiver.SignalEvent();
        matched.type = "https://schemas.openid.net/secevent/caep/event-type/session-revoked";
        matched.jti = "rev-matched";
        matched.sessions = List.of("someone-else");
        app.remember(matched);
        Map<String, Object> still = Json.object(Json.parse(body(open("GET", "/live-status", null, "wsfed_caep_java_sid=" + sid))));
        assertEquals(Boolean.TRUE, still.get("signedIn"));

        // A session-revoked naming nobody this demo knows ends nothing.
        SignalsReceiver.SignalEvent nobody = new SignalsReceiver.SignalEvent();
        nobody.type = "https://schemas.openid.net/secevent/caep/event-type/session-revoked";
        nobody.jti = "rev-nobody";
        nobody.sessions = List.of();
        nobody.subject = Map.of("idp_session", "unknown-sign-on-session");
        app.remember(nobody);
        assertEquals(Boolean.TRUE, Json.object(Json.parse(body(open("GET", "/live-status", null, "wsfed_caep_java_sid=" + sid)))).get("signedIn"));

        // iya-sts names the person (iss_sub) beside a sign-on session the index does not know.
        SignalsReceiver.SignalEvent revoked = new SignalsReceiver.SignalEvent();
        revoked.type = "https://schemas.openid.net/secevent/caep/event-type/session-revoked";
        revoked.jti = "rev-1";
        revoked.sessions = List.of();
        revoked.subject = Map.of("person", "urn:uuid:alice", "idp_session", "unknown-sign-on-session");
        app.remember(revoked);
        String endedRaw = body(open("GET", "/live-status", null, "wsfed_caep_java_sid=" + sid));
        Map<String, Object> ended = Json.object(Json.parse(endedRaw));
        assertEquals(Boolean.FALSE, ended.get("signedIn"));
        assertEquals(null, ended.get("subject"));
        List<?> events = (List<?>) ended.get("events");
        assertEquals(4, events.size());
        assertEquals("https://schemas.openid.net/secevent/caep/event-type/credential-change", ((Map<?, ?>) events.get(0)).get("type"));
        assertEquals("cred-1", ((Map<?, ?>) events.get(0)).get("jti"));
        assertEquals("https://schemas.openid.net/secevent/caep/event-type/session-revoked", ((Map<?, ?>) events.get(3)).get("type"));
        assertEquals("rev-1", ((Map<?, ?>) events.get(3)).get("jti"));
        assertTrue(!endedRaw.contains("token") && !endedRaw.contains("wresult"));
    }

    @Test
    void theMenuNamesTheUsernameAndAnotherAccountAsksAgain() throws Exception {
        WsFedLogin login = new WsFedLogin();
        login.nameId = "urn:opaque:7";
        assertEquals("urn:opaque:7", Demo.displayName(login));
        login.attributes.put("http://schemas.xmlsoap.org/ws/2005/05/identity/claims/name", List.of("alice"));
        assertEquals("alice", Demo.displayName(login));
        login.attributes.put("http://schemas.xmlsoap.org/ws/2005/05/identity/claims/upn", List.of("alice@corp"));
        assertEquals("alice@corp", Demo.displayName(login));
        login.attributes.put("urn:example:username", List.of("ali"));
        assertEquals("ali", Demo.displayName(login));
        login.attributeFriendlyNames.put("urn:oid:0.9.2342.19200300.100.1.99", "preferred_username");
        WsFedLogin friendly = new WsFedLogin();
        friendly.nameId = "urn:opaque:8";
        friendly.attributes.put("urn:oid:0.9.2342.19200300.100.1.99", List.of("bob"));
        friendly.attributeFriendlyNames.put("urn:oid:0.9.2342.19200300.100.1.99", "preferred_username");
        assertEquals("bob", Demo.displayName(friendly));
        String menu = Demo.userMenu(login);
        assertTrue(menu.contains("class=\"menu-name\""));
        assertTrue(menu.contains(">ali</span>"));
        assertTrue(menu.contains("href=\"/login?prompt=login\""));
        assertTrue(menu.contains("Sign in with another account"));
        assertTrue(menu.contains("action=\"/logout\""));
        assertTrue(!menu.contains("urn:opaque:7"));

        HttpURLConnection again = open("GET", "/login?prompt=login", null, null);
        assertEquals("0", query(URI.create(again.getHeaderField("Location")).getRawQuery()).get("wfresh"));
        HttpURLConnection plain = open("GET", "/login", null, null);
        assertTrue(!query(URI.create(plain.getHeaderField("Location")).getRawQuery()).containsKey("wfresh"));

        String order = Demo.decisionPage(Access.of("read", "order", "42"), Decision.permit(List.of(), List.of()));
        assertTrue(order.contains("<h1>Order 42</h1>"));
        String allowed = Demo.decisionPage(Access.of("read", "attribute-protected", "attr1"), Decision.permit(List.of(), List.of()));
        assertTrue(allowed.contains("<h1>Allowed</h1>"));
        String denied = Demo.decisionPage(Access.of("read", "attribute-protected", "attr1"), Decision.deny("attr1"));
        assertTrue(denied.contains("<h1>Not allowed</h1>"));
        assertTrue(denied.contains("The PEP denied it"));
        assertTrue(!denied.contains("could not decide"));
        String missing = Demo.decisionPage(Access.of("write", "order", "42"), Decision.unavailable("no policy is held yet"));
        assertTrue(missing.contains("<h1>No decision</h1>"));
        assertTrue(missing.contains("could not decide"));
        assertTrue(!missing.contains("<h1>Not allowed</h1>"));
        String writeDenied = Demo.decisionPage(Access.of("write", "order", "42"), Decision.deny("no"));
        assertTrue(writeDenied.contains("<h1>Not allowed</h1>"));
    }

    @Test
    void loopbackRealmFollowsPortAndOtherHostsStay() {
        assertEquals("http://localhost:45124/", Demo.onPort("http://localhost:3000/", 45124));
        assertEquals("https://idp.example/wsfed", Demo.onPort("https://idp.example/wsfed", 45124));
        Map<String, String> moved = Demo.endpoints("http://localhost:3000/", "http://localhost:3000/wsfed", "https://app.example", true, 45124);
        assertEquals("https://app.example/", moved.get("realm"));
        assertEquals("https://app.example/wsfed", moved.get("replyUrl"));
    }

    private static String body(HttpURLConnection conn) throws Exception {
        assertEquals(200, conn.getResponseCode());
        return new String(conn.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
    }

    private static String errorBody(HttpURLConnection conn) throws Exception {
        var stream = conn.getErrorStream();
        if (stream == null) return "";
        return new String(stream.readAllBytes(), StandardCharsets.UTF_8);
    }

    private HttpURLConnection open(String method, String path, String body, String cookie) throws Exception {
        HttpURLConnection conn = (HttpURLConnection) URI.create(base + path).toURL().openConnection();
        conn.setInstanceFollowRedirects(false);
        conn.setRequestMethod(method);
        if (cookie != null) conn.setRequestProperty("cookie", cookie);
        if (body != null) {
            byte[] raw = body.getBytes(StandardCharsets.UTF_8);
            conn.setDoOutput(true);
            conn.getOutputStream().write(raw);
        }
        return conn;
    }

    private static String cookie(HttpURLConnection conn, String name) {
        List<String> all = new java.util.ArrayList<>();
        conn.getHeaderFields().forEach((key, values) -> {
            if (key != null && key.equalsIgnoreCase("set-cookie")) all.addAll(values);
        });
        if (all.isEmpty()) throw new AssertionError("no set-cookie in " + conn.getHeaderFields());
        for (String raw : all) {
            String pair = raw.split(";", 2)[0];
            int eq = pair.indexOf('=');
            if (name.equals(pair.substring(0, eq))) return pair.substring(eq + 1);
        }
        throw new AssertionError("no cookie " + name);
    }

    private static Map<String, String> query(String raw) {
        Map<String, String> out = new LinkedHashMap<>();
        for (String part : raw.split("&")) {
            int eq = part.indexOf('=');
            out.put(java.net.URLDecoder.decode(part.substring(0, eq), StandardCharsets.UTF_8), java.net.URLDecoder.decode(part.substring(eq + 1), StandardCharsets.UTF_8));
        }
        return out;
    }

    private static Map<String, Object> config(String k1, String v1, String k2, String v2, String k3, String v3, String k4, String v4, String k5, String v5) {
        Map<String, Object> out = new LinkedHashMap<>();
        out.put(k1, v1);
        out.put(k2, v2);
        out.put(k3, v3);
        out.put(k4, v4);
        out.put(k5, v5);
        return out;
    }
}
