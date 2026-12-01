// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

package com.iyasec.wsfed.demo;

import com.iyasec.pep.Access;
import com.iyasec.pep.Decision;
import com.iyasec.wsfed.Caught;
import com.iyasec.wsfed.HttpClient;
import com.iyasec.wsfed.Json;
import com.iyasec.wsfed.RelyingParty;
import com.iyasec.wsfed.WsFedError;
import com.iyasec.wsfed.WsFedLogin;
import com.iyasec.wsfed.pep.EmbeddedPep;
import com.iyasec.wsfed.ssf.Events;
import com.iyasec.wsfed.ssf.SessionIndex;
import com.iyasec.wsfed.ssf.SignalsReceiver;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.Callable;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.Executors;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

/**
 * WS-Federation demo. GET /healthz is 200 ok before the identity provider is reachable.
 * GET /live-status is JSON: signedIn, subject, receiver, and accepted events (type and jti).
 * It does not include tokens. A loopback realm and reply URL follow PORT. PUBLIC_URL or
 * --public-url replaces the origin and keeps the path. The default http://localhost:3000
 * is not an explicit public URL.
 */
public final class Demo {
    /** How long a sign-in request's wsfed_pending cookie lives. */
    private static final int PENDING_SECONDS = 600;
    private static final byte[] GIF = Base64.getDecoder().decode("R0lGODlhAQABAIAAAAAAAP///yH5BAEAAAAALAAAAAABAAEAAAIBRAA7");

    public static final class Result {
        public final int status;
        public final List<String[]> headers;
        public final byte[] body;

        public Result(int status, List<String[]> headers, byte[] body) {
            this.status = status;
            this.headers = headers;
            this.body = body;
        }
    }

    /**
     * One application object for every request thread and the Shared Signals
     * poll thread. Its sessions map is concurrent and its receiver fields are
     * volatile, so one App may serve many browsers at once.
     */
    public static final class App {
        private final RelyingParty rp;
        public volatile SignalsReceiver receiver;
        public volatile String receiverState = "not configured";
        public final Map<String, WsFedLogin> sessions = new ConcurrentHashMap<>();
        private final List<Map<String, String>> events = new CopyOnWriteArrayList<>();
        /** Sign-in requests already answered by a session, until their pending cookie expires. */
        private final Map<String, Long> spent = new ConcurrentHashMap<>();
        private final byte[] secret = new byte[32];
        private final String replyPath;
        private final String secure;

        public App(RelyingParty rp) {
            this(rp, null);
        }

        public App(RelyingParty rp, SignalsReceiver receiver) {
            this.rp = rp;
            this.receiver = receiver;
            new SecureRandom().nextBytes(secret);
            String path = URI.create(rp.config.replyUrl).getRawPath();
            this.replyPath = path == null || path.isEmpty() ? "/wsfed" : path;
            this.secure = "https".equals(URI.create(rp.config.replyUrl).getScheme()) ? "; Secure" : "";
        }

        public Result handle(String method, String target, Map<String, String> headers, byte[] body) {
            URI url = URI.create(target.startsWith("http") ? target : "http://localhost" + (target.startsWith("/") ? target : "/" + target));
            String path = url.getRawPath() == null || url.getRawPath().isEmpty() ? "/" : url.getRawPath();
            Map<String, String> cookies = cookies(headers == null ? null : headers.get("cookie"));
            String sid = unsign(cookies.get("sid"));
            method = method == null ? "" : method.toUpperCase();
            if ("/healthz".equals(path) && "GET".equals(method)) return text(200, "text/plain", "ok");
            if ("/live-status".equals(path) && "GET".equals(method)) return liveStatus(sid);
            if ("/login".equals(path) && "GET".equals(method)) {
                // "Sign in with another account" asks the identity provider to
                // authenticate again (wfresh=0) rather than reuse its session.
                boolean again = "login".equals(queryParam(target, "prompt"));
                Map<String, Object> options = new LinkedHashMap<>();
                options.put("relayState", "/");
                if (again) options.put("forceAuthn", Boolean.TRUE);
                RelyingParty.LoginRequest request = rp.login(options);
                return new Result(302, List.of(
                        new String[] {"location", request.url},
                        new String[] {"set-cookie", pending(sign(request.id), PENDING_SECONDS)}), new byte[0]);
            }
            if (path.equals(replyPath) && rp.isSignOutCleanup(Map.of("method", method, "url", target))) {
                if (sid != null) end(sid);
                return new Result(200, List.of(
                        new String[] {"content-type", "image/gif"},
                        new String[] {"set-cookie", "sid=; Path=/; HttpOnly; Max-Age=0" + secure}), GIF);
            }
            if (path.equals(replyPath) && "POST".equals(method)) {
                try {
                    String requestId = unsign(cookies.get("wsfed_pending"));
                    WsFedLogin who = rp.handleReply(Map.of(
                            "method", "POST",
                            "url", target,
                            "body", new String(body == null ? new byte[0] : body, StandardCharsets.UTF_8)), requestId);
                    String relay = who.relayState;
                    String next = relay != null && relay.startsWith("/") && !relay.startsWith("//") ? relay : "/";
                    // One session per sign-in request. When two replies to the
                    // same request finish at once (the identity provider posted
                    // twice), the first to spend the request makes the session
                    // and the other makes none: the browser keeps one session,
                    // and no second session is left tracked behind a cookie the
                    // browser no longer holds.
                    if (requestId != null && !spend(requestId)) {
                        return new Result(303, headers(new String[] {"location", next}), new byte[0]);
                    }
                    String sessionId = Base64.getUrlEncoder().withoutPadding().encodeToString(random(24));
                    sessions.put(sessionId, who);
                    SignalsReceiver current = receiver;
                    if (current != null) current.track(sessionId, who);
                    // The new sid cookie replaces the browser's previous one
                    // ("Sign in with another account"), so that session ends too.
                    if (sid != null && !sid.equals(sessionId)) end(sid);
                    return new Result(303, List.of(
                            new String[] {"location", next},
                            new String[] {"set-cookie", pending("", 0)},
                            new String[] {"set-cookie", "sid=" + sign(sessionId) + "; Path=/; HttpOnly; SameSite=Lax" + secure}), new byte[0]);
                } catch (Exception err) {
                    Caught.error(err);
                    return text(400, "text/plain", "Sign-in failed.");
                }
            }
            if ("/logout".equals(path) && "POST".equals(method)) {
                if (sid != null) end(sid);
                URI reply = URI.create(rp.config.replyUrl);
                String origin = reply.getScheme() + "://" + reply.getRawAuthority() + "/";
                return new Result(303, List.of(
                        new String[] {"location", rp.logout(origin)},
                        new String[] {"set-cookie", "sid=; Path=/; HttpOnly; Max-Age=0" + secure}), new byte[0]);
            }
            if ("/FederationMetadata/2007-06/FederationMetadata.xml".equals(path) && "GET".equals(method)) {
                return text(200, "application/samlmetadata+xml", rp.metadata());
            }
            if ("/attribute-protected".equals(path)) return enforce(sid, Access.of("read", "attribute-protected", "attr1"));
            if (path.startsWith("/orders/")) {
                String id = path.substring("/orders/".length());
                if (!id.isEmpty() && !id.contains("/")) {
                    String action = "GET".equals(method) ? "read" : "write";
                    return enforce(sid, Access.of(action, "order", id));
                }
            }
            if ("/pep-status".equals(path) && "GET".equals(method)) {
                // For a signed-in browser only, like the page that shows it.
                // Nothing in it is secret: counts, times, tokens naming policy
                // versions, and the PEP key's public thumbprint.
                if (sid == null || sessions.get(sid) == null) return text(401, "text/plain; charset=utf-8", "sign in first");
                return pepStatus();
            }
            if ("/signals/verify".equals(path) && "POST".equals(method)) return verify(sid);
            if ("/".equals(path) && "GET".equals(method)) {
                WsFedLogin who = sid == null ? null : sessions.get(sid);
                if (who == null) {
                    return text(200, "text/html; charset=utf-8", shell("<h1>WS-Federation</h1><p><a href=\"/login\">Sign in with WS-Federation</a></p>", null));
                }
                String asked = queryParam(target, "tab");
                String tab = "events".equals(asked) || "pep".equals(asked) ? asked : "identity";
                String identity = "<p>Signed in as <strong>" + esc(displayName(who)) + "</strong> by " + esc(who.issuer) + ".</p>";
                String content = "events".equals(tab) ? eventsPanel(queryParam(target, "verify"))
                        : "pep".equals(tab) ? policyPanel() : identity;
                String page = "<h1>WS-Federation</h1>" + tabs(tab, events.size())
                        + "<div role=\"tabpanel\" id=\"panel\" data-tab=\"" + tab + "\">" + content + "</div>";
                return text(200, "text/html; charset=utf-8", shell(page, who));
            }
            if ("/styles.css".equals(path) && "GET".equals(method)) {
                try {
                    byte[] css = Files.readAllBytes(Path.of("demo", "public", "styles.css"));
                    return new Result(200, headers(new String[] {"content-type", "text/css"}), css);
                } catch (Exception err) {
                    Caught.error(err);
                    return text(200, "text/css", "body{font-family:sans-serif}\n");
                }
            }
            return text(404, "text/plain", "Not found");
        }

        /** Ends one local session: forgotten here and untracked by the receiver. */
        private void end(String localId) {
            sessions.remove(localId);
            SignalsReceiver current = receiver;
            if (current != null) current.untrack(localId);
        }

        /**
         * Marks a sign-in request as answered. True for the first caller only.
         * An entry is kept as long as the request's wsfed_pending cookie lives.
         */
        private boolean spend(String requestId) {
            long now = System.currentTimeMillis();
            if (spent.size() > 1000) spent.values().removeIf(until -> until <= now);
            return spent.putIfAbsent(requestId, now + PENDING_SECONDS * 1000L) == null;
        }

        private Result liveStatus(String sid) {
            WsFedLogin who = sid == null ? null : sessions.get(sid);
            String subject = who == null ? null : displayName(who);
            if (subject != null && subject.isEmpty()) subject = null;
            List<Map<String, String>> recorded = new ArrayList<>();
            for (Map<String, String> event : events) {
                Map<String, String> row = new LinkedHashMap<>();
                row.put("type", event.get("type"));
                row.put("jti", event.get("jti"));
                recorded.add(row);
            }
            Map<String, Object> body = new LinkedHashMap<>();
            body.put("signedIn", who != null);
            body.put("subject", subject);
            body.put("receiver", receiverState);
            body.put("events", recorded);
            Map<String, Object> pep = EmbeddedPep.statusMap(rp.pep());
            if (pep != null) body.put("pep", pep);
            return new Result(200, headers(
                    new String[] {"content-type", "application/json"},
                    new String[] {"cache-control", "no-store"}), Json.stringify(body).getBytes(StandardCharsets.UTF_8));
        }

        /** Stops the receiver and the embedded PEP. Safe when either was never started. */
        public void stop() {
            SignalsReceiver current = receiver;
            if (current != null) current.stop();
            if (rp.pep() != null) rp.pep().stop();
        }

        public void remember(SignalsReceiver.SignalEvent event) {
            Map<String, String> row = new LinkedHashMap<>();
            row.put("type", event == null || event.type == null ? "" : event.type);
            row.put("jti", event == null || event.jti == null ? "" : event.jti);
            events.add(row);
            // iya-sts main sets the WS-Federation assertion's SessionIndex to the
            // assertion id. The CAEP session-revoked subject names the sign-on
            // session instead, so the index finds nobody and the end callback is
            // not asked to drop this login. The subject's user still names the
            // person (iss_sub) or the email, so this demo ends the sessions of
            // that person only. Every other signed-in person stays signed in.
            if (event == null || !Events.EVENT.get("session_revoked").equals(event.type)) return;
            if (event.sessions != null && !event.sessions.isEmpty()) return;
            for (String localId : sessionsOf(event.subject)) {
                sessions.remove(localId);
                SignalsReceiver current = receiver;
                if (current != null) current.untrack(localId);
            }
        }

        /** The local sessions whose person or email is the event subject's. None for a subject naming neither. */
        private List<String> sessionsOf(Map<String, String> subject) {
            List<String> out = new ArrayList<>();
            if (subject == null) return out;
            String person = subject.get("person");
            String email = subject.get("email");
            if ((person == null || person.isEmpty()) && (email == null || email.isEmpty())) return out;
            for (Map.Entry<String, WsFedLogin> entry : sessions.entrySet()) {
                SessionIndex.Session who = SessionIndex.trackedFrom(entry.getKey(), entry.getValue(), null, null);
                boolean samePerson = person != null && !person.isEmpty() && person.equals(who.person);
                boolean sameEmail = email != null && !email.isEmpty() && who.email != null && email.equalsIgnoreCase(who.email);
                if (samePerson || sameEmail) out.add(entry.getKey());
            }
            return out;
        }

        /**
         * 401 when nobody is signed in. Otherwise the PEP's status: 200 only
         * for a Permit, 403 for a Deny or any failure.
         */
        private Result enforce(String sid, Access access) {
            WsFedLogin who = sid == null ? null : sessions.get(sid);
            if (who == null) return text(401, "text/html; charset=utf-8", shell("<h1>Sign in</h1><p>Sign in to continue.</p>", null));
            SignalsReceiver current = receiver;
            Decision decision = current == null ? rp.decide(who, access) : rp.decideSession(current, sid, who, access);
            return text(decision.httpStatus(), "text/html; charset=utf-8", shell(decisionPage(access, decision), who));
        }

        private Result verify(String sid) {
            if (sid == null || sessions.get(sid) == null) {
                return new Result(303, headers(new String[] {"location", "/"}, new String[] {"cache-control", "no-store"}), new byte[0]);
            }
            String outcome = "failed";
            SignalsReceiver current = receiver;
            if (current != null) {
                try {
                    current.verify(Base64.getUrlEncoder().withoutPadding().encodeToString(random(12)));
                    outcome = "sent";
                } catch (RuntimeException err) {
                    Caught.error(err);
                    System.out.println("ssf: verification request refused: " + err.getMessage());
                }
            }
            return new Result(303, headers(
                    new String[] {"location", "/?tab=events&verify=" + outcome},
                    new String[] {"cache-control", "no-store"}), new byte[0]);
        }

        private String eventsPanel(String verify) {
            StringBuilder items = new StringBuilder();
            for (int i = events.size() - 1; i >= 0; i--) {
                Map<String, String> event = events.get(i);
                String type = event.get("type") == null ? "" : event.get("type");
                String jti = event.get("jti") == null ? "" : event.get("jti");
                items.append("<li class=\"log-item\"><p>").append(esc(type)).append("</p><p><small>jti ").append(esc(jti)).append("</small></p></li>");
            }
            String empty = items.length() == 0 ? "<p class=\"empty\">No CAEP or RISC event yet.</p>" : "";
            return verifyNotice(verify)
                    + "<p><small>Shared Signals: " + esc(receiverState) + "</small></p>"
                    + "<form method=\"post\" action=\"/signals/verify\" class=\"inline\" id=\"verify-form\"><button type=\"submit\">Request verification event</button></form>"
                    + "<ol class=\"log\" id=\"log\">" + items + "</ol>" + empty;
        }

        private String policyPanel() {
            Map<String, Object> status = EmbeddedPep.statusMap(rp.pep());
            if (status == null) return "<h2>Policy enforcement</h2><p>No policy enforcement point is configured.</p>";
            return "<h2>Policy enforcement</h2><table class=\"facts\">" + pepRows(status) + "</table>";
        }

        private Result pepStatus() {
            Map<String, Object> body = new LinkedHashMap<>();
            Map<String, Object> status = EmbeddedPep.statusMap(rp.pep());
            if (status == null) body.put("configured", Boolean.FALSE);
            else body.putAll(status);
            return new Result(200, headers(
                    new String[] {"content-type", "application/json"},
                    new String[] {"cache-control", "no-store"}), Json.stringify(body).getBytes(StandardCharsets.UTF_8));
        }

        private static String shell(String main, WsFedLogin who) {
            String menu = who == null ? "" : userMenu(who);
            return "<!DOCTYPE html><html><head><meta charset=\"utf-8\"><title>WS-Federation</title>"
                    + "<link rel=\"stylesheet\" href=\"/styles.css\"></head><body>"
                    + "<nav class=\"site-nav\"><a href=\"/\">Home</a> <a href=\"/orders/42\">Order 42</a> "
                    + "<a href=\"/attribute-protected\">Attribute-protected</a></nav>" + menu
                    + "<main>" + main + "</main></body></html>";
        }

        private String pending(String value, int age) {
            return "wsfed_pending=" + value + "; Path=" + replyPath + "; HttpOnly; SameSite=None" + (secure.isEmpty() ? "; Secure" : secure) + "; Max-Age=" + age;
        }

        private String sign(String value) {
            return value + "." + mac(value);
        }

        private String unsign(String signed) {
            if (signed == null || !signed.contains(".")) return null;
            String value = signed.substring(0, signed.lastIndexOf('.'));
            if (MessageDigest.isEqual(sign(value).getBytes(StandardCharsets.UTF_8), signed.getBytes(StandardCharsets.UTF_8))) return value;
            return null;
        }

        private String mac(String value) {
            try {
                Mac mac = Mac.getInstance("HmacSHA256");
                mac.init(new SecretKeySpec(secret, "HmacSHA256"));
                return Base64.getUrlEncoder().withoutPadding().encodeToString(mac.doFinal(value.getBytes(StandardCharsets.UTF_8)));
            } catch (Exception err) {
                Caught.error(err);
                throw new IllegalStateException(err);
            }
        }
    }

    /**
     * The protected page's heading and explanation. A permit on an order is
     * {@code Order} plus the id. A deny says the PEP denied it. Unavailable
     * says the PEP could not decide.
     */
    public static String decisionPage(Access access, Decision decision) {
        String heading;
        String detail;
        if (decision.isPermit()) {
            if ("order".equals(access.resourceType)) {
                heading = "Order " + access.resourceId;
                detail = "The PEP permitted <code>" + esc(access.action) + "</code>.";
            } else {
                heading = "Allowed";
                detail = "The PEP permitted it: your <code>attr1</code> is <code>abc123</code>.";
            }
        } else if (decision.kind() == Decision.Kind.DENY) {
            heading = "Not allowed";
            detail = "order".equals(access.resourceType)
                    ? "The PEP denied <code>" + esc(access.action) + "</code> on order " + esc(access.resourceId) + ": " + esc(decision.why())
                    : "The PEP denied it: " + esc(decision.why());
        } else {
            heading = "No decision";
            detail = "The PEP could not decide: " + esc(decision.why());
        }
        return "<h1>" + esc(heading) + "</h1><p>" + detail + "</p>";
    }

    /**
     * Who a sign-in is, as the heading, the menu and {@code /live-status}
     * name them: a {@code username} claim, else {@code upn}, else {@code name}
     * (iya-sts's directory uid), else {@code preferred_username}. The NameID
     * only when no claim names them. {@code nameidentifier} is the opaque sub
     * and is not used.
     */
    public static String displayName(WsFedLogin login) {
        if (login == null) return "";
        String named = attributeNamed(login, "username", "upn", "name", "preferred_username");
        if (!named.isEmpty()) return named;
        return login.nameId == null ? "" : login.nameId;
    }

    /** The top bar's account menu: the signed-in name, another account, and sign-out. */
    public static String userMenu(WsFedLogin login) {
        String name = displayName(login);
        String initial = "?";
        for (int i = 0; i < name.length(); ) {
            int cp = name.codePointAt(i);
            if (Character.isLetterOrDigit(cp)) {
                initial = new String(Character.toChars(Character.toUpperCase(cp)));
                break;
            }
            i += Character.charCount(cp);
        }
        String shown = esc(name);
        String mark = esc(initial);
        return "<details class=\"acct-menu\"><summary aria-label=\"Account menu\">"
                + "<span class=\"avatar\" aria-hidden=\"true\">" + mark + "</span>"
                + "<span class=\"menu-name\" title=\"" + shown + "\">" + shown + "</span>"
                + "<span class=\"caret\" aria-hidden=\"true\">▾</span></summary>"
                + "<div class=\"menu\" role=\"menu\"><p class=\"menu-head\">Signed in</p>"
                + "<a class=\"menu-row\" role=\"menuitem\" href=\"/login?prompt=login\">Sign in with another account</a>"
                + "<p class=\"muted small menu-note\">The identity provider asks who you are, even if it already knows (<code>wfresh=0</code>).</p>"
                + "<form method=\"post\" action=\"/logout\"><button class=\"menu-row\" type=\"submit\" role=\"menuitem\">Sign out "
                + shown + "</button></form></div></details>";
    }

    /** The first non-empty attribute whose name's last segment, or FriendlyName, is one of {@code names}. */
    private static String attributeNamed(WsFedLogin login, String... names) {
        if (login.attributes == null || login.attributes.isEmpty()) return "";
        List<String> keys = new ArrayList<>(login.attributes.keySet());
        java.util.Collections.sort(keys);
        for (String wanted : names) {
            for (String key : keys) {
                int cut = Math.max(key.lastIndexOf('/'), Math.max(key.lastIndexOf(':'), key.lastIndexOf('#')));
                String last = cut >= 0 && cut + 1 < key.length() ? key.substring(cut + 1) : key;
                String friendly = login.attributeFriendlyNames == null ? "" : login.attributeFriendlyNames.getOrDefault(key, "");
                if (!last.equalsIgnoreCase(wanted) && !friendly.equalsIgnoreCase(wanted)) continue;
                List<String> values = login.attributes.get(key);
                if (values == null) continue;
                for (String value : values) {
                    if (value != null && !value.isEmpty()) return value;
                }
            }
        }
        return "";
    }

    private static String queryParam(String target, String name) {
        if (target == null) return "";
        int q = target.indexOf('?');
        if (q < 0) return "";
        String query = target.substring(q + 1);
        int hash = query.indexOf('#');
        if (hash >= 0) query = query.substring(0, hash);
        for (String part : query.split("&")) {
            if (part.isEmpty()) continue;
            int eq = part.indexOf('=');
            String key = eq < 0 ? part : part.substring(0, eq);
            try {
                if (!name.equals(java.net.URLDecoder.decode(key, StandardCharsets.UTF_8))) continue;
                return eq < 0 ? "" : java.net.URLDecoder.decode(part.substring(eq + 1), StandardCharsets.UTF_8);
            } catch (IllegalArgumentException err) {
                return "";
            }
        }
        return "";
    }

    private Demo() {}

    public static void main(String[] args) throws Exception {
        String[] argv = args == null ? new String[0] : args;
        int port = portOf(argv);
        boolean given = System.getenv("PUBLIC_URL") != null && !System.getenv("PUBLIC_URL").isBlank();
        String publicUrl = given ? System.getenv("PUBLIC_URL").replaceAll("/+$", "") : "";
        for (int i = 0; i < argv.length; i++) {
            if ("--public-url".equals(argv[i])) {
                if (i + 1 >= argv.length || argv[i + 1].isBlank()) throw new IllegalStateException("--public-url is empty");
                publicUrl = argv[i + 1].replaceAll("/+$", "");
                given = true;
            }
        }
        Path configPath = configOf(argv);
        boolean explicit = given;
        String published = publicUrl;
        AppHolder holder = new AppHolder(() -> load(configPath, port, published, explicit));
        // The App is built once, here, before the server listens. When the
        // identity provider is not reachable yet, /healthz still answers and
        // the first request after it is retries the build, once for all threads.
        try {
            holder.get();
        } catch (Exception err) {
            Caught.error(err);
            System.out.println("wsfed-caep demo: not ready yet: " + err.getMessage());
        }
        HttpServer server = listen(new InetSocketAddress("0.0.0.0", port), holder);
        server.start();
        Runtime.getRuntime().addShutdownHook(new Thread(() -> {
            App app = holder.current();
            if (app != null) app.stop();
        }));
        System.out.println("wsfed-caep demo on port " + port);
    }

    /**
     * Holds the one App. {@link #get()} builds it at most once at a time: a
     * thread that finds it built reads the volatile field, and threads that
     * find it missing build it under one lock, so concurrent first requests
     * never build two Apps (two receivers, two streams). A failed build is
     * not kept, and the next call tries again.
     */
    static final class AppHolder {
        private final Callable<App> loader;
        private volatile App app;

        AppHolder(Callable<App> loader) {
            this.loader = loader;
        }

        App get() throws Exception {
            App built = app;
            if (built != null) return built;
            synchronized (this) {
                if (app == null) app = loader.call();
                return app;
            }
        }

        App current() {
            return app;
        }
    }

    /**
     * The demo's HTTP server, not yet started: every path but /healthz goes
     * to the held App. Requests run on a cached thread pool, so browsers are
     * served concurrently.
     */
    static HttpServer listen(InetSocketAddress address, AppHolder holder) throws java.io.IOException {
        HttpServer server = HttpServer.create(address, 0);
        server.setExecutor(Executors.newCachedThreadPool());
        server.createContext("/", exchange -> {
            String path = exchange.getRequestURI().getPath();
            if ("/healthz".equals(path) && "GET".equalsIgnoreCase(exchange.getRequestMethod())) {
                write(exchange, 200, headers(new String[] {"content-type", "text/plain"}), "ok".getBytes(StandardCharsets.UTF_8));
                return;
            }
            App app;
            try {
                app = holder.get();
            } catch (Exception err) {
                Caught.error(err);
                write(exchange, 503, headers(new String[] {"content-type", "text/plain"}), ("not ready: " + err.getMessage() + "\n").getBytes(StandardCharsets.UTF_8));
                return;
            }
            byte[] body = exchange.getRequestBody().readAllBytes();
            Map<String, String> headers = new LinkedHashMap<>();
            exchange.getRequestHeaders().forEach((name, values) -> headers.put(name.toLowerCase(), values.isEmpty() ? "" : values.get(0)));
            String target = exchange.getRequestURI().getRawPath();
            if (exchange.getRequestURI().getRawQuery() != null) target += "?" + exchange.getRequestURI().getRawQuery();
            Result result = app.handle(exchange.getRequestMethod(), target, headers, body);
            write(exchange, result.status, result.headers, result.body);
        });
        return server;
    }

    static App load(Path configPath, int port, String publicUrl, boolean given) throws Exception {
        Map<String, Object> raw = Json.object(Json.parse(Files.readString(configPath)));
        Map<String, String> endpoints = endpoints(String.valueOf(raw.getOrDefault("realm", "")), String.valueOf(raw.getOrDefault("replyUrl", "")), publicUrl, given, port);
        Map<String, Object> overrides = new LinkedHashMap<>();
        if (endpoints.get("realm") != null) overrides.put("realm", endpoints.get("realm"));
        if (endpoints.get("replyUrl") != null) overrides.put("replyUrl", endpoints.get("replyUrl"));
        RelyingParty rp = RelyingParty.fromFile(configPath.toString(), overrides);
        App app = new App(rp, null);
        Object ssf = raw.get("ssf");
        Map<?, ?> map = ssf instanceof Map<?, ?> found ? found : null;
        if (Boolean.FALSE.equals(raw.get("signals"))) {
            app.receiverState = "not configured (signals are off)";
        } else if (map == null || map.get("transmitter") == null) {
            app.receiverState = "not configured (no ssf block in the configuration file)";
        } else if (rp.config.ssfTlsClient() == null) {
            app.receiverState = "not running: no TLS client identity (ssf.clientCertificate and ssf.clientKey, or the relying party's key pair)";
        } else if (map.containsKey("addSubjects") && map.get("addSubjects") != null && !(map.get("addSubjects") instanceof Boolean)) {
            // A receiver the configuration cannot start is reported, and the
            // demo keeps serving without it.
            app.receiverState = "not running: ssf.addSubjects must be true or false";
            System.out.println("ssf: not started: ssf.addSubjects must be true or false");
        } else {
            SignalsReceiver.Options options = new SignalsReceiver.Options();
            Object interval = map.get("pollIntervalMs");
            options.pollIntervalMs = interval instanceof Number number ? number.intValue() : 5000;
            options.addSubjects = map.get("addSubjects") == null || Boolean.TRUE.equals(map.get("addSubjects"));
            options.pep = rp.pep();
            try {
                options.tls = clientTls(rp);
            } catch (Exception err) {
                Caught.error(err);
                app.receiverState = "not running: " + err.getMessage();
                return app;
            }
            SignalsReceiver receiver;
            try {
                receiver = new SignalsReceiver(String.valueOf(map.get("transmitter")), (ids, event) -> {
                    for (String id : ids) app.sessions.remove(id);
                }, options);
            } catch (Exception err) {
                Caught.error(err);
                app.receiverState = "not running: " + err.getMessage();
                System.out.println("ssf: not started: " + err.getMessage());
                return app;
            }
            receiver.on("*", app::remember);
            app.receiver = receiver;
            try {
                receiver.start();
                Object streamId = receiver.stream() == null ? "" : receiver.stream().get("stream_id");
                app.receiverState = "polling stream " + streamId + " at " + map.get("transmitter");
            } catch (Exception err) {
                Caught.error(err);
                app.receiver = null;
                app.receiverState = "not running: " + err.getMessage();
                System.out.println("ssf: not started: " + err.getMessage());
            }
        }
        return app;
    }

    private static HttpClient.Tls clientTls(RelyingParty rp) {
        String[] pair = rp.config.ssfTlsClient();
        if (pair == null) {
            throw new WsFedError("config", "no TLS client identity (ssf.clientCertificate and ssf.clientKey, or the relying party's key pair)");
        }
        HttpClient.Tls tls = new HttpClient.Tls();
        tls.ca = rp.config.idpCa;
        tls.cert = pair[0];
        tls.key = pair[1];
        return tls;
    }

    public static Map<String, String> endpoints(String realm, String reply, String publicUrl, boolean given, int port) {
        if (given && publicUrl != null && !publicUrl.isEmpty()) {
            URI base = URI.create(publicUrl.endsWith("/") ? publicUrl : publicUrl + "/");
            return Map.of("realm", move(realm, base), "replyUrl", move(reply, base));
        }
        if (port > 0) return Map.of("realm", onPort(realm, port), "replyUrl", onPort(reply, port));
        return Map.of("realm", realm, "replyUrl", reply);
    }

    private static String move(String value, URI base) {
        URI next = URI.create(value);
        if (next.getScheme() == null || next.getHost() == null) return value;
        String host = base.getHost() == null ? "" : base.getHost();
        String netloc = host.contains(":") ? "[" + host + "]" : host;
        if (base.getPort() >= 0) netloc += ":" + base.getPort();
        String path = next.getRawPath() == null ? "" : next.getRawPath();
        String query = next.getRawQuery() == null ? "" : "?" + next.getRawQuery();
        String fragment = next.getRawFragment() == null ? "" : "#" + next.getRawFragment();
        return base.getScheme() + "://" + netloc + path + query + fragment;
    }

    public static String onPort(String url, int port) {
        try {
            URI uri = URI.create(url);
            String host = uri.getHost();
            if (host == null || (!"localhost".equals(host) && !"127.0.0.1".equals(host) && !"::1".equals(host))) return url;
            String netloc = host.contains(":") ? "[" + host + "]:" + port : host + ":" + port;
            String path = uri.getRawPath() == null ? "" : uri.getRawPath();
            String query = uri.getRawQuery() == null ? "" : "?" + uri.getRawQuery();
            String fragment = uri.getRawFragment() == null ? "" : "#" + uri.getRawFragment();
            return uri.getScheme() + "://" + netloc + path + query + fragment;
        } catch (Exception err) {
            Caught.error(err);
            return url;
        }
    }

    private static int portOf(String[] argv) {
        int port = 3000;
        String env = System.getenv("PORT");
        if (env != null && !env.isBlank()) port = Integer.parseInt(env.trim());
        for (int i = 0; i < argv.length; i++) {
            if ("--port".equals(argv[i]) && i + 1 < argv.length) port = Integer.parseInt(argv[i + 1]);
        }
        return port;
    }

    private static Path configOf(String[] argv) {
        String configured = System.getenv("WSFED_CONFIG");
        for (int i = 0; i < argv.length; i++) {
            if ("--config".equals(argv[i]) && i + 1 < argv.length) configured = argv[i + 1];
        }
        return configured == null || configured.isBlank() ? Path.of("demo", "wsfed.json") : Path.of(configured);
    }

    private static void write(HttpExchange exchange, int status, List<String[]> headers, byte[] body) throws java.io.IOException {
        byte[] payload = body == null ? new byte[0] : body;
        for (String[] header : headers) exchange.getResponseHeaders().add(header[0], header[1]);
        exchange.sendResponseHeaders(status, payload.length);
        try (OutputStream out = exchange.getResponseBody()) {
            out.write(payload);
        }
    }

    private static List<String[]> headers(String[]... pairs) {
        return java.util.Arrays.asList(pairs);
    }

    private static Result text(int status, String type, String body) {
        return new Result(status, headers(new String[] {"content-type", type}), body.getBytes(StandardCharsets.UTF_8));
    }

    private static Map<String, String> cookies(String header) {
        Map<String, String> out = new LinkedHashMap<>();
        if (header == null) return out;
        for (String part : header.split(";")) {
            int eq = part.indexOf('=');
            if (eq <= 0) continue;
            String name = part.substring(0, eq).trim();
            String value = part.substring(eq + 1).trim();
            if (!name.isEmpty() && !value.isEmpty()) out.put(name, value);
        }
        return out;
    }

    private static final List<String> PEP_KEYS = List.of(
            "name", "mode", "application", "registered", "running", "holdsPolicy",
            "policyCount", "syncToken", "eventStream", "eventsReceived",
            "decisions", "allowed", "refused", "denied", "unavailable", "lastError", "error");

    static String tabs(String active, int count) {
        String shown = count <= 0 ? "" : String.valueOf(count);
        return "<nav class=\"page-tabs\" role=\"tablist\" aria-label=\"Sections\">"
                + tab("identity", "Identity", active)
                + tab("events", "CAEP &amp; RISC events <span class=\"count\" id=\"signal-count\">" + shown + "</span>", active)
                + tab("pep", "Policy enforcement", active)
                + "</nav>";
    }

    private static String tab(String name, String label, String active) {
        boolean on = name.equals(active);
        String current = on ? " aria-current=\"page\"" : "";
        return "<a class=\"page-tab\" role=\"tab\" href=\"/?tab=" + name + "\" aria-selected=\"" + on + "\"" + current + ">" + label + "</a>";
    }

    static String verifyNotice(String verify) {
        if ("sent".equals(verify)) {
            return "<p class=\"notice\">A verification event was requested; it appears below when the transmitter sends it.</p>";
        }
        if ("failed".equals(verify)) return "<p class=\"problem\">The transmitter refused the verification request.</p>";
        return "";
    }

    /** Rows of the PEP status map {@code /live-status} and {@code /pep-status} already expose. */
    static String pepRows(Map<String, ?> status) {
        StringBuilder rows = new StringBuilder();
        for (String key : PEP_KEYS) {
            if (status == null || !status.containsKey(key) || status.get(key) == null) continue;
            rows.append("<tr><th>").append(esc(key)).append("</th><td>").append(esc(factText(status.get(key)))).append("</td></tr>");
        }
        return rows.toString();
    }

    static String factText(Object value) {
        if (value instanceof Number number) {
            double n = number.doubleValue();
            if (!Double.isInfinite(n) && n == Math.rint(n)) return Long.toString(number.longValue());
        }
        return String.valueOf(value == null ? "" : value);
    }

    private static String esc(String value) {
        return String.valueOf(value).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace("\"", "&quot;");
    }

    private static byte[] random(int n) {
        byte[] raw = new byte[n];
        new SecureRandom().nextBytes(raw);
        return raw;
    }
}
