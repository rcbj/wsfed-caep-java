// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

package com.iyasec.wsfed;

import java.net.URI;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermission;
import java.security.cert.X509Certificate;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Set;
import javax.security.auth.x500.X500Principal;

/** wsfed-caep command line: generate-keys and metadata. */
public final class Cli {
    static final String USAGE = """
            Usage:
              wsfed-caep generate-keys --config <wsfed.json> [--realm <url>] [--public-url <url>] [--cn <name>] [--days <n>] [--bits <n>] [--force]
              wsfed-caep generate-keys --key <file> --cert <file> [--realm <url>] [--cn <name>] [--days <n>] [--bits <n>] [--force]
                  A new RSA key and a self-signed certificate, written where the configuration's privateKey and
                  certificate point (or to --key and --cert). Refuses to replace existing files without --force.
                  The key decrypts encrypted assertions, and authenticates the Shared Signals receiver only when
                  the configuration names no ssf.clientCertificate; WS-Federation itself signs nothing. The
                  subject is CN=wsfed-caep-java demo RP (or --cn), OU=<realm>, and a subjectAltName URI is the
                  realm. The realm is --realm, else the configuration's moved as the demo moves it: --public-url
                  or PUBLIC_URL replaces its origin, else PORT replaces a loopback port.

              wsfed-caep metadata --config <wsfed.json> [--out <file>]
                  This relying party's federation metadata, from the configuration (and its certificate, when it
                  has one): give it to the identity provider. Written to --out, or to standard output.""";

    private Cli() {}

    public static void main(String[] args) {
        try {
            int code = run(args, System.out::print);
            if (code != 0) System.exit(code);
        } catch (RuntimeException err) {
            Caught.error(err);
            System.err.println(err.getMessage());
            System.exit(1);
        }
    }

    public static int run(String[] argv, java.util.function.Consumer<String> out) {
        Parsed parsed = parse(argv == null ? new String[0] : argv);
        if (parsed.command == null || parsed.args.containsKey("help") || "help".equals(parsed.command)) {
            out.accept(USAGE + "\n");
            return 0;
        }
        if ("generate-keys".equals(parsed.command)) {
            Paths paths = keyPaths(parsed.args);
            boolean force = parsed.args.containsKey("force");
            if (!force && (Files.exists(Path.of(paths.key)) || Files.exists(Path.of(paths.cert)))) {
                String which = Files.exists(Path.of(paths.key)) ? paths.key : paths.cert;
                throw new IllegalStateException(which + " already exists; pass --force to replace the key pair.\n"
                        + "Replacing it means giving the identity provider the new metadata before it next encrypts to this relying party.");
            }
            int days = parsed.args.get("days") == null ? 1095 : Integer.parseInt(parsed.args.get("days"));
            int bits = parsed.args.get("bits") == null ? 3072 : Integer.parseInt(parsed.args.get("bits"));
            if (days <= 0) throw new IllegalStateException("--days must be a positive whole number");
            if (bits != 2048 && bits != 3072 && bits != 4096) throw new IllegalStateException("--bits must be 2048, 3072 or 4096");
            X509Material pair = X509Material.createNamedKeyPair(paths.commonName, paths.realm, paths.realm, days, bits);
            try {
                Files.createDirectories(Path.of(paths.key).getParent());
                Files.createDirectories(Path.of(paths.cert).getParent());
                Files.writeString(Path.of(paths.key), pair.privateKeyPem);
                Files.writeString(Path.of(paths.cert), pair.certificatePem);
                try {
                    Files.setPosixFilePermissions(Path.of(paths.key), Set.of(PosixFilePermission.OWNER_READ, PosixFilePermission.OWNER_WRITE));
                    Files.setPosixFilePermissions(Path.of(paths.cert), Set.of(
                            PosixFilePermission.OWNER_READ, PosixFilePermission.OWNER_WRITE,
                            PosixFilePermission.GROUP_READ, PosixFilePermission.OTHERS_READ));
                } catch (UnsupportedOperationException ignored) {
                    // filesystems without POSIX modes keep the written files
                }
            } catch (RuntimeException err) {
                throw err;
            } catch (Exception err) {
                Caught.error(err);
                throw new WsFedError("config", "the key pair could not be written: " + err.getMessage(), err);
            }
            out.accept("Wrote the private key  " + paths.key + " (mode 600)\n");
            out.accept("Wrote the certificate  " + paths.cert + "\n");
            out.accept("  subject   " + subject(pair.certificate) + "\n");
            if (!paths.realm.isEmpty()) out.accept("  SAN URI   " + paths.realm + "\n");
            return 0;
        }
        if ("metadata".equals(parsed.command)) {
            String configPath = parsed.args.get("config");
            if (configPath == null) throw new IllegalStateException("metadata needs --config\n\n" + USAGE);
            try {
                Map<String, Object> raw = Json.object(Json.parse(Files.readString(Path.of(configPath))));
                raw.remove("idpCa");
                String xml = new RelyingParty(Config.resolve(raw, Path.of(configPath).toAbsolutePath().getParent().toString()), null, null).metadata();
                String target = parsed.args.get("out");
                if (target != null) {
                    Path path = Path.of(target).toAbsolutePath();
                    Files.createDirectories(path.getParent());
                    Files.writeString(path, xml);
                    out.accept("Wrote the relying party metadata to " + path + "\n");
                } else {
                    out.accept(xml);
                }
            } catch (RuntimeException err) {
                throw err;
            } catch (Exception err) {
                Caught.error(err);
                throw new WsFedError("config", configPath + " cannot be read as JSON: " + err.getMessage(), err);
            }
            return 0;
        }
        throw new IllegalStateException("unknown command " + parsed.command + "\n\n" + USAGE);
    }

    static String subject(X509Certificate certificate) {
        return certificate.getSubjectX500Principal().getName(X500Principal.RFC2253);
    }

    private record Parsed(String command, Map<String, String> args) {}
    private record Paths(String key, String cert, String commonName, String realm) {}

    /** The common name {@code generate-keys} gives the relying party's certificate. */
    public static final String DEFAULT_COMMON_NAME = "wsfed-caep-java demo RP";

    /**
     * The realm the demo serves for {@code configured}, as the demo moves it:
     * a public URL replaces the origin, else a port replaces a loopback port.
     */
    static String runningRealm(String configured, String publicUrl, int port) {
        String base = publicUrl == null ? "" : publicUrl.strip();
        while (base.endsWith("/")) base = base.substring(0, base.length() - 1);
        try {
            if (!base.isEmpty()) {
                URI to = URI.create(base + "/");
                URI from = URI.create(configured);
                String host = to.getHost() == null ? "" : to.getHost();
                String netloc = host.contains(":") ? "[" + host + "]" : host;
                if (to.getPort() >= 0) netloc += ":" + to.getPort();
                return to.getScheme() + "://" + netloc + rest(from);
            }
            if (port > 0) {
                URI from = URI.create(configured);
                String host = from.getHost();
                if (host == null || (!"localhost".equals(host) && !"127.0.0.1".equals(host) && !"::1".equals(host))) return configured;
                String netloc = host.contains(":") ? "[" + host + "]:" + port : host + ":" + port;
                return from.getScheme() + "://" + netloc + rest(from);
            }
        } catch (RuntimeException err) {
            Caught.error(err);
        }
        return configured;
    }

    private static String rest(URI uri) {
        String path = uri.getRawPath() == null ? "" : uri.getRawPath();
        String query = uri.getRawQuery() == null ? "" : "?" + uri.getRawQuery();
        String fragment = uri.getRawFragment() == null ? "" : "#" + uri.getRawFragment();
        return path + query + fragment;
    }

    private static int envPort() {
        String text = System.getenv("PORT");
        try {
            int port = text == null ? 0 : Integer.parseInt(text.strip());
            return port > 0 && port <= 65535 ? port : 0;
        } catch (NumberFormatException err) {
            Caught.error(err);
            return 0;
        }
    }

    private static Parsed parse(String[] argv) {
        if (argv.length == 0) return new Parsed(null, Map.of());
        String command = argv[0];
        Map<String, String> args = new LinkedHashMap<>();
        for (int i = 1; i < argv.length; i++) {
            String item = argv[i];
            if (!item.startsWith("--")) throw new IllegalStateException("unexpected argument " + item + "\n\n" + USAGE);
            String key = item.substring(2);
            if ("force".equals(key) || "help".equals(key)) {
                args.put(key, "true");
            } else {
                if (i + 1 >= argv.length || argv[i + 1].startsWith("--")) {
                    throw new IllegalStateException("--" + key + " needs a value\n\n" + USAGE);
                }
                args.put(key, argv[++i]);
            }
        }
        return new Parsed(command, args);
    }

    private static Paths keyPaths(Map<String, String> args) {
        String configPath = args.get("config");
        String key = args.get("key");
        String cert = args.get("cert");
        String commonName = args.get("cn");
        String realm = args.get("realm") == null ? "" : args.get("realm");
        if (configPath != null) {
            try {
                Map<String, Object> raw = Json.object(Json.parse(Files.readString(Path.of(configPath))));
                Path base = Path.of(configPath).toAbsolutePath().getParent();
                if (key == null && raw.get("privateKey") != null) key = at(raw.get("privateKey"), "privateKey", configPath, base);
                if (cert == null && raw.get("certificate") != null) cert = at(raw.get("certificate"), "certificate", configPath, base);
                if (realm.isEmpty() && raw.get("realm") instanceof String configured && !configured.isEmpty()) {
                    String publicUrl = args.get("public-url") != null ? args.get("public-url") : System.getenv("PUBLIC_URL");
                    realm = runningRealm(configured, publicUrl, envPort());
                }
            } catch (RuntimeException err) {
                throw err;
            } catch (Exception err) {
                Caught.error(err);
                throw new WsFedError("config", configPath + " cannot be read as JSON: " + err.getMessage(), err);
            }
        }
        if (key == null || cert == null) throw new IllegalStateException("generate-keys needs --config, or --key and --cert\n\n" + USAGE);
        return new Paths(Path.of(key).toAbsolutePath().toString(), Path.of(cert).toAbsolutePath().toString(),
                commonName == null || commonName.isEmpty() ? DEFAULT_COMMON_NAME : commonName, realm);
    }

    private static String at(Object value, String what, String configPath, Path base) {
        if (!(value instanceof String text) || text.contains("-----BEGIN ")) {
            throw new IllegalStateException(configPath + "'s " + what + " must be a file path for generate-keys to write to");
        }
        if (text.startsWith("file:")) text = text.substring(5);
        Path path = Path.of(text);
        return (path.isAbsolute() ? path : base.resolve(path)).toString();
    }
}
