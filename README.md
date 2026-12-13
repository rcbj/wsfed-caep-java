<!--
SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
SPDX-License-Identifier: MIT
-->

# wsfed-caep

Server-side WS-Federation relying party for Java 17. It accepts SAML 2.0 bearer assertions, reads identity-provider federation metadata, writes relying-party metadata, verifies XML signatures, decrypts encrypted assertions, and remembers assertion ids so a bearer token cannot be replayed. A Shared Signals poll receiver for CAEP and RISC is included. The relying party does not start that receiver.

Group `com.iyasec`, artifact `wsfed-caep`. License: MIT. A pull request merged into `main` publishes the library (`library/` only; the demo never) to Maven Central after the test workflow succeeds on that commit. A direct push does not. `publish.yml` runs `mvn -Prelease -f library/pom.xml deploy` in the Maven container: the `release` profile adds the sources and javadoc jars, a GPG signature on every file, and the Central publishing plugin, which uploads, publishes and waits until the release is live. Maven Central has no trusted publishing, so the job uses four repository secrets: `CENTRAL_TOKEN_USERNAME` and `CENTRAL_TOKEN_PASSWORD` (a Central Portal user token) and `GPG_PRIVATE_KEY` and `GPG_PASSPHRASE` (the release signing key, whose public half is on a public key server). A release happens when the library's files changed since the last release's tag: `publish.yml` takes one patch above the highest published version, publishes it, and creates the matching tag and GitHub Release. A change to tests, the demo, or the docs releases nothing. To choose a version or start a new minor, raise `VERSION`; the version is stamped in CI and is not committed, so the manifests can trail what is published. `-Dcentral.skipPublishing=true` builds and signs everything and uploads nothing. The embedded PEP depends on `com.iyasec:iya-pep` 0.1.0 by version, from Maven Central.

## Usage

```java
RelyingParty rp = RelyingParty.fromFile("wsfed.json");
RelyingParty.LoginRequest request = rp.login(Map.of("relayState", "/"));
WsFedLogin who = rp.handleReply(Map.of("method", "POST", "url", "/wsfed", "body", body), request.id);
```

Methods are the TypeScript names: `fromFile`, `login`, `handleReply`, `resolveConfig`, `readConfigFile`. JSON keys match the Node configuration: `realm`, `replyUrl`, `idpMetadata`, `privateKey`, `certificate`, `idpCa`, `idpEntityId`, `clockSkewSeconds`, `wantAssertionsEncrypted`, `allowCbcDecryption` (default `false`, [Encryption algorithms](#encryption-algorithms)), `allowUnsolicited`, `requestTokenType`, `signals`, `ssf`, `pep`. `file:` and `env:` prefixes are accepted. The default subject attribute is `http://schemas.xmlsoap.org/ws/2005/05/identity/claims/nameidentifier`.

`signals` omitted or `true` is on. The resolved configuration leaves `signals` null in that case. `false` is kept as `Boolean.FALSE`, does not start a receiver, and does not require transmitter metadata. Sign-in is unchanged either way: WS-Federation does not send OAuth scopes. Any other value raises a config error whose message is `signals must be true or false`.

**Subjects (SSF 1.0 §8.1.3.2–8.1.3.3).** A subscribing application should receive CAEP and RISC events only about people signed in to it. `SignalsReceiver.track` calls the transmitter's `add_subject_endpoint` with `{stream_id, subject, verified: true}`. `untrack`, and a session ended by a received event, call `remove_subject_endpoint` only when no other local session for that person remains. The subject is `iss_sub` (the transmitter's issuer and the session person, which is `nameidentifier`) when the person is known, else `email`. Each call is made once, inline, and never fails the sign-in. A 403 is logged at warn. `ssf.addSubjects` defaults to true; anything but a boolean leaves the demo's receiver off with `ssf.addSubjects must be true or false`. A receiver given an embedded PEP that wants events also adds the application, `{format: opaque, id: <application>}`, when it starts, and never removes it. Without that, the first sign-in would cut the PEP off from `pep-policies-changed`.

**The receiver's TLS client identity (`ssf.clientCertificate`, `ssf.clientKey`).** The receiver authenticates its stream calls by mutual TLS. Give both or neither: `"clientCertificate": "file:generated/ssf-client.crt"` (leaf first, then the chain) and `"clientKey": "file:generated/ssf-client.key"` (PKCS#8, PKCS#1 or SEC1 PEM; RSA or EC). A relative path is taken from the configuration's directory. A pair that is not a TLS client identity is refused when the configuration is read. Without them the receiver presents the relying party's own `certificate` and `privateKey` (`Resolved.ssfTlsClient()`). The install script has the realm issue the application that certificate, so the Shared Signals identity stays separate from the WS-Federation key pair.

```sh
docker compose build
docker run --rm --user "$(id -u):$(id -g)" \
  -v "$PWD/demo:/app/demo" \
  wsfed-caep-java-demo \
  java -cp 'wsfed-caep.jar:dependency/*' \
  com.iyasec.wsfed.Cli generate-keys --config demo/wsfed.json
docker run --rm --user "$(id -u):$(id -g)" \
  -v "$PWD/demo:/app/demo" \
  wsfed-caep-java-demo \
  java -cp 'wsfed-caep.jar:dependency/*' \
  com.iyasec.wsfed.Cli metadata --config demo/wsfed.json
```

The generated certificate is `CN=wsfed-caep-java demo RP` (or `--cn`), `OU=<realm>` (cut at 64 characters), with the realm as a subjectAltName URI. The realm is `--realm`, else the configuration's, moved as the demo moves it: `--public-url` or `PUBLIC_URL` replaces its origin, else `PORT` replaces a loopback port.

## Embedded PEP

Ask iya-sts's authorization policy whether a signed-in person may act on a resource, through the embedded Remote PEP (the shared [`iya-pep`](https://github.com/rcbj/iya-pep-java) library; iya-sts [#1206](https://github.com/rcbj/iya-sts/issues/1206)). **[docs/remote-pep.md](docs/remote-pep.md) is the full guide**: setting up iya-sts, choosing `central` or `local`, every configuration member, obligations, policy-change events, operating it and troubleshooting.

`com.iyasec:iya-pep:0.1.0` is an optional dependency of `library/pom.xml`: add it to an application that configures a `pep` section; without it the library works and a `pep` section is refused. The Docker `test` and `build` stages resolve it from Maven Central by version. Bytecode is 17. The runtime image is Temurin 25. The test image is `maven:3.9-eclipse-temurin-26`.

```json
"pep": { "name": "pep-orders", "mode": "local", "assertionKey": "pep-key.pem" }
```

```java
Decision decision = party.decideSession(receiver, sessionId, login, Access.of("read", "order", "42"));
int status = decision.httpStatus(); // 200 for a Permit, 403 for anything else
```

The section is off unless present. A section without `mode` is `local`. `pdpUrl` defaults to the identity provider's entityID (the realm issuer, `/realm/<id>` included). `application` defaults to `realm`. `signals` is the library's. `tlsCa` is `idpCa`. The PEP's key must be its own: `RelyingParty` refuses `pep.assertionKey` equal to `privateKey`, and `SignalsReceiver` refuses it equal to the receiver's TLS client key, both by JWK thumbprint. Only the claims the realm's AuthZEN catalogue declares are sent. The subject id is the `name` claim, else the NameID. `nameidentifier` is the opaque sub and is never the id. Every PEP failure (no policy yet, iya-sts unreachable, an engine fault) is Unavailable, and `httpStatus()` answers 403 like a Deny. `decide` does not throw. A `SignalsReceiver` given the PEP asks its stream for `pep-policies-changed`, adds the application as an opaque subject that is never removed, and tells the PEP whether the stream is `requested`, `excluded` or `down`. The demo protects `/orders/{id}` and `/attribute-protected` and answers each with the decision's `httpStatus()` after its own 401 for no sign-in.

## Thread safety

One `RelyingParty`, one `SignalsReceiver` and one `SessionIndex` are meant to be shared by every request thread of an application, and by the receiver's poll thread.

- `RelyingParty` may be shared. `login`, `handleReply`, `metadata`, `logout`, `decide` and `decideSession` may be called from any number of threads at once. Its identity-provider metadata is published through a volatile field, so `refreshMetadata` may run beside them.
- `MemoryReplayCache` may be shared. `checkAndRecord` is one atomic step: of several threads presenting the same assertion id at once, exactly one is accepted and the others get the `replay` error.
- `SessionIndex` may be shared. Every method holds the index's lock; lookups return a copy.
- `SignalsReceiver` may be shared. `track`, `untrack`, `isTracked`, `pollOnce`, `subjectsHealth` and `on` may be called from request threads while the poll thread runs. A session's index change and the Add or Remove Subject call it decides are made under one lock, so a sign-in racing the same person's last sign-out leaves the transmitter's subject list as the index is. `start` and `stop` are serialised: concurrent starts create one stream and one poll thread, and once `stop` returns nothing polls until the next `start`. Overlapping `pollOnce` calls share one poll.
- `WsFedLogin`, `LoginRequest`, `SignalEvent` and `SessionIndex.Session` are values for one request or one event. Do not change one while another thread reads it.
- The demo builds its one `App` before its server listens (a failed build is retried once for all threads by the next request) and serves requests on a thread pool. Its sessions map is concurrent, and each browser's session is its own `sid` cookie. A browser holds one session: a sign-in request makes at most one session however many replies to it arrive at once (the others redirect without a cookie), and signing in again ends and untracks the browser's previous session. Every Shared Signals event is shown to every signed-in user, but a session-revoked event ends only the sessions of the person or email it names.

The `Concurrency*` tests in `library/src/test` and `demo/src/test` hold these: eight people signing in at once, one assertion posted by eight threads, the stores under concurrent add, find and remove, a session-revoked for one person among several, Add Subject racing Remove Subject, polls racing `stop`, and eight browsers on the demo's own server.

## Signature algorithms

### Verified

This library verifies every signature iya-sts can put on what it receives: the JWS on each Security Event Token (`ssf.Jws.verify`, which `SignalsReceiver` runs on every polled SET) and the XML Signature on the SAML 2.0 assertion inside the WS-Federation token (`XmlSignature.verify`, which `TokenValidator` runs; the RSTR itself carries no signature). The algorithm is taken from the library's own list and must fit the key, never from the token alone. `JwsAlgorithms.ASYMMETRIC` is the JWS list and `XmlSignature.SIGNATURES` the XML list.

| Algorithm | Kind | Verified on | Notes |
|---|---|---|---|
| `RS256` | JWS, RSASSA-PKCS1-v1_5 SHA-256 | Security Event Tokens | `RSA` key of 2048 bits or more |
| `RS384` | JWS, RSASSA-PKCS1-v1_5 SHA-384 | Security Event Tokens | `RSA` key of 2048 bits or more |
| `RS512` | JWS, RSASSA-PKCS1-v1_5 SHA-512 | Security Event Tokens | `RSA` key of 2048 bits or more |
| `PS256` | JWS, RSASSA-PSS SHA-256 | Security Event Tokens | MGF1 with the same hash, salt = hash length; 2048 bits or more |
| `PS384` | JWS, RSASSA-PSS SHA-384 | Security Event Tokens | as `PS256` |
| `PS512` | JWS, RSASSA-PSS SHA-512 | Security Event Tokens | as `PS256` |
| `ES256` | JWS, ECDSA P-256 SHA-256 | Security Event Tokens | `EC` key with `crv` `P-256`; signature raw `r \|\| s` |
| `ES384` | JWS, ECDSA P-384 SHA-384 | Security Event Tokens | `crv` `P-384`; raw `r \|\| s` |
| `ES512` | JWS, ECDSA P-521 SHA-512 | Security Event Tokens | `crv` `P-521`; raw `r \|\| s` |
| `ES256K` | JWS, ECDSA secp256k1 SHA-256 (RFC 8812) | Security Event Tokens | `crv` `secp256k1`; raw `r \|\| s` |
| `EdDSA` | JWS, PureEdDSA (RFC 8037) | Security Event Tokens | `OKP` key; its `crv` decides: Ed25519, or Ed448 with an empty context |
| `Ed25519` | JWS, PureEdDSA on Ed25519 | Security Event Tokens | `OKP` key with `crv` `Ed25519` only |
| `ML-DSA-44` | JWS, ML-DSA (FIPS 204, RFC 9964) | Security Event Tokens | `AKP` key whose `alg` is `ML-DSA-44`; pure, empty context |
| `ML-DSA-65` | JWS, ML-DSA (FIPS 204, RFC 9964) | Security Event Tokens | `AKP`, `alg` `ML-DSA-65` |
| `ML-DSA-87` | JWS, ML-DSA (FIPS 204, RFC 9964) | Security Event Tokens | `AKP`, `alg` `ML-DSA-87` |
| `SLH-DSA-SHA2-128s` | JWS, SLH-DSA (FIPS 205) | Security Event Tokens | `AKP`, `alg` `SLH-DSA-SHA2-128s`; pure, empty context |
| `SLH-DSA-SHAKE-128s` | JWS, SLH-DSA (FIPS 205) | Security Event Tokens | `AKP`, `alg` `SLH-DSA-SHAKE-128s`; pure, empty context |
| `ML-DSA-44-ES256` | JWS, composite ML-DSA-44 + ECDSA P-256 | Security Event Tokens | -03 and -07; both halves must verify |
| `ML-DSA-65-ES256` | JWS, composite ML-DSA-65 + ECDSA P-256 | Security Event Tokens | -03 and -07; both halves must verify |
| `ML-DSA-65-ES384` | JWS, composite ML-DSA-65 + ECDSA P-384 | Security Event Tokens | -07; both halves must verify |
| `ML-DSA-87-ES384` | JWS, composite ML-DSA-87 + ECDSA P-384 | Security Event Tokens | -03 and -07; both halves must verify |
| `ML-DSA-44-Ed25519` | JWS, composite ML-DSA-44 + Ed25519 | Security Event Tokens | -03 and -07; both halves must verify |
| `ML-DSA-65-Ed25519` | JWS, composite ML-DSA-65 + Ed25519 | Security Event Tokens | -03 name; both halves must verify |
| `ML-DSA-87-Ed448` | JWS, composite ML-DSA-87 + Ed448 | Security Event Tokens | -03 name; SHAKE256 pre-hash of 64 octets; both halves must verify |
| `http://www.w3.org/2001/04/xmldsig-more#rsa-sha256` | XML Signature, RSA PKCS#1 v1.5 SHA-256 (RFC 9231) | the SAML 2.0 assertion in the WS-Federation token | RSA certificate of 2048 bits or more |
| `http://www.w3.org/2001/04/xmldsig-more#rsa-sha384` | XML Signature, RSA SHA-384 | the assertion | RSA, 2048 bits or more |
| `http://www.w3.org/2001/04/xmldsig-more#rsa-sha512` | XML Signature, RSA SHA-512 | the assertion | RSA, 2048 bits or more |
| `http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256` | XML Signature, ECDSA SHA-256 | the assertion | EC certificate, P-256, P-384 or P-521; SignatureValue raw `r \|\| s` (DER is also read). See the iya-sts#2692 note below |
| `http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha384` | XML Signature, ECDSA SHA-384 | the assertion | as `ecdsa-sha256` |
| `http://www.w3.org/2026/08/xmldsig-more#ml-dsa-44` | XML Signature, ML-DSA-44 | the assertion | certificate key id-ml-dsa-44 (`2.16.840.1.101.3.4.3.17`, RFC 9881); pure, empty context, over the canonical SignedInfo |
| `http://www.w3.org/2026/08/xmldsig-more#ml-dsa-65` | XML Signature, ML-DSA-65 | the assertion | id-ml-dsa-65 (`2.16.840.1.101.3.4.3.18`) |
| `http://www.w3.org/2026/08/xmldsig-more#ml-dsa-87` | XML Signature, ML-DSA-87 | the assertion | id-ml-dsa-87 (`2.16.840.1.101.3.4.3.19`) |
| `http://www.w3.org/2026/08/xmldsig-more#slh-dsa-sha2-128s` | XML Signature, SLH-DSA-SHA2-128s | the assertion | id-slh-dsa-sha2-128s (`2.16.840.1.101.3.4.3.20`, RFC 9909); pure, empty context |

- **Certificates.** The XML signature is verified against the identity provider's signing certificates, configured or read from its federation metadata; the KeyInfo certificate is never trusted on its own. The key types that verify are RSA of 2048 bits or more, EC on P-256, P-384 or P-521, ML-DSA-44/65/87 and SLH-DSA-SHA2-128s (the certificate's algorithm OID must be the method's, with no parameters). A certificate of any other type is read from metadata but verifies nothing. The DigestMethod is SHA-256, SHA-384 or SHA-512.
- **Composites.** draft-ietf-jose-pq-composite-sigs-07 and -03 encodings are both accepted: the ECDSA half reads the -07 form (`0x04 || x || y` key, DER signature) and the -03 form (`x || y`, raw `r || s`). Both the ML-DSA half (with the composite's Label as context) and the traditional half must verify. `ML-DSA-65-Ed25519` and `ML-DSA-87-Ed448` are -03 names that -07 dropped. `ML-DSA-44`, `ML-DSA-65` and `ML-DSA-87` are registered (RFC 9964), as are `ES256K` (RFC 8812) and `EdDSA` (RFC 8037); the `SLH-DSA-*` JWS names and the seven composite names are draft names. The post-quantum XML URIs come from an individual Internet-Draft, draft-eastlake-rfc9231bis-xmlsec-uris-11, and may change.
- **Keys.** A SET's key comes from the transmitter's JWKS, chosen by `kid`, and must fit the algorithm: `kty` (`RSA`, `EC`, `OKP`, `AKP`), the EC curve, the OKP `crv`, and an `AKP` key's `alg`; a key whose `use` is not `sig` or whose `alg` names another algorithm is skipped. RSA under 2048 bits is refused, in JWS and in XML.
- **Refused.** A SET with no `alg`, with `none`, with `HS256`/`HS384`/`HS512`, with an RFC 9864 name other than `Ed25519` (`Ed448`, `ESP256`, `ESP384`, `ESP512`), or with a `crit` header. In XML, any method not in the table, including every SHA-1 method, and an unsigned assertion.
- **Canonicalization.** A Reference that lists no canonicalization Transform is canonicalized with inclusive Canonical XML 1.0, as XML Signature 1.1 (section 4.4.3.2) requires; a listed exclusive or inclusive c14n Transform is used as given.
- **iya-sts ECDSA assertions (rcbj/iya-sts#2692).** Until that defect is fixed, an ECDSA-signed assertion from iya-sts fails its digest once it is nested in another element, because iya-sts lists only `enveloped-signature` and omits the exclusive-c14n Transform, so the assertion is canonicalized inclusively with the RSTR's namespaces. In WS-Federation the assertion is always nested in the RSTR, so an iya-sts realm that signs assertions with ECDSA does not sign in here; use an RSA or post-quantum signing key. This library follows XML Signature and does not work around it.
- **Runtime.** Java 17 or later (bytecode 17). RSA, ECDSA on the NIST curves and EdDSA run on the JDK. ES256K, ML-DSA, SLH-DSA, the composites and SHAKE256 run on Bouncy Castle's lightweight API (`org.bouncycastle:bcprov-jdk18on` 1.87, the MIT-style Bouncy Castle Licence), with no security provider registered: the JDK no longer has secp256k1, has ML-DSA only from JDK 24 and without the context string composites need, and has no SLH-DSA. Canonicalization is Apache Santuario (`org.apache.santuario:xmlsec` 4.0.4, Apache-2.0).
- **Interop.** `SignatureVectorsTest` and `XmlSignatureVectorsTest` run the vectors produced by iya-sts's own signer (`library/src/test/resources/sig-interop-vectors`, data only): every valid vector must verify and every altered one must be refused, and `everyListedAlgorithmHasAPassingVector` and `everyAcceptedSignatureMethodHasAPassingVector` fail if an allowed algorithm has no passing vector.

### Signed by the library

WS-Federation itself signs nothing here: the sign-in redirect (`wa=wsignin1.0`, `RelyingParty.login`) and sign-out are plain query strings, and the relying-party metadata `IdpMetadata.writeRp` writes is unsigned.

| What is signed | Algorithms offered | Default | Key types / sizes | How it is chosen (config option) |
|---|---|---|---|---|
| The self-signed relying-party certificate (`X509Material.createNamedKeyPair`, run by `Cli generate-keys`) | `sha256WithRSAEncryption` (`SHA256withRSA`, OID `1.2.840.113549.1.1.11`) | the only one | a new RSA key of 2048, 3072 or 4096 bits | `--bits`, default 3072; any other size is refused |
| TLS client authentication on the Shared Signals stream (mutual TLS) | the JDK TLS stack signs the handshake; the library does not | — | `ssf.clientKey` (PKCS#8 RSA or EC, PKCS#1 RSA, SEC 1 EC) or, without it, `privateKey` when it is RSA or EC (`Keys.loadPrivateKey`) | `ssf.clientCertificate` / `ssf.clientKey` |

- The embedded PEP (a `pep` section) signs its own RFC 7523 assertion and DPoP proofs in the optional `com.iyasec:iya-pep` package, not here: `ES256` for its P-256 key, `RS256` for an RSA key of 2048 bits or more, from `pep.assertionKey`. `EmbeddedPep` refuses a PEP key that is `privateKey`.

## Encryption algorithms

The library decrypts; it never encrypts. Decryption is `XmlEncryption.decryptElement` with the relying party's decryption key, `privateKey` (PKCS#8, PKCS#1 RSA or SEC 1 EC PEM), which must match `certificate` (`Config`): RSA of 2048 bits or more (a smaller key is refused; `generate-keys` makes 2048, 3072 or 4096 bits), EC on P-256/P-384/P-521, or ML-KEM-512/768/1024. iya-sts encrypts no WS-Federation token (OUTBOUND_SPEC.md section 7), so this is for identity providers that do; the shapes are the XML Encryption ones iya-sts sends a SAML SP (section 10), and its SAML vectors are the tests.

| Key management (in `xenc:EncryptedKey`) | `privateKey` | Notes |
|---|---|---|
| `http://www.w3.org/2009/xmlenc11#rsa-oaep` with DigestMethod `http://www.w3.org/2000/09/xmldsig#sha1`, `http://www.w3.org/2001/04/xmlenc#sha256`, `http://www.w3.org/2001/04/xmldsig-more#sha384` or `http://www.w3.org/2001/04/xmlenc#sha512` (SHA-1 when absent) and MGF `http://www.w3.org/2009/xmlenc11#mgf1sha1`/`mgf1sha256`/`mgf1sha384`/`mgf1sha512` (SHA-1 when absent), chosen independently; `OAEPparams` honoured | RSA | |
| `http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p` (MGF1 SHA-1; any DigestMethod above) | RSA | |
| `http://www.w3.org/2001/04/xmlenc#kw-aes128`/`kw-aes192`/`kw-aes256` with `xenc:AgreementMethod` `http://www.w3.org/2009/xmlenc11#ECDH-ES` and `http://www.w3.org/2009/xmlenc11#ConcatKDF` (SHA-256/384/512), the originator key a `dsig11:ECKeyValue` on the key's curve | EC | |
| `http://www.w3.org/2026/08/xmldsig-more#ml-kem-512`, `#ml-kem-768`, `#ml-kem-1024`, with `http://www.w3.org/2021/04/xmldsig-more#hkdf` (PRF `hmac-sha256`/`384`/`512`, no salt, Info `"<kem URI>\|<content cipher URI>"`, KeyLength the cipher's): the HKDF output is the content key | ML-KEM of that size | An ML-KEM `privateKey` cannot be a TLS client key: set `ssf.clientCertificate` and `ssf.clientKey` for the Shared Signals receiver |

| Content encryption (`xenc:EncryptedData`) | Accepted |
|---|---|
| `http://www.w3.org/2009/xmlenc11#aes128-gcm`, `#aes192-gcm`, `#aes256-gcm` (96-bit IV, 128-bit tag) | always |
| `http://www.w3.org/2001/04/xmlenc#aes128-cbc`, `#aes192-cbc`, `#aes256-cbc` | only with `allowCbcDecryption: true` (default `false`): CBC has no integrity of its own. Only the last padding octet is read, as XML Encryption section 5.2 defines |

- **Where:** `saml:EncryptedAssertion`, or a bare `xenc:EncryptedData`, as the RSTR's token; `saml:EncryptedID` in the assertion's Subject; `saml:EncryptedAttribute` (`TokenValidator`). The first `xenc:EncryptedKey` is used. `wantAssertionsEncrypted` (default `false`) refuses an unencrypted assertion; without `privateKey`, an encrypted token is refused.
- **One error.** Every failure of the cryptography itself (a wrong key, a GCM tag or AES key wrap that does not check, a CBC padding count out of range, a ciphertext of the wrong length) is the one `decryption` error `the encrypted content could not be decrypted` (`XmlEncryption.FAILED`). An unsupported algorithm or a key of the wrong type is named.
- **Refused:** RSA PKCS#1 v1.5 key transport (`xmlenc#rsa-1_5`), DH and other key agreements, AES key wrap without ECDH-ES, 3DES and any other content algorithm, AES-CBC without the opt-in, an ML-KEM HKDF with another KDF, PRF, Info or KeyLength.
- **HPKE:** XML Encryption has no HPKE, so no HPKE suite is left out.
- **Published encryption key.** `IdpMetadata.writeRp` (`Cli metadata`) puts `certificate` in a `KeyDescriptor use="encryption"` with an `EncryptionMethod` for exactly what is accepted with that key type (`IdpMetadata.encryptionMethods`): the AES-GCM ciphers, the AES-CBC ones only with `allowCbcDecryption`, then RSA-OAEP, ECDH-ES or the ML-KEM URI.
- **Tests:** `XmlEncryptionTest` decrypts every iya-sts vector in `library/src/test/resources/outbound-vectors/xmlenc` (ML-KEM-512/768/1024, RSA `rsa-oaep` and `rsa-oaep-mgf1p`, ECDH-ES P-256; data only), checks each fails with the one error under another key, and fails when an accepted method has no passing case; it also covers OAEP with mixed hashes, AES-192-GCM, CBC with the opt-in and arbitrary padding octets, ECDH-ES on P-384 and P-521, and the refusals. `DecryptionSettingsTest` covers the metadata and the key checks. `TestXmlEnc` and `TestKeys` are test-only.
- No JWE is sent or accepted. TLS is the JDK's (`javax.net.ssl`, `HttpClient`).

**Other cryptography:** the `wctx` id is 20 bytes from `java.security.SecureRandom` (`RelyingParty.login`); assertion ids are remembered per identity provider until they expire (`MemoryReplayCache`, no hashing); XML Signature digests SHA-256/384/512 as above; a SHA-1 subject key identifier in the generated certificate (`X509Material`, an identifier, not a signature).

## Errors

A caught exception is written to `java.lang.System.Logger` with its stack. The JDK sends that logger to `java.util.logging` unless the application installs a `System.LoggerFinder`. Where this library already threw `WsFedError`, it still throws `WsFedError`, and the caught exception is the cause.

A catch that recovers does not throw. It is still logged. A poll is retried, the next signing key is tried, an HTTP error body is read, sign-out still finishes after a revoke fails, and a Shared Signals handler that throws does not stop acknowledgement of that event. Passing a `WsFedError` through is not logged again: the foreign exception was logged where it was caught.

**Plain http.** Federation metadata from a URL and every Shared Signals transmitter call (configuration, JWKS, stream, poll) use https. A plain `http://` URL is refused before any connection unless its host is loopback (`127.0.0.0/8`, `::1`, `localhost`), because metadata carries the signing keys and Shared Signals carry SETs and the bearer token. Redirects are not followed. A URL with userinfo is never loopback, and a URL holding whitespace or a control character is refused. The `WsFedError` keeps the fetch's code (`metadata`, `ssf`) and its message names the scheme and host only. There is no opt-out. The relying party's own realm and reply URL may stay http: they are never fetched.

## Tests

```sh
docker build --target test .
```

The suite runs in a container. It includes a stub identity provider. It does not need a live iya-sts. Signatures are verified as [Signature algorithms](#signature-algorithms) describes.

`python3 scripts/live_iya_sts.py` is the live half. It starts a fresh iya-sts when `IYA_STS_URL` is unset (or from `IYA_STS_IMAGE`), copies the checkout to a scratch build context without `demo/generated`, builds the demo image, generates the key pair inside it, runs the install script with host `python3` (which writes `idpCa`'s chain), builds the image again so it carries that chain, checks the image's `demo/generated` holds only `idp-ca.pem`, and runs the demo with the key pair and IdP metadata mounted file by file, plus `ssf-client.key` and `ssf-client.crt` when the install script wrote them. `--pep` (or `LIVE_PEP=1`) also mounts `pep-key.pem`, runs central and then local (`WSFED_CONFIG=demo/wsfed.pep-local.json`), and puts `pep.central` and `pep.local` in the result. It needs an iya-sts image with #2026–#2028. The script then signs in, and requires a credential-change event and a session-revoked event on `GET /live-status`. The second event ends the local session. iya-sts main sets the WS-Federation assertion SessionIndex to the assertion id. The CAEP session-revoked subject names the sign-on session, so the index lookup finds nobody. The demo's event handler then ends the local sessions whose person (`nameidentifier`) or email is the event subject's user, and no other session: everybody else signed in stays signed in. The script does not bind port 3000, 8081 or 18481-18495 (defaults: `LIVE_STS_PORT=18553`, `LIVE_DEMO_PORT=18653`), passes secrets to docker as `-e NAME` only, logs each sign-in request by a fixed label rather than its URL, and does not run Java or Maven on the host. Key generation runs inside the demo image. The nightly workflow, cron `51 6 * * *` plus a manual run, runs the unit suite and this script. It does not run the two scripts below.

`python3 scripts/live_authzen.py` (or `python3 scripts/live_iya_sts.py --authzen`, or `LIVE_AUTHZEN=1`) is the live central-against-local AuthZEN check. It starts a fresh iya-sts, loads `library/src/test/resources/test_authzen.json` (catalogue, directory, ALFA), and runs `AuthzenTest.authzenLive` inside `maven:3.9-eclipse-temurin-26` on the host network. That test returns immediately unless `WSFED_AUTHZEN_LIVE` names the description file, so the unit image does not call iya-sts. `--compile` rewrites `library/src/test/resources/test_authzen_policies.json` with the compiler in `IYA_STS_IMAGE` and does not copy iya-sts into this tree. Ports default to 18553 and 18653. The containers are `iya-sts-live-wsfed-caep-java-authzen` and `wsfed-caep-java-authzen-maven`.

`python3 scripts/live_ui.py` (or `--ui`, or `LIVE_UI=1`) is the Playwright sign-in check. It provisions with `--pep local` and both test users, runs the demo, and drives Chromium in `mcr.microsoft.com/playwright/python:v1.49.0-noble` (`scripts/live_ui_browser.py`; `playwright==1.49.0` is installed in the container's `/tmp`). The allowed user gets 200, headings Allowed and Order 42, on `/attribute-protected` and `/orders/42`. The denied user gets 403, heading Not allowed and the words "The PEP denied it", on `/attribute-protected`, 200 on `GET /orders/42`, and 403 on `POST /orders/42`. Screenshots go to `LIVE_UI_OUT` or a new temporary directory, never the checkout.

## Demo with its embedded PEP

**Shared Signals identity.** With an `ssf` block and signals on, the install script lets the application manage its own stream (`oauthAllowedScope` `ssf.manage`, a member of `SSF_MANAGE`). It then has the realm issue the application a TLS client certificate (`POST /admin-api/applications/issue-tls-client-certificate`, `keyAlg` `ec-p256`). The key goes to `demo/generated/ssf-client.key` (mode 0600, decrypted with the host's `openssl`, never printed). The leaf and chain go to `demo/generated/ssf-client.crt`, and the script names both in `ssf.clientKey` and `ssf.clientCertificate`. A re-run keeps a certificate the application still holds. Earlier versions pinned the relying party's self-signed certificate (`tls/trust/add` and `applications/add-certificate`). Once the new certificate is in place, the script removes both by that certificate's SHA-256. A missing anchor, or a 403, does not stop the run. `.dockerignore` keeps the key and certificate out of the image. Compose mounts `demo/generated` read-only.

One command registers the demo and sets up its PEP:

```sh
ADMIN_API_CLIENT_SECRET=... python3 scripts/configure_iya_sts.py --idp https://localhost:8443 --pep central
```

A bare `--pep` is `local`. It needs an iya-sts with embedded-PEP support (iya-sts #2026–#2028) and the host's `openssl`. Beside the registration it creates the PEP's service account (`pep-wsfed-caep-java-demo`, or `--pep-name`) in `remote-peps`, makes its P-256 key in `demo/generated/pep-key.pem` (0600, never printed, never in the image), certifies it bound to the demo's application, adds the catalogue row `subject.acr` → `urn:example:acr`, gives the application its own enforced policy (read on an order needs an `acr`; read on `attribute-protected` needs the directory attribute `attr1=abc123`; anything else is denied; the realm root is never touched), and writes the `pep` section into `demo/wsfed.json` with `assertionKey` left as `file:generated/pep-key.pem`. Run it again with `--pep local` to switch modes: the account and key are kept, and so is the policy unless it is this script's own (`urn:example:wsfeddemo-orders`), which is brought up to date. The application display name is `wsfed-caep-java demo`. [docs/remote-pep.md](docs/remote-pep.md#the-demo) has the details.

**`GET /attribute-protected`** is decided on a directory attribute rather than a claim: the policy permits `read` on `attribute-protected` when the person's `attr1` is `abc123`, and the PEP asks iya-sts's PIP for it. Defining `attr1` uses a second token, `admin:read admin:security`; the script gives the test user `attr1=abc123` on every run, with or without `--pep`. The page is 401 when signed out, with the heading Sign in, 200 with the heading Allowed on a Permit, 403 with the heading Not allowed and the words "The PEP denied it" on a Deny, and 403 with the heading No decision when the PEP could not decide. `GET /orders/{id}` is `read` and a Permit uses the heading Order plus the id; any other method is `write`. The signed-in name is a `username` claim, else `upn`, else `name`, else `preferred_username`, else the NameID. The user menu holds Sign out and Sign in with another account (`/login?prompt=login`, which sends `wfresh=0`).

## Credentials

Every credential the library, the demo and its scripts use: what it is, where it lives, and how it is replaced. Paths are relative to `demo/`. No script prints a key, a password or a secret: only paths.

### The application's own credentials

These are the relying party's own credentials, for its WS-Federation registration and sign-in and for its Shared Signals stream.

| Credential | What it is | Made or issued by | Where it lives | Used for | How iya-sts learns of it | Rotation |
|---|---|---|---|---|---|---|
| WS-Federation key pair | An RSA key and a self-signed certificate. Named `CN=wsfed-caep-java demo RP, OU=<realm>` with the realm as a subjectAltName URI. | `com.iyasec.wsfed.Cli generate-keys`, run inside the demo image. The install script runs that when neither file exists. It does not run Java on the host. | `privateKey` → `generated/rp.key` and `certificate` → `generated/rp.crt`. | Decrypting encrypted assertions. It is also the receiver's TLS client identity when the configuration names no `ssf.clientCertificate`. | The registration is the realm and the reply URL. The install script writes `generated/rp-metadata.xml` and does not upload it. Earlier versions pinned this certificate for Shared Signals; the current one removes that. | Run `generate-keys` again inside the image, then the install script, then restart the demo. |
| Shared Signals client certificate | An EC P-256 key and a TLS client certificate (`clientAuth`, subjectAltName `urn:sts:application:<realm>`), with its chain. | iya-sts's realm tls-client Issuing CA, through `POST /admin-api/applications/issue-tls-client-certificate` (`keyAlg` `ec-p256`), called by the install script whenever signals are on. The one-time encrypted key is decrypted with the host's `openssl`. The password is passed as `WSFED_SSF_CLIENT_KEY_PASSWORD` and is never printed. | `ssf.clientKey` → `generated/ssf-client.key` (0600) and `ssf.clientCertificate` → `generated/ssf-client.crt` (leaf, then chain). | Mutual TLS on every call the receiver makes to `/ssf/*`. | iya-sts issued it, and the application's record lists it. | Revoke it, or delete the two files, then run the install script again and restart the demo. A re-run keeps a certificate the application still holds. |
| Fallback: the WS-Federation key pair at `/ssf/*` | The row above's key pair, presented when `ssf.clientCertificate` and `ssf.clientKey` are absent. | (as above) | (as above) | Mutual TLS at `/ssf/*`. | Only if an administrator trusts that self-signed certificate. The install script no longer sets this up. | (as above) |
| Test user's password | The password of `wsfed-caep-java-demo-user` (`--test-user`). | `WSFED_DEMO_USER_PASSWORD` when set; otherwise iya-sts generates one when the install script creates the user. | `generated/wsfed-caep-java-demo-user.password` (0600), written only when iya-sts generated it. Only the path is printed. | Signing in at iya-sts's sign-in page. | It is iya-sts's directory entry. | Set `WSFED_DEMO_USER_PASSWORD` and run the install script again, or change it on the console. |
| Session cookie key | 32 random bytes per demo process, used for HMAC. | The demo. | Memory only. | Signing the `sid` and `wsfed_pending` cookies. | It doesn't. | Every restart. |

The live script makes its own users and passwords for each run and keeps them in memory. They reach containers as `-e NAME`.

### The embedded PEP's credentials

The PEP is a separate client of iya-sts with an identity of its own; [docs/remote-pep.md](docs/remote-pep.md#credentials) has the details.

| Credential | What it is | Made or issued by | Where it lives | Used for | Rotation |
|---|---|---|---|---|---|
| The PEP's service account | `pep-wsfed-caep-java-demo` (`--pep-name`): a service account with no password (`credential: none`), owned by `admin-write`, and a member of `remote-peps`. | The install script (`--pep`), only when `GET /users?user=` says it doesn't exist. | iya-sts's directory; the `pep` section's `name`. | Being the PEP: the bound application, registration and audit name it. | Kept on every run. |
| The PEP's key | An EC P-256 key. | Made on the host with `openssl genpkey`. Only its certificate request (`CN=<name>`) is sent, to `POST /admin-api/xacml/issue-pep-credential` with `application` = the realm. | `pep.assertionKey` → `generated/pep-key.pem` (0600). It is never printed and never in the image. | Signing the PEP's assertion for its access tokens. | `--pep` keeps an existing key and only binds it again (`set-pep-application`). To replace it, delete the file and run `--pep` again. |

The library refuses a PEP key that is one of the application's own keys. `RelyingParty.create` refuses `pep.assertionKey` equal to `privateKey`, and `SignalsReceiver` refuses it equal to the receiver's TLS client key. Both compare JWK thumbprints.

### Install-time only

| Credential | What it is | Where it lives | Used for |
|---|---|---|---|
| The management client's secret | The secret of iya-sts's `sts-api-client`. | `ADMIN_API_CLIENT_SECRET` (or `STS_ADMIN_API_CLIENT_SECRET`) in the environment of `scripts/configure_iya_sts.py`. It is never written to a file or printed. | A `client_credentials` token with `admin:read admin:write` for every management call. A second token, `admin:read admin:security`, is minted only for the one call that defines the realm's custom attribute `attr1`. |

Neither the demo nor the library ever sees this secret.

### Trust material

All of it is public; none of it is a secret.

| What | Where | What it verifies |
|---|---|---|
| iya-sts's listener CA chain | `idpCa` → `generated/idp-ca.pem`, written by the install script on every run through `scripts/trust_chain.py` and copied into the demo image. | iya-sts's TLS certificate, for the metadata fetch, every Shared Signals call, and the PEP's calls (`tlsCa` defaults to `idpCa`). |
| The identity provider's metadata | `idpMetadata` → `generated/idp-metadata.xml`. | The XML signature on every security token. |
| The transmitter's JWKS | Fetched at run time from the transmitter's `jwks_uri`. | The signature on every Security Event Token. |
| The relying party's metadata | `generated/rp-metadata.xml`, written by the install script. | Nothing here; it is for an identity provider that wants this relying party's encryption certificate. |

### Development and product iya-sts

- **Realm-issued certificates work in both modes.** A certificate iya-sts issues chains to its Service Root. The main port trusts that Root while issued client certificates are trusted, so nothing has to be pinned in its client-certificate truststore.
- **Why not pin the RP's certificate.** That truststore is process-wide. A self-signed certificate added there is trusted for every realm and ties the Shared Signals identity to the WS-Federation key pair. The install script has the realm issue a certificate and removes the anchor earlier versions added.
- **Development checks fewer passwords.** iya-sts's development sign-in page checks no password: the username is the identity. Product checks the test user's password.
- **The PEP's credential is the same in both modes:** its certified key and the `remote-peps` membership.

## Layout

- `library/` the library, `com.iyasec:wsfed-caep`, nothing else in its jar
- `library/src/main/java/com/iyasec/wsfed` library; `.../ssf` poll receiver
- `library/src/test/java` JUnit 5; `library/src/test-fixtures` the stub identity provider and its keys, shared with the demo's tests
- `demo/` the demo module, never published: `demo/src/main/java/com/iyasec/wsfed/demo/Demo.java` JDK HTTP demo
- `scripts/configure_iya_sts.py` registration plan for iya-sts; writes `idpCa`
- `scripts/trust_chain.py` fetches and saves the iya-sts listener CA trust chain
- `Dockerfile`, `docker-compose.yml` (`network_mode: host`, `PORT=3000`)

## Demo

The signed-in home page has three tabs: **Identity**, **CAEP & RISC events** (**Request verification event**), and **Policy enforcement** (four panes: Decisions, Cached policy, The PEP, and Control plane). [docs/remote-pep.md](docs/remote-pep.md) describes them.

`PORT` defaults to 3000. A loopback realm and reply URL follow that port. Any other host stays as written. `PUBLIC_URL` or `--public-url` replaces the origin and keeps the path. The default `http://localhost:3000` is not an explicit public URL. `GET /healthz` returns `200` and the body `ok` even when generated keys are absent. `GET /login` redirects to the identity provider with `wa=wsignin1.0`, `wtrealm`, `wreply`, and `wctx`. The reply URL accepts the sign-in POST and `wsignoutcleanup1.0`. `POST /logout` signs out, including at the identity provider. `GET /live-status` is JSON: `signedIn`, `subject`, `receiver`, and `events` of `type` and `jti`. It records every accepted Shared Signals event and does not include tokens. A session-revoked event that names no indexed session ends this demo's one session, so `signedIn` is false.

Demo JSON uses `file:` paths under `demo/generated/`. Those keys are not in the tree. `"signals"` is omitted, so the receiver is on when a transmitter is configured.


## The iya-sts trust chain (`idpCa`)

`idpCa` (demo default `file:generated/idp-ca.pem`) is the iya-sts TLS listener CA trust chain. `scripts/configure_iya_sts.py` writes it on every run: the whole chain iya-sts publishes at `GET /tls/server-certificate` (leaf, TLS Issuing CA, Intermediate, Root), or the chain from the TLS handshake when that is missing (`scripts/trust_chain.py`). It prints the path, the anchor's subject and its SHA-256. The library makes every certificate in the file a PKIX trust anchor, so a reissued listener certificate from the same CA is trusted; a certificate that merely appears in the presented chain proves nothing, and the host name is checked against the leaf as usual.

The demo image build copies that file in (`COPY demo ./demo`; `.dockerignore` admits only `demo/generated/idp-ca.pem` from `demo/generated`), so a demo image built after the install script trusts that iya-sts with no mount and no fetch. Rebuild the image after running the install script against a different iya-sts. A build with no chain file (a fresh clone, CI) still succeeds. The relying party's key, certificate and the IdP metadata never enter the image: `docker-compose.yml` mounts `demo/generated` at run time.

```sh
PORT=40123 docker compose up --build
```
