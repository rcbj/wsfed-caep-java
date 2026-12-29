---
title: Signature and encryption algorithms
---

# Signature and encryption algorithms

## Signature algorithms

### Verified

This library verifies every signature iya-sts can put on what it receives: the JWS on each Security Event Token (`ssf.Jws.verify`, which `SignalsReceiver` runs on every polled SET) and the XML Signature on the SAML 2.0 assertion inside the WS-Federation token (`XmlSignature.verify`, which `TokenValidator` runs; the RSTR itself carries no signature). The algorithm is taken from the library's own list and must fit the key, never from the token alone. `JwsAlgorithms.ASYMMETRIC` is the JWS list and `XmlSignature.SIGNATURES` the XML list.

| Algorithm | Provider | Kind | Verified on | Notes |
|---|---|---|---|---|
| `RS256` | standard | JWS, RSASSA-PKCS1-v1_5 SHA-256 | Security Event Tokens | `RSA` key of 2048 bits or more |
| `RS384` | standard | JWS, RSASSA-PKCS1-v1_5 SHA-384 | Security Event Tokens | `RSA` key of 2048 bits or more |
| `RS512` | standard | JWS, RSASSA-PKCS1-v1_5 SHA-512 | Security Event Tokens | `RSA` key of 2048 bits or more |
| `PS256` | standard | JWS, RSASSA-PSS SHA-256 | Security Event Tokens | MGF1 with the same hash, salt = hash length; 2048 bits or more |
| `PS384` | standard | JWS, RSASSA-PSS SHA-384 | Security Event Tokens | as `PS256` |
| `PS512` | standard | JWS, RSASSA-PSS SHA-512 | Security Event Tokens | as `PS256` |
| `ES256` | standard | JWS, ECDSA P-256 SHA-256 | Security Event Tokens | `EC` key with `crv` `P-256`; signature raw `r \|\| s` |
| `ES384` | standard | JWS, ECDSA P-384 SHA-384 | Security Event Tokens | `crv` `P-384`; raw `r \|\| s` |
| `ES512` | standard | JWS, ECDSA P-521 SHA-512 | Security Event Tokens | `crv` `P-521`; raw `r \|\| s` |
| `ES256K` | standard | JWS, ECDSA secp256k1 SHA-256 (RFC 8812) | Security Event Tokens | `crv` `secp256k1`; raw `r \|\| s` |
| `EdDSA` | iya | JWS, PureEdDSA (RFC 8037) | Security Event Tokens | `OKP` key; its `crv` decides: Ed25519, or Ed448 with an empty context |
| `Ed25519` | iya | JWS, PureEdDSA on Ed25519 | Security Event Tokens | `OKP` key with `crv` `Ed25519` only |
| `ML-DSA-44` | iya | JWS, ML-DSA (FIPS 204, RFC 9964) | Security Event Tokens | `AKP` key whose `alg` is `ML-DSA-44`; pure, empty context |
| `ML-DSA-65` | iya | JWS, ML-DSA (FIPS 204, RFC 9964) | Security Event Tokens | `AKP`, `alg` `ML-DSA-65` |
| `ML-DSA-87` | iya | JWS, ML-DSA (FIPS 204, RFC 9964) | Security Event Tokens | `AKP`, `alg` `ML-DSA-87` |
| `SLH-DSA-SHA2-128s` | iya | JWS, SLH-DSA (FIPS 205) | Security Event Tokens | `AKP`, `alg` `SLH-DSA-SHA2-128s`; pure, empty context |
| `SLH-DSA-SHAKE-128s` | iya | JWS, SLH-DSA (FIPS 205) | Security Event Tokens | `AKP`, `alg` `SLH-DSA-SHAKE-128s`; pure, empty context |
| `ML-DSA-44-ES256` | iya | JWS, composite ML-DSA-44 + ECDSA P-256 | Security Event Tokens | -03 and -07; both halves must verify |
| `ML-DSA-65-ES256` | iya | JWS, composite ML-DSA-65 + ECDSA P-256 | Security Event Tokens | -03 and -07; both halves must verify |
| `ML-DSA-65-ES384` | iya | JWS, composite ML-DSA-65 + ECDSA P-384 | Security Event Tokens | -07; both halves must verify |
| `ML-DSA-87-ES384` | iya | JWS, composite ML-DSA-87 + ECDSA P-384 | Security Event Tokens | -03 and -07; both halves must verify |
| `ML-DSA-44-Ed25519` | iya | JWS, composite ML-DSA-44 + Ed25519 | Security Event Tokens | -03 and -07; both halves must verify |
| `ML-DSA-65-Ed25519` | iya | JWS, composite ML-DSA-65 + Ed25519 | Security Event Tokens | -03 name; both halves must verify |
| `ML-DSA-87-Ed448` | iya | JWS, composite ML-DSA-87 + Ed448 | Security Event Tokens | -03 name; SHAKE256 pre-hash of 64 octets; both halves must verify |
| `http://www.w3.org/2001/04/xmldsig-more#rsa-sha256` | standard | XML Signature, RSA PKCS#1 v1.5 SHA-256 (RFC 9231) | the SAML 2.0 assertion in the WS-Federation token | RSA certificate of 2048 bits or more |
| `http://www.w3.org/2001/04/xmldsig-more#rsa-sha384` | standard | XML Signature, RSA SHA-384 | the assertion | RSA, 2048 bits or more |
| `http://www.w3.org/2001/04/xmldsig-more#rsa-sha512` | standard | XML Signature, RSA SHA-512 | the assertion | RSA, 2048 bits or more |
| `http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256` | standard | XML Signature, ECDSA SHA-256 | the assertion | EC certificate, P-256, P-384 or P-521; SignatureValue raw `r \|\| s` (DER is also read). See the iya-sts#2692 note below |
| `http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha384` | standard | XML Signature, ECDSA SHA-384 | the assertion | as `ecdsa-sha256` |
| `http://www.w3.org/2026/08/xmldsig-more#ml-dsa-44` | iya | XML Signature, ML-DSA-44 | the assertion | certificate key id-ml-dsa-44 (`2.16.840.1.101.3.4.3.17`, RFC 9881); pure, empty context, over the canonical SignedInfo |
| `http://www.w3.org/2026/08/xmldsig-more#ml-dsa-65` | iya | XML Signature, ML-DSA-65 | the assertion | id-ml-dsa-65 (`2.16.840.1.101.3.4.3.18`) |
| `http://www.w3.org/2026/08/xmldsig-more#ml-dsa-87` | iya | XML Signature, ML-DSA-87 | the assertion | id-ml-dsa-87 (`2.16.840.1.101.3.4.3.19`) |
| `http://www.w3.org/2026/08/xmldsig-more#slh-dsa-sha2-128s` | iya | XML Signature, SLH-DSA-SHA2-128s | the assertion | id-slh-dsa-sha2-128s (`2.16.840.1.101.3.4.3.20`, RFC 9909); pure, empty context |

- **Certificates.** The XML signature is verified against the identity provider's signing certificates, configured or read from its federation metadata; the KeyInfo certificate is never trusted on its own. The key types that verify are RSA of 2048 bits or more, EC on P-256, P-384 or P-521, ML-DSA-44/65/87 and SLH-DSA-SHA2-128s (the certificate's algorithm OID must be the method's, with no parameters). A certificate of any other type is read from metadata but verifies nothing. The DigestMethod is SHA-256, SHA-384 or SHA-512.
- **Composites.** draft-ietf-jose-pq-composite-sigs-07 and -03 encodings are both accepted: the ECDSA half reads the -07 form (`0x04 || x || y` key, DER signature) and the -03 form (`x || y`, raw `r || s`). Both the ML-DSA half (with the composite's Label as context) and the traditional half must verify. `ML-DSA-65-Ed25519` and `ML-DSA-87-Ed448` are -03 names that -07 dropped. `ML-DSA-44`, `ML-DSA-65` and `ML-DSA-87` are registered (RFC 9964), as are `ES256K` (RFC 8812) and `EdDSA` (RFC 8037); the `SLH-DSA-*` JWS names and the seven composite names are draft names. The post-quantum XML URIs come from an individual Internet-Draft, draft-eastlake-rfc9231bis-xmlsec-uris-11, and may change.
- **Keys.** A SET's key comes from the transmitter's JWKS, chosen by `kid`, and must fit the algorithm: `kty` (`RSA`, `EC`, `OKP`, `AKP`), the EC curve, the OKP `crv`, and an `AKP` key's `alg`; a key whose `use` is not `sig` or whose `alg` names another algorithm is skipped. RSA under 2048 bits is refused, in JWS and in XML. Every base64url segment and JWK member is decoded strictly (`crypto.Base64Url`): no padding, and the unused bits of the last character must be zero, so each value has one encoding.
- **Refused.** A SET with no `alg`, with `none`, with `HS256`/`HS384`/`HS512`, with an RFC 9864 name other than `Ed25519` (`Ed448`, `ESP256`, `ESP384`, `ESP512`), or with a `crit` header. In XML, any method not in the table, including every SHA-1 method, and an unsigned assertion.
- **Canonicalization.** A Reference that lists no canonicalization Transform is canonicalized with inclusive Canonical XML 1.0, as XML Signature 1.1 (section 4.4.3.2) requires; a listed exclusive or inclusive c14n Transform is used as given. A same-document Reference (`#ID`) selects the element without comments, as XML Signature section 4.4.3.3 says, so a `#WithComments` Transform on it still digests no comments. The element the Reference names must be the only one in the document carrying that `ID`.
- **iya-sts ECDSA assertions (rcbj/iya-sts#2692).** Until that defect is fixed, an ECDSA-signed assertion from iya-sts fails its digest once it is nested in another element, because iya-sts lists only `enveloped-signature` and omits the exclusive-c14n Transform, so the assertion is canonicalized inclusively with the RSTR's namespaces. In WS-Federation the assertion is always nested in the RSTR, so an iya-sts realm that signs assertions with ECDSA does not sign in here; use an RSA or post-quantum signing key. This library follows XML Signature and does not work around it.
- **Providers.** The Provider column is `crypto.AlgorithmTable`, the one place a provider is chosen. `standard` is a maintained library: Nimbus JOSE+JWT (`com.nimbusds:nimbus-jose-jwt` 10.11.1, Apache-2.0) parses every SET and verifies RS*, PS*, ES256/384/512 and ES256K; Apache Santuario (`org.apache.santuario:xmlsec` 4.0.4, Apache-2.0) verifies every XML Signature with secure validation on, and does RSA-OAEP key transport and every content cipher. `iya` is this library's own code, reached through the standard library's extension point: a `JWSVerifier` Nimbus's `DefaultJWTProcessor` calls (so Nimbus still parses the token and applies `crit`), and SignatureMethods registered once into Santuario's `SignatureAlgorithm` (so Santuario still canonicalizes, dereferences and digests). ML-KEM and ECDH-ES recover the content key themselves and Santuario decrypts the content. The policy on this page (the lists, the key checks, the refusals, the one decryption error) is applied above both, unchanged, and each provider applies its part again itself: the method must be a row of the table for that provider and the one the element names, the key must fit it, a signature's one Reference must be to the element's own unique ID, a key must be the content cipher's length, and AES-CBC is decrypted only when the caller allows it.
- **Santuario's SignatureMethod table is process-wide.** Registering the four post-quantum URIs registers them for every user of Santuario in the JVM, so the registered classes refuse to initialise for verification outside this library's own check (a thread-local flag set around it), and they never sign. At each use the library checks that Santuario holds its own class for the method, and refuses that method otherwise; the other methods are unaffected. A future Santuario release that registers these URIs itself therefore makes the post-quantum XML signatures fail closed until this library is updated to use that release's implementation (moving the rows to `standard`).
- **Why `iya`.** No released standard library supports these yet: ML-DSA JWS (and AKP keys) arrive in Nimbus 11.0, which is unreleased; SLH-DSA and the composites are draft names no release has; Nimbus 10.x verifies `EdDSA` and `Ed25519` only through Google Tink, which this library does not add, so they run on the JDK's EdDSA; ML-DSA XML signatures are on Santuario's unreleased main, and SLH-DSA XML and ML-KEM with HKDF are in no release. Santuario 4.0.4 has ECDH-ES, but its ConcatKDF refuses the empty bit string iya-sts sends (`PartyUInfo="00"`), so the ECDH-ES vectors fail on it and it stays `iya` with its AES key wrap. `AlgorithmTableTest` prints each `iya` row with the release expected to add it: moving one is a one-row change once that release passes the row's vectors.
- **Runtime.** Java 17 or later (bytecode 17). ES256K's key and signature come from a Bouncy Castle provider instance handed to Nimbus (the JDK no longer has secp256k1); it is never added to `java.security.Security`. ML-DSA, SLH-DSA, the composites, SHAKE256 and ML-KEM run on Bouncy Castle's lightweight API (`org.bouncycastle:bcprov-jdk18on` 1.87, the MIT-style Bouncy Castle Licence): the JDK has ML-DSA only from JDK 24 and without the context string composites need, and has no SLH-DSA. EdDSA and Ed448 run on the JDK.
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

| Key management (in `xenc:EncryptedKey`) | Provider | `privateKey` | Notes |
|---|---|---|---|
| `http://www.w3.org/2009/xmlenc11#rsa-oaep` with DigestMethod `http://www.w3.org/2000/09/xmldsig#sha1`, `http://www.w3.org/2001/04/xmlenc#sha256`, `http://www.w3.org/2001/04/xmldsig-more#sha384` or `http://www.w3.org/2001/04/xmlenc#sha512` (SHA-1 when absent) and MGF `http://www.w3.org/2009/xmlenc11#mgf1sha1`/`mgf1sha256`/`mgf1sha384`/`mgf1sha512` (SHA-1 when absent), chosen independently; `OAEPparams` honoured | standard | RSA | |
| `http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p` (MGF1 SHA-1; any DigestMethod above) | standard | RSA | |
| `http://www.w3.org/2001/04/xmlenc#kw-aes128`/`kw-aes192`/`kw-aes256` with `xenc:AgreementMethod` `http://www.w3.org/2009/xmlenc11#ECDH-ES` and `http://www.w3.org/2009/xmlenc11#ConcatKDF` (SHA-256/384/512), the originator key a `dsig11:ECKeyValue` on the key's curve | iya | EC | |
| `http://www.w3.org/2026/08/xmldsig-more#ml-kem-512`, `#ml-kem-768`, `#ml-kem-1024`, with `http://www.w3.org/2021/04/xmldsig-more#hkdf` (PRF `hmac-sha256`/`384`/`512`, no salt, Info `"<kem URI>\|<content cipher URI>"`, KeyLength the cipher's): the HKDF output is the content key | iya | ML-KEM of that size | An ML-KEM `privateKey` cannot be a TLS client key: set `ssf.clientCertificate` and `ssf.clientKey` for the Shared Signals receiver |

| Content encryption (`xenc:EncryptedData`) | Provider | Accepted |
|---|---|---|
| `http://www.w3.org/2009/xmlenc11#aes128-gcm`, `#aes192-gcm`, `#aes256-gcm` (96-bit IV, 128-bit tag) | standard | always |
| `http://www.w3.org/2001/04/xmlenc#aes128-cbc`, `#aes192-cbc`, `#aes256-cbc` | standard | only with `allowCbcDecryption: true` (default `false`): CBC has no integrity of its own. Only the last padding octet is read, as XML Encryption section 5.2 defines |

- **Where:** `saml:EncryptedAssertion`, or a bare `xenc:EncryptedData`, as the RSTR's token; `saml:EncryptedID` in the assertion's Subject; `saml:EncryptedAttribute` (`TokenValidator`). The first `xenc:EncryptedKey` is used. `wantAssertionsEncrypted` (default `false`) refuses an unencrypted assertion; without `privateKey`, an encrypted token is refused.
- **One error.** Every failure of the cryptography itself (a wrong key, a GCM tag or AES key wrap that does not check, a CBC padding count out of range, a ciphertext of the wrong length) is the one `decryption` error `the encrypted content could not be decrypted` (`XmlEncryption.FAILED`). An unsupported algorithm or a key of the wrong type is named.
- **Refused:** RSA PKCS#1 v1.5 key transport (`xmlenc#rsa-1_5`), DH and other key agreements, AES key wrap without ECDH-ES, 3DES and any other content algorithm, AES-CBC without the opt-in, an ML-KEM HKDF with another KDF, PRF, Info or KeyLength.
- **HPKE:** XML Encryption has no HPKE, so no HPKE suite is left out.
- **Published encryption key.** `IdpMetadata.writeRp` (`Cli metadata`) puts `certificate` in a `KeyDescriptor use="encryption"` with an `EncryptionMethod` for exactly what is accepted with that key type (`IdpMetadata.encryptionMethods`): the AES-GCM ciphers, the AES-CBC ones only with `allowCbcDecryption`, then RSA-OAEP, ECDH-ES or the ML-KEM URI.
- **Tests:** `XmlEncryptionTest` decrypts every iya-sts vector in `library/src/test/resources/outbound-vectors/xmlenc` (ML-KEM-512/768/1024, RSA `rsa-oaep` and `rsa-oaep-mgf1p`, ECDH-ES P-256; data only), checks each fails with the one error under another key, and fails when an accepted method has no passing case; it also covers OAEP with mixed hashes, AES-192-GCM, CBC with the opt-in and arbitrary padding octets, ECDH-ES on P-384 and P-521, and the refusals. `DecryptionSettingsTest` covers the metadata and the key checks. `TestXmlEnc` and `TestKeys` are test-only.
- **Tests:** `CryptoProvidersTest` verifies and decrypts with `standard` and `iya` algorithms from twelve threads started together, and covers RSA PKCS#1 v1.5 refused by name, a CipherReference never dereferenced, a second element with the signed ID, a SET really signed with a 1024-bit RSA key (`local-vectors/jws-rs256-rsa-1024.json`), and strict base64url in every vector's signature segment and JWK members. `XmlProviderPolicyTest` calls the XML providers directly: the method, key and ID rules, decoy EncryptionMethod and CipherData elements inside EncryptedData and EncryptedKey (each one Santuario alone decrypts, shown first), RSA-OAEP's DigestMethod and MGF lists, ECDH-ES's curve, digest and bit-string rules, the registered methods refusing outside this library, and a URI registered to another class refused at its use. `JsonDepthTest`: JSON nesting depth is limited to 64, in a SET's header and in a transmitter's answer.
- No JWE is sent or accepted. TLS is the JDK's (`javax.net.ssl`, `HttpClient`).

**Other cryptography:** the `wctx` id is 20 bytes from `java.security.SecureRandom` (`RelyingParty.login`); assertion ids are remembered per identity provider until they expire (`MemoryReplayCache`, no hashing); XML Signature digests SHA-256/384/512 as above; a SHA-1 subject key identifier in the generated certificate (`X509Material`, an identifier, not a signature).
