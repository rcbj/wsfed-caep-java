---
title: The replay cache and the session index
---

<!--
SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
SPDX-License-Identifier: MIT
-->

# The replay cache and the session index

This library keeps two kinds of state between requests:

- **`MemoryReplayCache`**: the ids of the assertions it has accepted, so a bearer assertion is accepted once.
- **`ssf.SessionIndex`**: which local session belongs to which person, address and identity-provider session, so a Shared Signals event can end the right sessions.

It keeps no tokens, no refresh tokens and no login state of its own: the application holds its sessions. What is kept has not changed. How it is kept has, and none of it needs anything outside the JDK.

## What is on by default

Nothing below needs configuration, an external service or a dependency.

| Feature | Default |
|---|---|
| Sealed entries: every value is an AES-256-GCM envelope (JDK `AES/GCM/NoPadding`), with a fresh 12-byte random nonce per write | on, for the library's own memory stores |
| The key: 32 random bytes made when the cache or index is built, held only in that object's memory, never exported or printed | on |
| Hashed slots: every key in a store is `base64url(HMAC-SHA-256(indexKey, namespace ‖ id))`, never the assertion id, session id, person, address or identity-provider session itself | on |
| Lifetimes of index entries, checked when they are read | absolute 30 days; idle timeout off |
| Atomic inserts and updates (compare-and-set) | on, in the built-in store |
| Redaction in `toString()` and error messages | on |
| Wiping of plaintext and key bytes after use | on, where Java allows (below) |
| Revocation through the store on Shared Signals events | on when the application runs a `SignalsReceiver`; with no receiver nothing changes |

## Options

| Option | Default | What it does |
|---|---|---|
| `tokenCache.idleTimeoutSec` (JSON) | `0` (off) | The session index forgets an entry not used for this long. `0` is off. Opt-in. |
| `tokenCache.absoluteLifetimeSec` (JSON) | `2592000` | The session index forgets an entry this long after the sign-in. `0` is off. |
| `SessionIndex.Options.from(resolved)` | | The two lifetimes from the relying party's configuration. |
| `SessionIndex.Options.idleTimeoutMs`, `.absoluteLifetimeMs` | 0 (off), 30 days | The same in milliseconds, set in code. |
| `SessionIndex.Options.max`, `new SessionIndex(max)` | `100000` | The most sessions the default memory store holds; the oldest is forgotten past it, and taken out of its person, address and identity-provider-session lists at the same time. The same happens to a session the store finds expired when it is read or swept. Those lists hold at most three per live session, so a list is never evicted while a session it names is kept. |
| `SessionIndex.Options.store` | this process's memory | A `CacheStore` several processes share (opt-in). |
| `SessionIndex.Options.keys` | a random key | A `CacheKeyProvider` for that shared store (opt-in). |
| `new MemoryReplayCache(max)` | `10000` | The most live assertions; another is refused with a `replay` error. |
| `new MemoryReplayCache(store, keys)` | | The replay cache in a shared store, with its key provider (opt-in). |
| `SignalsReceiver.Options.endOn` | `Events.DEFAULT_ENDING_EVENTS` | The events that end sessions. |

The lifetimes are checked at the read. No timer runs. An expired entry is deleted and reported as no session. `SessionIndex.contains(localId)` (and `SignalsReceiver.isTracked`) marks the entry used, writing `lastUsedAt` back at most once a minute by compare-and-set. It answers false when the session was ended by an event, has passed its assertion's `SessionNotOnOrAfter`, is older than the absolute lifetime, or (when the idle timeout is on) has been idle too long.

**The idle timeout is off by default.** The index exists so a revocation event can find a session, and many applications never ask the index about a session between sign-in and sign-out. With an idle timeout on, such a session would be forgotten after the timeout and a later event would find nothing to end. Turn it on (`tokenCache.idleTimeoutSec`, or `SessionIndex.Options.idleTimeoutMs`) only if the application calls `contains` / `isTracked` on each request.

The replay cache keeps each assertion id until the assertion expires (its `NotOnOrAfter` or confirmation end, plus the clock skew). It applies no idle timeout or absolute lifetime: forgetting a live assertion early would accept it a second time.

## A store several processes share (opt-in)

`CacheStore` is four methods over strings: `get`, `put(slot, value, expiresAtMs)`, `remove` and `compareAndSet(slot, expected, next, expiresAtMs)`. `expected == null` means the slot must be empty; `next == null` means remove it. `expiresAtMs` is when the store may forget the entry (`0` for never), which a store such as Redis can use as a time-to-live. The library depends on no store's SDK. The application writes the adapter.

**Implement `compareAndSet` with the store's own conditional write** (Redis `WATCH`/`MULTI` or `SET NX`, SQL `UPDATE ... WHERE value = ?`). The interface's default is a get, a compare and a put under the adapter object's lock. It is atomic inside one process and **not across processes**: with the default, two processes can accept the same assertion at the same moment.

Give every process the same `CacheKeyProvider`:

```java
CacheKeyProvider keys = CacheKeyProvider.of(Map.of("2026-12", sealKey), "2026-12", indexKey); // 32 bytes each
MemoryReplayCache replay = new MemoryReplayCache(redisStore, keys);
SessionIndex.Options options = SessionIndex.Options.from(rp.config);
options.store = redisStore;
options.keys = keys;
SessionIndex index = new SessionIndex(options);
```

Or implement `CacheKeyProvider` over a KMS: `current()` returns the key new entries are sealed with, `byId(kid)` the key an envelope names, and `indexKey()` the HMAC key for slots. Rotation: write with the new key and keep answering `byId` for the old one until its entries have expired. **Never change `indexKey()`.** It decides every slot, and changing it loses every entry.

With an application store and **no** provider, entries stay plaintext as before, keys are SHA-256 slots, and the library logs one warning per cache or index naming the option to set (`new MemoryReplayCache(store, keys)`, `SessionIndex.Options.keys`). With a provider, an entry is read one of three ways:

| What is found | Session index | Replay cache |
|---|---|---|
| The envelope opens | used | used |
| Its `kid` is one the provider does not hold (a rolling rotation, where another process already has the new key) | kept, never deleted. `contains` answers true. A list that cannot be read is left unchanged, and a sign-in that would have to join it (`SessionIndex.add`, `SignalsReceiver.track`) is refused with a `WsFedError` of code `cache`. Its entry and any lists already written are rolled back, so the sign-in can simply be retried, on this process once it has the key or on another.

A sign-in writes the session's entry first and then joins its lists. A revocation for the same person, processed in the short window between the two, may not find that sign-in. The next revocation for the person, or the session's lifetime, covers it. A session named by a readable list is reported to the receiver, so a revocation still ends it. | counts as already recorded, so the assertion is refused |
| Bad: malformed, a plaintext entry from before, or a tag that fails under a key the provider holds (a changed byte, another slot or store) | counts as no entry and is deleted | counts as already recorded until the store forgets it (the assertion's expiry) |

An exception from the provider's `byId` (a KMS that cannot answer) propagates. Nothing is deleted, and the request or event fails rather than proceeding without the entry.

## The envelope

```json
{"v":1,"kid":"…","nonce":"<base64url 12 bytes>","ct":"<base64url ciphertext and 16-byte tag>"}
```

The additional authenticated data is the four-byte big-endian length and UTF-8 bytes of each of `iya-token-cache/v1`, the namespace (`wsfed-replay`, `wsfed-session`, `wsfed-session/person`, `wsfed-session/email`, `wsfed-session/idp-session`), the slot and the kid. An envelope copied to another slot or store does not open. A session entry holds the local id, person, address, identity-provider session, `expiresAt`, `createdAt` and `lastUsedAt`. A list entry holds the local ids of one person, one address or one identity-provider session.

## Revocation on Shared Signals

When the application runs a `SignalsReceiver`, an event removes the sessions it names from the index, through the store. Every process sharing the store then answers `contains` false for them, after `onEndSessions` has ended them. If that callback throws, the index entry is kept as before.

| Event | Sessions it ends by default |
|---|---|
| CAEP `session-revoked` | the identity-provider session the subject names; with none named, every session of the person or address |
| RISC `sessions-revoked`, `account-disabled`, `account-purged`, `credential-compromise` | every session of the person or address |
| CAEP `credential-change`, `token-claims-change`, RISC `identifier-changed` | none: the event is reported with the sessions it names. Add them to `endOn` to end those sessions. |

The default requested and ending events are as before, so an existing stream is not changed on upgrade. A WS-Federation session holds no token that could be refreshed, and ending it on every password change would sign out people who expect to stay signed in. To end sessions on these events, name them in `endOn`. When `eventsRequested` is left at its default, an event named in `endOn` is also requested:

```java
List<String> endOn = new ArrayList<>(Events.DEFAULT_ENDING_EVENTS);
endOn.add(Events.EVENT.get("credential_change"));
endOn.add(Events.EVENT.get("token_claims_change"));
endOn.add(Events.EVENT.get("identifier_changed")); // the sessions tracked under the old identifier
options.endOn = endOn;
```

## Upgrading

The slots are new, so an index or replay cache in a persistent store starts empty after the upgrade. A person signed in before it is not in the index until they sign in again. The memory stores start empty on every restart anyway.

`SessionIndex` no longer holds one lock around every method. Each change is a compare-and-set, so the index works over a store several processes share. `contains`, `take`, `remove`, `byPerson`, `byEmail` and `byIdpSession` keep their signatures.

## What Java cannot wipe, and dumps

Plaintext bytes and the random key bytes are overwritten with `Arrays.fill` after use. A `String` cannot be wiped: the assertion id, the local session id, the person and the address arrive as strings and stay in the heap until it is collected. A `SecretKeySpec` copies its key and cannot be cleared reliably either.

The library does not change its host process. To keep keys and session data out of core dumps, the operator runs the JVM with `ulimit -c 0` (or a systemd `LimitCORE=0`) and `-XX:-CreateCoredumpOnCrash`, and keeps heap dumps (`-XX:+HeapDumpOnOutOfMemoryError`, `jcmd GC.heap_dump`) off or in a protected place.

## Redaction

`toString()` of `WsFedLogin`, `RelyingParty.LoginRequest`, `SessionIndex.Session`, `SignalsReceiver.SignalEvent`, `Resolved`, `CacheKeyProvider`, `CacheKeyProvider.CacheKey`, `MemoryReplayCache`, `SessionIndex`, `SessionIndex.Options` and `MemoryCacheStore` prints `<redacted>` for names, attribute values, session ids, assertion ids, request ids, relay state, private keys and cache keys. The replay error no longer names the assertion id. A reply that answers no outstanding sign-in no longer names the request id.
