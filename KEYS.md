# Official Modules Trust Anchors (Public Keys & TLS SPKI Pins)

This document publishes the **public** cryptographic trust anchors used by Kirika / Shirabe to authenticate the Official Modules repository at `https://shirabe.de/official-modules/index.toml`.

> **Activation notice:** The built-in Official Modules repository slot activates starting in **Kirika / Shirabe `0.3.3`** (`min-core = "0.3.3"`). Earlier versions do not ship this slot or execute `flow_behavior` Charms from modules.
>
> **Security notice:** Only public keys and public TLS SPKI hashes appear in this repository. Private signing keys are stored exclusively inside the isolated offline `kirika-sign` environment (`PrivateNetwork=yes`) and are never present on GitHub, in CI runners, or on public edge servers.

---

## 1. Ed25519 Minisign Public Keys (`ED` Prehashed)

All catalog files (`index.toml`) and prebuilt artifacts (`<module_id>.zip`, `module.toml`) published under `https://shirabe.de/official-modules/` are signed using **prehashed Ed25519 minisign (`ED`, BLAKE2b-512)**.

Official Modules signing keys are strictly disjoint from Watchtower intelligence keys, Notices signing keys, and operator approval keys.

| Role | Key ID (Hex) | Public Key (Minisign Base64) |
| --- | --- | --- |
| **Primary** | `A44D3ECB182BDA4B` | `RWRL2isYyz5NpDdcXc5lPki5Ak/ohWs9S1Nh/7gky1Zr71qeJeCKt8DQ` |
| **Standby** | `BC91A10F79EEAEEB` | `RWTrru55D6GRvCjVc8+G0uNxpUAAb0BPEbpO7WGThAGguAVqn1lJnMPb` |

### Standard `.pub` Representations

**Primary (`A44D3ECB182BDA4B`):**

```text
untrusted comment: Shirabe Official Modules primary signing key (A44D3ECB182BDA4B)
RWRL2isYyz5NpDdcXc5lPki5Ak/ohWs9S1Nh/7gky1Zr71qeJeCKt8DQ
```

**Standby (`BC91A10F79EEAEEB`):**

```text
untrusted comment: Shirabe Official Modules standby signing key (BC91A10F79EEAEEB)
RWTrru55D6GRvCjVc8+G0uNxpUAAb0BPEbpO7WGThAGguAVqn1lJnMPb
```

### Verifying Signatures Manually

Using [`minisign`](https://jedisct1.github.io/minisign/) (or Kirika `sign-cli`):

```bash
# Verify catalog index
minisign -Vm index.toml \
  -P RWRL2isYyz5NpDdcXc5lPki5Ak/ohWs9S1Nh/7gky1Zr71qeJeCKt8DQ

# Verify a downloaded module bundle
minisign -Vm browser-p2p-guard.zip \
  -P RWRL2isYyz5NpDdcXc5lPki5Ak/ohWs9S1Nh/7gky1Zr71qeJeCKt8DQ
```

Kirika enforces **signature-first verification**: the detached `.minisig` signature is cryptographically verified over raw bytes *before* UTF-8 decoding, TOML parsing, or ZIP extraction.

---

## 2. TLS SPKI SHA-256 Pins for `shirabe.de`

Kirika pins the HTTPS connection to `https://shirabe.de/official-modules/` using RFC 7469 Subject Public Key Info (SPKI) SHA-256 digests under **`SpkiPinMatchMode::IssuerChainSpki`** (at least one pinned SPKI digest must match a certificate in the validated TLS certificate chain).

| Pin Role | RFC 7469 SPKI SHA-256 Pin |
| --- | --- |
| **Current leaf (`shirabe.de`)** | `sha256/qWKozo+7UrBjrrBsTHTtYGxVD83ir2sCeG10gUVso0I=` |
| **Offline backup leaf (`shirabe.de`)** | `sha256/n4zPbMZxpLp+Sg9ABcUdyKt0rp/PirHlEWJAG0VfFHs=` |
| **ISRG Root YR** | `sha256/fk6IOKit1ild5647BH06ujSIq5XbCgqlbYl6ANhhi88=` |
| **ISRG Root YE** | `sha256/sCkq5UWXjg+7mKu9lMhhYF5bGLsy7VI/UNW3tccdR7w=` |

### Computing an SPKI Pin from a Live Certificate

```bash
openssl s_client -servername shirabe.de -connect shirabe.de:443 -showcerts </dev/null 2>/dev/null \
  | openssl x509 -pubkey -noout \
  | openssl pkey -pubin -outform der \
  | openssl dgst -sha256 -binary \
  | openssl enc -base64 \
  | sed 's/^/sha256\//'
```
