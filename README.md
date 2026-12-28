# Shirabe Official Modules

Public, source-only repository for official Kirika / Shirabe modules and `flow_behavior` WASM Charms.

- **Public source repository:** `https://github.com/ShirabeNetwork/shirabe-official-modules`
- **Signed catalog origin:** `https://shirabe.de/official-modules/index.toml`
- **Minimum Kirika / Shirabe Core version:** `0.3.3` (when the built-in Official Modules repository slot activates)
- **Public signing keys & TLS SPKI pins:** [KEYS.md](KEYS.md)

---

## Architecture: Source-Only Reproducible Build & Isolated Offline Signing

This repository contains **source code and build metadata only** — never prebuilt `.wasm` binaries, never `.zip` bundles, and never private keys or signing secrets.

Every official module reaches `https://shirabe.de/official-modules/` through a five-stage verification and signing pipeline:

1. **Public Source Audit (`ShirabeNetwork/shirabe-official-modules`)**
   - Every module is pure source code with zero external Rust crate dependencies (`[dependencies]` empty) and a committed `Cargo.lock`, allowing fully offline `--locked --offline` compilation with `--network=none`.
   - Every Charm embeds its `kirika-charm` TOML manifest directly as a single WASM custom section and uses only Kirika's pure-compute host ABI (`env::{guard_read_input, guard_write_output, guard_abort}` — zero WASI, zero network, zero filesystem).

2. **Dual Independent CI Reproducible Builds (GitHub Actions)**
   - [`.github/workflows/build-and-publish-candidates.yml`](.github/workflows/build-and-publish-candidates.yml) runs read-only host unit tests (`test`) and compiles each module inside two independent, pinned `rust:1.95.0-slim-bookworm` builder jobs (`builder-a` and `builder-b`) using different scratch paths.
   - Read-only `verify` asserts byte-for-byte determinism (`sha256(builder_a) == sha256(builder_b)`) and emits the verified unsigned candidate artifact (`<module_id>.zip`, `module.toml`, `<module_id>-candidate.json`).
   - An isolated `publish` job (the only job with `contents: write`, never checking out or running repository scripts) publishes the verified unsigned candidate assets to a GitHub Release on `v*` tags or explicit `workflow_dispatch` with `publish_release=true`.
   - GitHub Actions holds **zero signing keys**.

3. **Independent Offline Rebuild Verification (`netcup`)**
   - The `netcup` verification host downloads the exact pinned 40-character Git commit archive from `github.com` and independently rebuilds the module inside a zero-network, read-only, non-root (`65532:65532`), capability-dropped Docker container (`--read-only --network=none --cap-drop=ALL --security-opt=no-new-privileges:true`) invoking `/bin/sh /src/scripts/build-module.sh --module <id> --out /out`.
   - Unprivileged candidate ingestion (`official-modules-fetch`, zero signing keys) validates the exact commit SHA, double-build hash parity, Kirika `module_repo` schema rules, and banned-source-file exclusion inside `.zip` archives before staging an immutable candidate and exporting a sanitized read-only snapshot (`official-modules-snapshot/1`).

4. **Human Approval (Local Mac Approval Workbench)**
   - A maintainer inspects the source diff, capability summary, double-build proof, and independent offline rebuild attestation in the Local Mac Approval Workbench.
   - Approval emits a cryptographically signed, single-use, time-bounded operator decision envelope (`official-module-decision/1`).

5. **Isolated Offline Signing (`kirika-sign`, `PrivateNetwork=yes`)**
   - The offline `kirika-sign` service has **zero auto-signing** of unapproved builds and runs with `PrivateNetwork=yes`.
   - It independently re-verifies the operator decision signature, candidate hash (`candidate_sha256`), `<= 1h` freshness, single-use nonce ledger, independent offline rebuild attestation, and signing key role disjointness.
   - Artifacts (`<module_id>.zip`, `module.toml`) and the canonical `format = 1` `index.toml` are signed with **prehashed Ed25519 minisign (`ED`)** and self-verified before atomic publication to `https://shirabe.de/official-modules/`.

---

## Repository Layout

```text
.
├── .github/workflows/
│   └── build-and-publish-candidates.yml   # Dual-builder reproducible CI workflow (zero signing keys)
├── KEYS.md                                # Public Ed25519 minisign keys & shirabe.de TLS SPKI pins
├── LICENSE                                # Apache-2.0
├── README.md
├── modules/
│   └── browser-p2p-guard/                 # Official FlowBehavior WASM Charm (v1.0.0)
│       ├── Cargo.lock                     # Locked v4 manifest (zero external dependencies)
│       ├── Cargo.toml                     # Edition 2024, Apache-2.0, zero third-party dependencies
│       ├── charm-manifest.toml            # Embedded `kirika-charm` WASM custom section
│       ├── catalog-meta.json              # 6-locale catalog & candidate metadata
│       ├── module.toml.in                 # Module manifest template (`@WASM_SHA256@`)
│       └── src/lib.rs                     # `#![no_std]` WASM Charm & unit tests
└── scripts/
    └── build-module.sh                    # POSIX `/bin/sh` deterministic builder (CI & Docker)
```

---

## Official Modules

| Module ID | Version | Kind | Min Core | Summary |
| --- | --- | --- | --- | --- |
| [`browser-p2p-guard`](modules/browser-p2p-guard/) | `1.0.0` | `module-bundle` (`flow_behavior` WASM Charm) | `0.3.3` | Conservatively detects and blocks sustained, asymmetric multi-ASN browser WebRTC/P2P background upload swarms (pCDN) using peer-fanout and upload-ratio heuristics. |

---

## Independent Local Reproduction

Anyone can independently reproduce the exact `.zip` bundle and `module.toml` from a checked-out commit using the exact same read-only, non-root (`65532:65532`), zero-network Docker sandbox used on `netcup`:

```bash
# 1. Build the pinned offline builder image (matching netcup's Dockerfile.builder)
docker build -t shirabe-official-modules-builder:1.95.0 - <<'EOF'
FROM rust:1.95.0-slim-bookworm
ENV CARGO_HOME=/usr/local/cargo \
    RUSTUP_HOME=/usr/local/rustup \
    SOURCE_DATE_EPOCH=1700000000 \
    HOME=/tmp \
    CARGO_TARGET_DIR=/work/target \
    PYTHONHASHSEED=0
RUN apt-get update \
 && apt-get install -y --no-install-recommends python3 \
 && rm -rf /var/lib/apt/lists/* \
 && rustup target add wasm32-unknown-unknown \
 && groupadd --gid 65532 builder \
 && useradd --uid 65532 --gid 65532 --no-create-home --shell /usr/sbin/nologin builder \
 && chmod -R a+rX /usr/local/cargo /usr/local/rustup \
 && mkdir -p /src /out /work \
 && chown 65532:65532 /out /work
WORKDIR /work
USER 65532:65532
EOF

# 2. Rebuild strictly offline in a read-only, capability-dropped, non-root container
mkdir -p /tmp/om-repro-out
chmod 0777 /tmp/om-repro-out
docker run --rm --read-only --network=none \
  --cap-drop=ALL --security-opt=no-new-privileges:true \
  --pids-limit=256 --memory=2g --cpus=2 \
  --user 65532:65532 \
  --tmpfs /tmp:rw,noexec,nosuid,size=512m \
  --tmpfs /work:rw,nosuid,size=1g \
  -e HOME=/tmp \
  -e CARGO_TARGET_DIR=/work/target \
  -e SOURCE_DATE_EPOCH=1700000000 \
  -v "$PWD:/src:ro" \
  -v "/tmp/om-repro-out:/out:rw" \
  shirabe-official-modules-builder:1.95.0 \
  /bin/sh /src/scripts/build-module.sh \
    --module browser-p2p-guard \
    --out /out

# 3. Compare printed ARTIFACT_SHA256 against the unsigned CI candidate ZIP
#    attached to the corresponding GitHub Release (`<module_id>.zip`).
sha256sum /tmp/om-repro-out/browser-p2p-guard.zip
```

> **Unsigned CI candidate vs. published signed bundle:**
> The local offline Docker rebuild above reproduces the **unsigned CI candidate ZIP** (the GitHub Release asset containing only `charms/<module_id>.wasm` and `module.toml`), whose SHA-256 matches `builder_a_sha256`, `builder_b_sha256`, and `netcup`'s independent rebuild attestation.
>
> The final published bundle served from `https://shirabe.de/official-modules/artifacts/<module_id>/<version>/<module_id>.zip` additionally embeds `module.toml.minisig` produced by the isolated offline `kirika-sign` service and is verified end-to-end via `official-modules-verify` (checking the outer `<module_id>.zip.minisig`, the embedded inner `module.toml.minisig`, and `bundle-sha256` against the signed `index.toml`).

See [KEYS.md](KEYS.md) for instructions on verifying published `index.toml` and artifact `.minisig` signatures against our public Ed25519 keys.
