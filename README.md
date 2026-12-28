# Shirabe Official Modules

Public, source-only repository for official Kirika / Shirabe modules and `flow_behavior` WASM Charms.

- **Public source repository:** `https://github.com/ShirabeNetwork/shirabe-official-modules`
- **Signed catalog origin:** `https://shirabe.de/official-modules/index.toml`
- **Public signing keys & TLS SPKI pins:** [KEYS.md](KEYS.md)

---

## Architecture: Source-Only Reproducible Build & Isolated Offline Signing

This repository contains **source code and build metadata only** — never prebuilt `.wasm` binaries, never `.zip` bundles, and never private keys or signing secrets.

Every official module reaches `https://shirabe.de/official-modules/` through a five-stage verification and signing pipeline:

1. **Public Source Audit (`ShirabeNetwork/shirabe-official-modules`)**
   - Every module is pure source code with zero external Rust crate dependencies (`[dependencies]` empty), allowing fully offline compilation with `--network=none`.
   - Every Charm embeds its `kirika-charm` TOML manifest directly as a single WASM custom section and uses only Kirika's pure-compute host ABI (`env::{guard_read_input, guard_write_output, guard_abort}` — zero WASI, zero network, zero filesystem).

2. **Dual Independent CI Reproducible Builds (GitHub Actions)**
   - [`.github/workflows/build-and-publish-candidates.yml`](.github/workflows/build-and-publish-candidates.yml) compiles each module inside two completely independent, pinned `rust:1.95.0-slim-bookworm` builder jobs (`builder-a` and `builder-b`) using different scratch paths.
   - `verify-and-publish` verifies byte-for-byte determinism (`sha256(builder_a) == sha256(builder_b)`) before publishing an **unsigned** GitHub Release candidate (`<module_id>.zip`, `module.toml`, and `<module_id>-candidate.json`).
   - GitHub Actions holds **zero signing keys**.

3. **Independent Offline Rebuild Verification (`netcup`)**
   - The `netcup` verification host checks out the exact 40-character Git commit SHA from `candidate.json` and independently rebuilds the module inside an offline Docker container (`--network=none`, repository mounted read-only at `/src:ro`, output at `/out:rw`, `CARGO_TARGET_DIR=/work/target`, `HOME=/tmp`) running the exact same [`scripts/build-module.sh`](scripts/build-module.sh).
   - Unprivileged candidate ingestion (`official-modules-fetch`, zero signing keys) validates the exact commit SHA, double-build hash parity, Kirika `module_repo` schema rules, and banned-source-file exclusion inside `.zip` archives before staging an immutable candidate and exporting a sanitized read-only snapshot (`official-modules-snapshot/1`).

4. **Human Approval (Local Mac Approval Workbench)**
   - A maintainer inspects the source diff, capability summary, double-build proof, and independent offline rebuild result in the Local Mac Approval Workbench.
   - Approval emits a cryptographically signed, single-use, time-bounded operator decision envelope (`official-module-decision/1`).

5. **Isolated Offline Signing (`kirika-sign`, `PrivateNetwork=yes`)**
   - The offline `kirika-sign` service has **zero auto-signing** of unapproved builds and runs with `PrivateNetwork=yes`.
   - It independently re-verifies the operator decision signature, candidate hash (`candidate_sha256`), `<= 1h` freshness, single-use nonce ledger, staged candidate integrity, and signing key role disjointness.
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
│       ├── Cargo.toml                     # Edition 2024, zero third-party dependencies
│       ├── charm-manifest.toml            # Embedded `kirika-charm` WASM custom section
│       ├── catalog-meta.json              # 6-locale catalog & candidate metadata
│       ├── module.toml.in                 # Module manifest template (`@WASM_SHA256@`)
│       └── src/lib.rs                     # `#![no_std]` WASM Charm & unit tests
└── scripts/
    └── build-module.sh                    # Deterministic builder (CI & `--network=none` Docker)
```

---

## Official Modules

| Module ID | Version | Kind | Min Core | Summary |
| --- | --- | --- | --- | --- |
| [`browser-p2p-guard`](modules/browser-p2p-guard/) | `1.0.0` | `module-bundle` (`flow_behavior` WASM Charm) | `0.3.3` | Detects and blocks browser-based WebRTC/P2P background upload swarms (pCDN) while permitting normal browsing and video calls. |

---

## Independent Local Reproduction

Anyone can independently reproduce the exact `.zip` bundle and `module.toml` from a checked-out commit using the pinned Rust toolchain image with networking disabled:

```bash
# 1. Build a local offline image with rust 1.95.0, wasm32-unknown-unknown, and python3
docker build -t shirabe-module-builder:1.95.0 - <<'EOF'
FROM rust:1.95.0-slim-bookworm
RUN apt-get update \
 && apt-get install -y --no-install-recommends python3 \
 && rm -rf /var/lib/apt/lists/* \
 && rustup target add wasm32-unknown-unknown
EOF

# 2. Rebuild strictly offline with the repository mounted read-only
mkdir -p /tmp/om-repro-out
docker run --rm --network=none \
  -v "$PWD:/src:ro" \
  -v "/tmp/om-repro-out:/out:rw" \
  -e CARGO_TARGET_DIR=/tmp/target \
  -e HOME=/tmp \
  shirabe-module-builder:1.95.0 \
  bash /src/scripts/build-module.sh \
    --module browser-p2p-guard \
    --out /out

# 3. Compare printed ARTIFACT_SHA256 against the published index.toml / GitHub Release
sha256sum /tmp/om-repro-out/browser-p2p-guard.zip
```

See [KEYS.md](KEYS.md) for instructions on verifying published `index.toml` and artifact `.minisig` signatures against our public Ed25519 keys.
