#!/bin/sh
# Deterministic, POSIX `/bin/sh`-compatible, offline-capable Official Module builder.
#
# Runs identically inside:
#   - GitHub Actions dual builders (`builder-a` and `builder-b`, pinned `rust:1.95.0-slim-bookworm`)
#   - `netcup` independent `--network=none --read-only --user 65532:65532` Docker verifier
#     (`/bin/sh /src/scripts/build-module.sh --module <id> --out /out`)
#
# Never writes inside the source repository (`/src` may be mounted read-only).
# Prints `ARTIFACT_SHA256=<hex>` and `WASM_SHA256=<hex>` cleanly to stdout.

set -eu

usage() {
  cat >&2 <<'EOF'
Usage:
  /bin/sh scripts/build-module.sh \
    --module <module_id> \
    --out <out_dir> \
    [--commit <40-hex> --builder-a-sha256 <64-hex> --builder-b-sha256 <64-hex>] \
    [--workflow <name>] \
    [--run-id <id>] \
    [--emit-candidate-only]
EOF
  exit 2
}

NL="$(printf '\n_')"
NL="${NL%_}"
CR="$(printf '\r')"

match_ere() {
  case "$1" in
    *"${NL}"*|*"${CR}"*) return 1 ;;
  esac
  printf '%s\n' "$1" | grep -Eq -- "$2"
}

MODULE_ID=""
OUT_DIR=""
COMMIT_SHA=""
CI_WORKFLOW=""
CI_RUN_ID=""
BUILDER_A_SHA256=""
BUILDER_B_SHA256=""
EMIT_CANDIDATE_ONLY=0

while [ "$#" -gt 0 ]; do
  case "$1" in
    --module)
      [ "$#" -ge 2 ] || usage
      MODULE_ID="$2"
      shift 2
      ;;
    --out)
      [ "$#" -ge 2 ] || usage
      OUT_DIR="$2"
      shift 2
      ;;
    --commit)
      [ "$#" -ge 2 ] || usage
      COMMIT_SHA="$2"
      shift 2
      ;;
    --workflow)
      [ "$#" -ge 2 ] || usage
      CI_WORKFLOW="$2"
      shift 2
      ;;
    --run-id)
      [ "$#" -ge 2 ] || usage
      CI_RUN_ID="$2"
      shift 2
      ;;
    --builder-a-sha256)
      [ "$#" -ge 2 ] || usage
      BUILDER_A_SHA256="$2"
      shift 2
      ;;
    --builder-b-sha256)
      [ "$#" -ge 2 ] || usage
      BUILDER_B_SHA256="$2"
      shift 2
      ;;
    --emit-candidate-only)
      EMIT_CANDIDATE_ONLY=1
      shift
      ;;
    -h|--help)
      usage
      ;;
    *)
      printf 'error: unknown argument: %s\n' "$1" >&2
      usage
      ;;
  esac
done

if [ -z "${MODULE_ID}" ]; then
  printf 'error: --module is required\n' >&2
  usage
fi
if [ -z "${OUT_DIR}" ]; then
  printf 'error: --out is required\n' >&2
  usage
fi

if ! match_ere "${MODULE_ID}" '^[a-z0-9][a-z0-9._-]{0,63}$'; then
  printf 'error: invalid module id "%s"\n' "${MODULE_ID}" >&2
  exit 1
fi

if [ "${EMIT_CANDIDATE_ONLY}" -eq 1 ] && [ -z "${COMMIT_SHA}" ]; then
  printf 'error: --emit-candidate-only requires --commit, --builder-a-sha256, and --builder-b-sha256\n' >&2
  exit 1
fi

if [ -n "${COMMIT_SHA}" ]; then
  if ! match_ere "${COMMIT_SHA}" '^[0-9a-f]{40}$'; then
    printf 'error: --commit must be an exact 40-char lowercase hex SHA\n' >&2
    exit 1
  fi
  # Fail closed: never emit a candidate.json without verified double-build proofs.
  if [ -z "${BUILDER_A_SHA256}" ] || [ -z "${BUILDER_B_SHA256}" ]; then
    printf 'error: --commit requires both --builder-a-sha256 and --builder-b-sha256\n' >&2
    exit 1
  fi
fi

if [ -n "${BUILDER_A_SHA256}" ] || [ -n "${BUILDER_B_SHA256}" ]; then
  if ! match_ere "${BUILDER_A_SHA256}" '^[0-9a-f]{64}$' || ! match_ere "${BUILDER_B_SHA256}" '^[0-9a-f]{64}$'; then
    printf 'error: both --builder-a-sha256 and --builder-b-sha256 must be 64 lowercase hex chars\n' >&2
    exit 1
  fi
fi

if ! command -v python3 >/dev/null 2>&1; then
  printf 'error: python3 (3.11+ with tomllib) is required\n' >&2
  exit 1
fi

SCRIPT_DIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
REPO_ROOT="$(CDPATH= cd -- "${SCRIPT_DIR}/.." && pwd)"
MODULE_SRC_DIR="${REPO_ROOT}/modules/${MODULE_ID}"

if [ ! -d "${MODULE_SRC_DIR}" ]; then
  printf 'error: module directory not found: %s\n' "${MODULE_SRC_DIR}" >&2
  exit 1
fi

mkdir -p "${OUT_DIR}"
OUT_DIR_ABS="$(CDPATH= cd -- "${OUT_DIR}" && pwd)"

WASM_BUILT_PATH=""
CLEANUP_DIR=""
cleanup() {
  if [ -n "${CLEANUP_DIR}" ] && [ -d "${CLEANUP_DIR}" ]; then
    rm -rf "${CLEANUP_DIR}"
  fi
}
trap cleanup EXIT

export PYTHONHASHSEED=0

if [ "${EMIT_CANDIDATE_ONLY}" -eq 0 ]; then
  if ! command -v cargo >/dev/null 2>&1; then
    printf 'error: cargo is required\n' >&2
    exit 1
  fi

  # Prefer WORK_DIR -> writable /work (exec tmpfs in netcup Docker) -> TMPDIR/tmp.
  if [ -n "${WORK_DIR:-}" ]; then
    mkdir -p "${WORK_DIR}"
    WORK_PARENT="${WORK_DIR%/}"
  elif [ -d /work ] && [ -w /work ]; then
    WORK_PARENT="/work"
  else
    WORK_PARENT="${TMPDIR:-/tmp}"
    WORK_PARENT="${WORK_PARENT%/}"
  fi

  WORK_ROOT="$(mktemp -d "${WORK_PARENT}/om-build-XXXXXX")"
  CLEANUP_DIR="${WORK_ROOT}"

  BUILD_SRC="${WORK_ROOT}/src"
  mkdir -p "${BUILD_SRC}"
  cp -R "${MODULE_SRC_DIR}/." "${BUILD_SRC}/"
  chmod -R u+w "${BUILD_SRC}"

  if [ ! -f "${BUILD_SRC}/Cargo.lock" ]; then
    printf 'error: committed Cargo.lock is required for --locked offline builds\n' >&2
    exit 1
  fi

  # Ensure Cargo.toml has zero third-party dependencies before invoking offline build.
  python3 - "${BUILD_SRC}/Cargo.toml" <<'PY'
import sys, tomllib
from pathlib import Path

doc = tomllib.loads(Path(sys.argv[1]).read_text("utf-8"))
deps = doc.get("dependencies") or {}
if deps:
    sys.exit(f"error: third-party [dependencies] are forbidden in official modules: {sorted(deps)}")
for section in ("dev-dependencies", "build-dependencies"):
    if doc.get(section):
        sys.exit(f"error: [{section}] must be empty for offline reproducible builds")
for target_cfg in (doc.get("target") or {}).values():
    if isinstance(target_cfg, dict) and (
        target_cfg.get("dependencies")
        or target_cfg.get("dev-dependencies")
        or target_cfg.get("build-dependencies")
    ):
        sys.exit("error: target-specific dependencies are forbidden in official modules")
PY

  TARGET_DIR="${CARGO_TARGET_DIR:-${WORK_ROOT}/target}"
  mkdir -p "${TARGET_DIR}"

  ORIG_CARGO_HOME="${CARGO_HOME:-/usr/local/cargo}"
  ORIG_RUSTUP_HOME="${RUSTUP_HOME:-/usr/local/rustup}"
  EFFECTIVE_CARGO_HOME="${ORIG_CARGO_HOME}"
  if [ ! -w "${ORIG_CARGO_HOME}" ]; then
    EFFECTIVE_CARGO_HOME="${WORK_ROOT}/cargo-home"
    mkdir -p "${EFFECTIVE_CARGO_HOME}"
  fi

  REMAP_FLAGS="--remap-path-prefix=${BUILD_SRC}=/build --remap-path-prefix=${TARGET_DIR}=/target --remap-path-prefix=${ORIG_CARGO_HOME}=/cargo --remap-path-prefix=${ORIG_RUSTUP_HOME}=/rustup"
  if [ "${EFFECTIVE_CARGO_HOME}" != "${ORIG_CARGO_HOME}" ]; then
    REMAP_FLAGS="${REMAP_FLAGS} --remap-path-prefix=${EFFECTIVE_CARGO_HOME}=/cargo"
  fi

  export TZ=UTC
  export LC_ALL=C
  export SOURCE_DATE_EPOCH=1700000000
  export CARGO_INCREMENTAL=0
  export CARGO_TARGET_DIR="${TARGET_DIR}"
  export CARGO_HOME="${EFFECTIVE_CARGO_HOME}"
  export RUSTFLAGS="${REMAP_FLAGS} -C debuginfo=0"

  printf '[build-module] building "%s" offline (--locked) for wasm32-unknown-unknown...\n' "${MODULE_ID}" >&2
  cargo build \
    --manifest-path "${BUILD_SRC}/Cargo.toml" \
    --locked \
    --offline \
    --release \
    --target wasm32-unknown-unknown >&2

  CRATE_LIB_NAME="$(printf '%s' "${MODULE_ID}" | tr '-' '_')"
  WASM_BUILT_PATH="${TARGET_DIR}/wasm32-unknown-unknown/release/${CRATE_LIB_NAME}.wasm"
  if [ ! -f "${WASM_BUILT_PATH}" ]; then
    printf 'error: expected compiled wasm binary not found at %s\n' "${WASM_BUILT_PATH}" >&2
    exit 1
  fi
fi

python3 - \
  "${MODULE_ID}" \
  "${MODULE_SRC_DIR}" \
  "${OUT_DIR_ABS}" \
  "${WASM_BUILT_PATH}" \
  "${EMIT_CANDIDATE_ONLY}" \
  "${COMMIT_SHA}" \
  "${CI_WORKFLOW}" \
  "${CI_RUN_ID}" \
  "${BUILDER_A_SHA256}" \
  "${BUILDER_B_SHA256}" <<'PY'
from __future__ import annotations

import hashlib
import hmac
import io
import json
import re
import struct
import sys
import tomllib
import zipfile
from pathlib import Path
from typing import Any

MAX_CHARM_WASM_BYTES = 2 * 1024 * 1024
ALLOWED_COMPUTE_IMPORTS = frozenset(
    {
        "guard_read_input",
        "guard_write_output",
        "guard_log_debug",
        "guard_abort",
        "guard_sha256",
        "guard_entropy",
    }
)
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
COMMIT40_RE = re.compile(r"^[0-9a-f]{40}$")


def read_uleb128_u32(data: bytes, pos: int) -> tuple[int, int]:
    result = 0
    for i in range(5):
        if pos >= len(data):
            raise ValueError("truncated LEB128 u32 in WASM binary")
        b = data[pos]
        pos += 1
        if i == 4 and (b & 0xF0) != 0:
            raise ValueError("LEB128 u32 overflow in WASM binary")
        result |= (b & 0x7F) << (7 * i)
        if (b & 0x80) == 0:
            return result, pos
    raise ValueError("overlong LEB128 u32 in WASM binary")


def read_wasm_name(data: bytes, pos: int) -> tuple[str, int]:
    length, pos = read_uleb128_u32(data, pos)
    end = pos + length
    if end > len(data):
        raise ValueError("truncated name in WASM binary")
    return data[pos:end].decode("utf-8"), end


def verify_charm_wasm(wasm_bytes: bytes, expected_manifest: bytes) -> None:
    if not (8 <= len(wasm_bytes) <= MAX_CHARM_WASM_BYTES):
        raise ValueError(f"WASM size {len(wasm_bytes)} out of bounds (8..={MAX_CHARM_WASM_BYTES})")
    if wasm_bytes[:8] != b"\x00asm\x01\x00\x00\x00":
        raise ValueError("WASM header is not a version-1 Core Module")

    pos = 8
    charm_sections = 0
    saw_memory_export = False
    saw_entry_export = False

    while pos < len(wasm_bytes):
        sec_id = wasm_bytes[pos]
        pos += 1
        sec_size, pos = read_uleb128_u32(wasm_bytes, pos)
        sec_end = pos + sec_size
        if sec_end > len(wasm_bytes):
            raise ValueError(f"WASM section {sec_id} runs past EOF")
        payload = wasm_bytes[pos:sec_end]
        pos = sec_end

        if sec_id == 0:
            name, p = read_wasm_name(payload, 0)
            if name == "kirika-manifest":
                raise ValueError("Charm WASM must not carry a 'kirika-manifest' custom section")
            if name == "kirika-charm":
                charm_sections += 1
                actual_manifest = payload[p:]
                if actual_manifest != expected_manifest:
                    raise ValueError(
                        "'kirika-charm' custom section payload does not match charm-manifest.toml byte-for-byte"
                    )
        elif sec_id == 2:
            count, p = read_uleb128_u32(payload, 0)
            for _ in range(count):
                mod_name, p = read_wasm_name(payload, p)
                field_name, p = read_wasm_name(payload, p)
                if p >= len(payload):
                    raise ValueError("truncated import descriptor")
                desc_kind = payload[p]
                p += 1
                if mod_name != "env":
                    raise ValueError(f"forbidden non-env WASM import: {mod_name}::{field_name}")
                if desc_kind != 0x00:
                    raise ValueError(f"forbidden non-function WASM import: env::{field_name} (kind={desc_kind})")
                if field_name not in ALLOWED_COMPUTE_IMPORTS:
                    raise ValueError(f"forbidden env WASM import: env::{field_name}")
                _, p = read_uleb128_u32(payload, p)
            if p != len(payload):
                raise ValueError("trailing bytes in WASM import section")
        elif sec_id == 7:
            count, p = read_uleb128_u32(payload, 0)
            for _ in range(count):
                exp_name, p = read_wasm_name(payload, p)
                if p >= len(payload):
                    raise ValueError("truncated export descriptor")
                exp_kind = payload[p]
                p += 1
                _, p = read_uleb128_u32(payload, p)
                if exp_name == "memory" and exp_kind == 0x02:
                    saw_memory_export = True
                elif exp_name == "scan_package" and exp_kind == 0x00:
                    saw_entry_export = True
            if p != len(payload):
                raise ValueError("trailing bytes in WASM export section")
        elif sec_id == 8:
            raise ValueError("WASM start section (id=8) is forbidden")

    if charm_sections != 1:
        raise ValueError(f"expected exactly 1 'kirika-charm' custom section, found {charm_sections}")
    if not saw_memory_export:
        raise ValueError("WASM module must export linear 'memory'")
    if not saw_entry_export:
        raise ValueError("WASM module must export function 'scan_package'")


def compute_bundle_sha256(entries: list[tuple[str, bytes]]) -> str:
    """Exact parity with Kirika `module_manifest::digest::compute_bundle_sha256`."""
    items = sorted(
        ((path, hashlib.sha256(data).digest()) for path, data in entries),
        key=lambda kv: (kv[0].encode("utf-8"), kv[1]),
    )
    h = hashlib.sha256()
    h.update(b"kirika.module.bundle.v1\x00")
    h.update(struct.pack("<Q", len(items)))
    for path, raw_digest in items:
        path_bytes = path.encode("utf-8")
        h.update(struct.pack("<Q", len(path_bytes)))
        h.update(path_bytes)
        h.update(raw_digest)
    return h.hexdigest()


def build_deterministic_stored_zip(entries: list[tuple[str, bytes]]) -> bytes:
    """Emit deterministic ZIP_STORED archive (sorted UTF-8 paths, fixed 1980-01-01, mode 0644, Unix)."""
    sorted_entries = sorted(entries, key=lambda kv: kv[0].encode("utf-8"))
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, mode="w", compression=zipfile.ZIP_STORED, allowZip64=False) as zf:
        for rel_path, payload in sorted_entries:
            zi = zipfile.ZipInfo(filename=rel_path, date_time=(1980, 1, 1, 0, 0, 0))
            zi.compress_type = zipfile.ZIP_STORED
            zi.create_system = 3
            zi.create_version = 20
            zi.extract_version = 20
            zi.flag_bits = 0x800
            zi.external_attr = 0o644 << 16
            zi.extra = b""
            zi.comment = b""
            zf.writestr(zi, payload, compress_type=zipfile.ZIP_STORED)
    return buf.getvalue()


def canonical_json_bytes(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def main() -> None:
    (
        module_id,
        module_src_str,
        out_dir_str,
        wasm_built_str,
        emit_only_str,
        commit_sha,
        ci_workflow,
        ci_run_id,
        builder_a_sha,
        builder_b_sha,
    ) = sys.argv[1:]

    module_src = Path(module_src_str)
    out_dir = Path(out_dir_str)
    emit_only = emit_only_str == "1"

    charm_manifest_bytes = (module_src / "charm-manifest.toml").read_bytes()
    charm_manifest_doc = tomllib.loads(charm_manifest_bytes.decode("utf-8"))
    if charm_manifest_doc.get("schema") != 1 or charm_manifest_doc.get("name") != module_id:
        raise ValueError("charm-manifest.toml schema or name mismatch")

    wasm_rel_path = f"charms/{module_id}.wasm"
    zip_filename = f"{module_id}.zip"
    zip_path = out_dir / zip_filename
    module_toml_path = out_dir / "module.toml"

    if emit_only:
        if not zip_path.is_file() or not module_toml_path.is_file():
            raise ValueError(f"--emit-candidate-only requires existing {zip_path} and {module_toml_path}")
        zip_bytes = zip_path.read_bytes()
        module_toml_bytes = module_toml_path.read_bytes()
        with zipfile.ZipFile(io.BytesIO(zip_bytes), "r") as zf:
            names = sorted(zf.namelist())
            expected_names = sorted([wasm_rel_path, "module.toml"])
            if names != expected_names:
                raise ValueError(f"unexpected zip members: {names} (expected {expected_names})")
            if zf.read("module.toml") != module_toml_bytes:
                raise ValueError("standalone module.toml does not match module.toml inside zip")
            wasm_bytes = zf.read(wasm_rel_path)
        verify_charm_wasm(wasm_bytes, charm_manifest_bytes)
        wasm_sha256 = hashlib.sha256(wasm_bytes).hexdigest()
    else:
        wasm_bytes = Path(wasm_built_str).read_bytes()
        verify_charm_wasm(wasm_bytes, charm_manifest_bytes)
        wasm_sha256 = hashlib.sha256(wasm_bytes).hexdigest()

        template_text = (module_src / "module.toml.in").read_text("utf-8")
        if "@WASM_SHA256@" not in template_text:
            raise ValueError("module.toml.in is missing '@WASM_SHA256@' placeholder")
        rendered_toml = template_text.replace("@WASM_SHA256@", wasm_sha256)
        if "@WASM_SHA256@" in rendered_toml:
            raise ValueError("unreplaced placeholder remained in rendered module.toml")
        module_toml_bytes = rendered_toml.encode("utf-8")

        zip_bytes = build_deterministic_stored_zip(
            [
                (wasm_rel_path, wasm_bytes),
                ("module.toml", module_toml_bytes),
            ]
        )
        module_toml_path.write_bytes(module_toml_bytes)
        zip_path.write_bytes(zip_bytes)

    parsed_toml = tomllib.loads(module_toml_bytes.decode("utf-8"))
    charms = parsed_toml.get("charms") or []
    if len(charms) != 1 or charms[0].get("sha256") != wasm_sha256 or charms[0].get("source") != wasm_rel_path:
        raise ValueError("rendered module.toml [[charms]] entry does not match built WASM")

    artifact_sha256 = hashlib.sha256(zip_bytes).hexdigest()
    module_toml_sha256 = hashlib.sha256(module_toml_bytes).hexdigest()
    bundle_sha256 = compute_bundle_sha256(
        [
            (wasm_rel_path, wasm_bytes),
            ("module.toml", module_toml_bytes),
        ]
    )

    if commit_sha:
        if not COMMIT40_RE.fullmatch(commit_sha):
            raise ValueError("commit must be 40 lowercase hex chars")
        # Fail closed: require both independent builder digests and assert exact match.
        if not (SHA256_RE.fullmatch(builder_a_sha) and SHA256_RE.fullmatch(builder_b_sha)):
            raise ValueError(
                "emitting candidate.json requires both --builder-a-sha256 and --builder-b-sha256 (64 lowercase hex)"
            )
        if not (
            hmac.compare_digest(builder_a_sha, builder_b_sha)
            and hmac.compare_digest(builder_a_sha, artifact_sha256)
        ):
            raise ValueError(
                f"double-build determinism check failed: builder_a={builder_a_sha}, "
                f"builder_b={builder_b_sha}, artifact={artifact_sha256}"
            )

        meta = json.loads((module_src / "catalog-meta.json").read_text("utf-8"))
        if meta.get("id") != module_id:
            raise ValueError(f"catalog-meta.json id {meta.get('id')!r} != {module_id!r}")
        version = meta["version"]
        if parsed_toml["module"]["version"] != version:
            raise ValueError(
                f"catalog-meta.json version {version!r} != module.toml version {parsed_toml['module']['version']!r}"
            )

        provenance: dict[str, Any] = {
            "source-commit": commit_sha,
            "source-subdir": meta.get("source_subdir", f"modules/{module_id}"),
            "reproducible-build-digest": hashlib.sha256(
                f"reproducible-build/1\n{commit_sha}\n{builder_a_sha}\n{builder_b_sha}\n".encode("utf-8")
            ).hexdigest(),
        }
        if ci_workflow:
            provenance["ci-workflow"] = ci_workflow
        if ci_run_id:
            provenance["ci-run-id"] = ci_run_id

        double_build: dict[str, Any] = {
            "builder_a_sha256": builder_a_sha,
            "builder_b_sha256": builder_b_sha,
            "artifact_sha256": artifact_sha256,
            "verified": True,
        }

        candidate_id = f"omc-{module_id}-{version}-{commit_sha[:12]}"
        if len(candidate_id) > 96:
            candidate_id = f"omc-{hashlib.sha256(candidate_id.encode('utf-8')).hexdigest()[:16]}-{commit_sha[:12]}"

        candidate: dict[str, Any] = {
            "schema": "official-modules-candidate/1",
            "candidate_id": candidate_id,
            "id": module_id,
            "kind": meta["kind"],
            "name": meta["name"],
            "name_l10n": dict(sorted((meta.get("name_l10n") or {}).items())),
            "version": version,
            "author": meta["author"],
            "description": meta["description"],
            "description_l10n": dict(sorted((meta.get("description_l10n") or {}).items())),
            "category": meta["category"],
            "tags": sorted(meta.get("tags") or []),
            "min_core": meta.get("min_core"),
            "runtimes": sorted(meta.get("runtimes") or []),
            "artifact_filename": zip_filename,
            "artifact_sha256": artifact_sha256,
            "bundle_sha256": bundle_sha256,
            "artifact_size_bytes": len(zip_bytes),
            "module_toml_sha256": module_toml_sha256,
            "capabilities": sorted(meta.get("capabilities") or []),
            "mitm_host_count": int(meta.get("mitm_host_count", 0)),
            "script_count": int(meta.get("script_count", 0)),
            "rewrite_count": int(meta.get("rewrite_count", 0)),
            "rule_count": int(meta.get("rule_count", 0)),
            "provenance": provenance,
            "double_build": double_build,
        }

        payload_keys = (
            "schema",
            "candidate_id",
            "id",
            "kind",
            "name",
            "name_l10n",
            "version",
            "author",
            "description",
            "description_l10n",
            "category",
            "tags",
            "min_core",
            "runtimes",
            "artifact_filename",
            "artifact_sha256",
            "bundle_sha256",
            "artifact_size_bytes",
            "module_toml_sha256",
            "capabilities",
            "mitm_host_count",
            "script_count",
            "rewrite_count",
            "rule_count",
            "provenance",
            "double_build",
        )
        candidate["candidate_sha256"] = hashlib.sha256(
            canonical_json_bytes({k: candidate.get(k) for k in payload_keys})
        ).hexdigest()

        candidate_path = out_dir / f"{module_id}-candidate.json"
        candidate_path.write_text(
            json.dumps(candidate, indent=2, sort_keys=True, ensure_ascii=False) + "\n",
            encoding="utf-8",
        )
        print(f"[build-module] wrote {candidate_path}", file=sys.stderr)

    print(f"ARTIFACT_SHA256={artifact_sha256}")
    print(f"WASM_SHA256={wasm_sha256}")


if __name__ == "__main__":
    main()
PY
