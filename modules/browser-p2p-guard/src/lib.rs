//! Official Kirika `flow_behavior` WASM Charm: `browser-p2p-guard`.
//!
//! Conservatively detects and blocks sustained, asymmetric multi-ASN browser
//! WebRTC/P2P background upload swarms (pCDN) using peer-fanout, peer-churn,
//! and upload-ratio heuristics.
//!
//! Zero external crate dependencies, `#![no_std]` on `wasm32-unknown-unknown`,
//! zero WASI imports, and zero heap allocations.

#![cfg_attr(target_arch = "wasm32", no_std)]
#![deny(unsafe_op_in_unsafe_fn)]

/// Embed `charm-manifest.toml` as the single `kirika-charm` WASM custom section.
#[cfg(target_arch = "wasm32")]
#[used]
#[unsafe(link_section = "kirika-charm")]
static KIRIKA_CHARM_MANIFEST: [u8; include_bytes!("../charm-manifest.toml").len()] =
    *include_bytes!("../charm-manifest.toml");

// ---------------------------------------------------------------------------
// Kirika pure-compute Guard WASM ABI (`script_wasm::runtime::guard`)
// ---------------------------------------------------------------------------

#[cfg(target_arch = "wasm32")]
mod wasm_abi {
    use core::cell::UnsafeCell;
    use core::panic::PanicInfo;

    /// Maximum event JSON input size accepted from Core (`FlowBehavior` cap is 16 KiB).
    pub(crate) const MAX_INPUT_BYTES: usize = 65_536;

    pub(crate) struct SyncBuffer(pub(crate) UnsafeCell<[u8; MAX_INPUT_BYTES]>);

    // SAFETY: Core WebAssembly modules are strictly single-threaded
    // (`wasm_shared_everything_threads(false)`) and each `scan_package` call
    // executes inside a fresh isolated `wasmtime::Store`.
    unsafe impl Sync for SyncBuffer {}

    pub(crate) static INPUT_BUF: SyncBuffer = SyncBuffer(UnsafeCell::new([0u8; MAX_INPUT_BYTES]));

    #[link(wasm_import_module = "env")]
    unsafe extern "C" {
        pub(crate) fn guard_read_input(ptr: i32, max_len: i32) -> i32;
        pub(crate) fn guard_write_output(ptr: i32, len: i32) -> i32;
        pub(crate) fn guard_abort(ptr: i32, len: i32);
    }

    #[panic_handler]
    fn panic(_info: &PanicInfo<'_>) -> ! {
        let msg = b"browser-p2p-guard panic";
        // SAFETY: `msg` points to static immutable bytes valid for `msg.len()`.
        unsafe {
            guard_abort(msg.as_ptr().addr() as i32, msg.len() as i32);
        }
        core::arch::wasm32::unreachable()
    }

    #[inline]
    pub(crate) fn write_output(payload: &'static str) -> i32 {
        let bytes = payload.as_bytes();
        let Ok(len) = i32::try_from(bytes.len()) else {
            return 1;
        };
        // SAFETY: `bytes` points to static immutable UTF-8 JSON valid for `len` bytes.
        let rc = unsafe { guard_write_output(bytes.as_ptr().addr() as i32, len) };
        if rc == 0 { 0 } else { 1 }
    }
}

/// Exported pure-compute Charm entry point (`() -> i32`, `0` = success).
#[cfg(target_arch = "wasm32")]
#[unsafe(no_mangle)]
pub extern "C" fn scan_package() -> i32 {
    let buf_ptr = wasm_abi::INPUT_BUF.0.get().cast::<u8>();
    // Query exact input length without writing (`max_len == 0`).
    // SAFETY: `guard_read_input` with `max_len == 0` performs no guest memory writes.
    let total = unsafe { wasm_abi::guard_read_input(buf_ptr.addr() as i32, 0) };
    if total <= 0 {
        return wasm_abi::write_output(PASS_JSON);
    }
    let Ok(total_len) = usize::try_from(total) else {
        return wasm_abi::write_output(PASS_JSON);
    };
    if total_len > wasm_abi::MAX_INPUT_BYTES {
        return wasm_abi::write_output(PASS_JSON);
    }
    // SAFETY: `buf_ptr` points to `MAX_INPUT_BYTES >= total_len` writable bytes
    // in single-threaded linear memory with no active Rust references.
    let read = unsafe { wasm_abi::guard_read_input(buf_ptr.addr() as i32, total) };
    if read != total {
        return wasm_abi::write_output(PASS_JSON);
    }
    // SAFETY: `guard_read_input` just initialized `total_len` bytes at `buf_ptr`,
    // and no mutable reference exists while `input` is live.
    let input = unsafe { core::slice::from_raw_parts(buf_ptr.cast_const(), total_len) };
    let verdict = evaluate_event_json(input);
    wasm_abi::write_output(verdict)
}

// ---------------------------------------------------------------------------
// Static Verdict Payloads (verified against Kirika `charm_contract::verdict`)
// ---------------------------------------------------------------------------

const PASS_JSON: &str = "{}";

const BLOCK_NO_HOST_JSON: &str = r#"{"verdict":"block","alert":{"category":"policy","severity":"critical","evidence":[{"ref":"flow.peers"},{"ref":"flow.rate"},{"ref":"flow.geo"},{"ref":"flow.bytes"}],"detail":"browser_p2p_upload_swarm"}}"#;

const BLOCK_WITH_HOST_JSON: &str = r#"{"verdict":"block","alert":{"category":"policy","severity":"critical","evidence":[{"ref":"flow.peers"},{"ref":"flow.rate"},{"ref":"flow.geo"},{"ref":"flow.bytes"},{"ref":"flow.hosts[0]"}],"detail":"browser_p2p_upload_swarm"}}"#;

const ALERT_NO_HOST_JSON: &str = r#"{"verdict":"alert","alert":{"category":"policy","severity":"warning","evidence":[{"ref":"flow.peers"},{"ref":"flow.rate"},{"ref":"flow.geo"}],"detail":"browser_p2p_upload_suspected"}}"#;

const ALERT_WITH_HOST_JSON: &str = r#"{"verdict":"alert","alert":{"category":"policy","severity":"warning","evidence":[{"ref":"flow.peers"},{"ref":"flow.rate"},{"ref":"flow.geo"},{"ref":"flow.hosts[0]"}],"detail":"browser_p2p_upload_suspected"}}"#;

// ---------------------------------------------------------------------------
// Conservative Asymmetric Multi-ASN Anti-pCDN Scoring Policy
// ---------------------------------------------------------------------------

const MIB: u64 = 1024 * 1024;
const MIN_OBSERVED_MS: u64 = 20_000;
const MIN_ALERT_BYTES_UP: u64 = 8 * MIB;
const MIN_BLOCK_BYTES_UP: u64 = 20 * MIB;
const MIN_ALERT_RATE_SUSTAINED: u64 = 250_000;
const MIN_BLOCK_RATE_SUSTAINED: u64 = 600_000;
const MIN_BLOCK_RATE_PEAK: u64 = 1_800_000;

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
struct ParsedEvent {
    has_kind: bool,
    kind_is_flow_behavior: bool,
    has_process: bool,
    has_process_category: bool,
    process_is_browser: bool,
    has_flow: bool,
    has_window: bool,
    has_observed_ms: bool,
    observed_ms: u64,
    has_peers: bool,
    has_peers_count: bool,
    peers_count: u64,
    has_peers_new: bool,
    peers_new: u64,
    has_peers_stun: bool,
    peers_stun: u64,
    has_peers_dtls: bool,
    peers_dtls: u64,
    has_geo: bool,
    has_geo_asns: bool,
    geo_asns: u64,
    has_bytes: bool,
    has_bytes_up: bool,
    bytes_up: u64,
    has_bytes_down: bool,
    bytes_down: u64,
    has_rate: bool,
    has_rate_sustained: bool,
    rate_up_sustained: u64,
    has_rate_peak: bool,
    rate_up_peak: u64,
    has_hosts_field: bool,
    has_hosts: bool,
}

/// Evaluate a Kirika canonical `flow_behavior` JSON event and return a static
/// verdict JSON string (`"{}"`, Alert, or Block).
///
/// Fail-safe: any malformed JSON, duplicate key, missing required metric,
/// non-browser process, or unsupported event kind returns `"{}"` (Pass).
pub fn evaluate_event_json(input: &[u8]) -> &'static str {
    match parse_event(input) {
        Ok(ev) => evaluate_parsed(ev),
        Err(()) => PASS_JSON,
    }
}

fn evaluate_parsed(ev: ParsedEvent) -> &'static str {
    // Hard prerequisites: browser `flow_behavior` event with every required metric
    // explicitly present (missing `bytes.down`, `peers.new`, or `rate.up_peak` never
    // silently substitute for real values; also guarantees every cited evidence
    // reference resolves in Core).
    if !ev.has_kind
        || !ev.kind_is_flow_behavior
        || !ev.has_process_category
        || !ev.process_is_browser
        || !ev.has_observed_ms
        || !ev.has_peers_count
        || (!ev.has_peers_stun && !ev.has_peers_dtls)
        || !ev.has_geo_asns
        || !ev.has_bytes_up
        || !ev.has_bytes_down
        || !ev.has_rate_sustained
    {
        return PASS_JSON;
    }

    if ev.observed_ms < MIN_OBSERVED_MS {
        return PASS_JSON;
    }

    let stun_or_dtls = ev.peers_stun.max(ev.peers_dtls);
    if stun_or_dtls < 8 || ev.peers_count < 12 {
        return PASS_JSON;
    }

    let up = u128::from(ev.bytes_up);
    let down = u128::from(ev.bytes_down);

    // Block verdict: strong upload asymmetry (upload >= 3x download), high volume
    // (>= 20 MiB), multi-ASN fan-out (>= 8 ASNs), WebRTC peer fan-out (>= 20 peers,
    // >= 12 STUN/DTLS), and peer churn (`peers.new >= 8`) to separate pCDN swarms
    // from symmetric WebRTC mesh video calls.
    let block_rate_ok = ev.rate_up_sustained >= MIN_BLOCK_RATE_SUSTAINED
        || (ev.has_rate_peak && ev.rate_up_peak >= MIN_BLOCK_RATE_PEAK);

    if ev.bytes_up >= MIN_BLOCK_BYTES_UP
        && up >= down * 3
        && ev.peers_count >= 20
        && stun_or_dtls >= 12
        && ev.has_peers_new
        && ev.peers_new >= 8
        && ev.geo_asns >= 8
        && block_rate_ok
    {
        return if ev.has_hosts {
            BLOCK_WITH_HOST_JSON
        } else {
            BLOCK_NO_HOST_JSON
        };
    }

    // Alert verdict: moderate asymmetric (upload >= 2x download) multi-ASN browser
    // P2P upload above sustained upload rate floor (`250_000` B/s).
    if ev.geo_asns >= 5
        && ev.bytes_up >= MIN_ALERT_BYTES_UP
        && up >= down * 2
        && ev.rate_up_sustained >= MIN_ALERT_RATE_SUSTAINED
    {
        return if ev.has_hosts {
            ALERT_WITH_HOST_JSON
        } else {
            ALERT_NO_HOST_JSON
        };
    }

    PASS_JSON
}

// ---------------------------------------------------------------------------
// Zero-Allocation, Zero-Panic RFC 8259 JSON Parser (strict duplicate-key check)
// ---------------------------------------------------------------------------

const MAX_JSON_DEPTH: usize = 16;

struct Parser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

fn parse_event(input: &[u8]) -> Result<ParsedEvent, ()> {
    if core::str::from_utf8(input).is_err() {
        return Err(());
    }
    let mut p = Parser {
        bytes: input,
        pos: 0,
    };
    let mut ev = ParsedEvent::default();
    p.parse_object(|p, key| match key {
        b"kind" => {
            if ev.has_kind {
                return Err(());
            }
            ev.has_kind = true;
            let mut val = [0u8; 32];
            let len = p.read_small_ascii_string(&mut val)?;
            ev.kind_is_flow_behavior = len.is_some_and(|n| &val[..n] == b"flow_behavior");
            Ok(())
        }
        b"process" => {
            if ev.has_process {
                return Err(());
            }
            ev.has_process = true;
            p.parse_process(&mut ev)
        }
        b"flow" => {
            if ev.has_flow {
                return Err(());
            }
            ev.has_flow = true;
            p.parse_flow(&mut ev)
        }
        _ => p.skip_value(1),
    })?;
    p.skip_ws();
    if p.pos != p.bytes.len() {
        return Err(());
    }
    Ok(ev)
}

impl<'a> Parser<'a> {
    #[inline]
    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    #[inline]
    fn next_byte(&mut self) -> Result<u8, ()> {
        let b = *self.bytes.get(self.pos).ok_or(())?;
        self.pos += 1;
        Ok(b)
    }

    #[inline]
    fn skip_ws(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\t' | b'\r' | b'\n')) {
            self.pos += 1;
        }
    }

    #[inline]
    fn expect_byte(&mut self, expected: u8) -> Result<(), ()> {
        self.skip_ws();
        if self.next_byte()? == expected {
            Ok(())
        } else {
            Err(())
        }
    }

    fn parse_object<F>(&mut self, mut on_field: F) -> Result<(), ()>
    where
        F: FnMut(&mut Self, &[u8]) -> Result<(), ()>,
    {
        self.expect_byte(b'{')?;
        self.skip_ws();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Ok(());
        }
        let mut key_buf = [0u8; 32];
        let mut seen_keys = [([0u8; 32], 0u8); 24];
        let mut seen_count: usize = 0;
        loop {
            self.skip_ws();
            // Fail closed if any key exceeds 32 bytes (or non-ASCII escape) or if an
            // object exceeds 24 keys, so duplicate-key detection is never bypassed.
            let Some(n) = self.read_small_ascii_string(&mut key_buf)? else {
                return Err(());
            };
            let current = &key_buf[..n];
            for (prev_buf, prev_len) in &seen_keys[..seen_count] {
                if usize::from(*prev_len) == n && &prev_buf[..n] == current {
                    return Err(());
                }
            }
            if seen_count >= seen_keys.len() {
                return Err(());
            }
            seen_keys[seen_count].0[..n].copy_from_slice(current);
            seen_keys[seen_count].1 = n as u8;
            seen_count += 1;
            self.expect_byte(b':')?;
            on_field(self, &key_buf[..n])?;
            self.skip_ws();
            match self.next_byte()? {
                b',' => continue,
                b'}' => return Ok(()),
                _ => return Err(()),
            }
        }
    }

    fn parse_process(&mut self, ev: &mut ParsedEvent) -> Result<(), ()> {
        self.parse_object(|p, key| match key {
            b"category" => {
                if ev.has_process_category {
                    return Err(());
                }
                ev.has_process_category = true;
                let mut val = [0u8; 32];
                let len = p.read_small_ascii_string(&mut val)?;
                ev.process_is_browser = len.is_some_and(|n| &val[..n] == b"browser");
                Ok(())
            }
            _ => p.skip_value(2),
        })
    }

    fn parse_flow(&mut self, ev: &mut ParsedEvent) -> Result<(), ()> {
        self.parse_object(|p, key| match key {
            b"window" => {
                if ev.has_window {
                    return Err(());
                }
                ev.has_window = true;
                p.parse_window(ev)
            }
            b"peers" => {
                if ev.has_peers {
                    return Err(());
                }
                ev.has_peers = true;
                p.parse_peers(ev)
            }
            b"geo" => {
                if ev.has_geo {
                    return Err(());
                }
                ev.has_geo = true;
                p.parse_geo(ev)
            }
            b"bytes" => {
                if ev.has_bytes {
                    return Err(());
                }
                ev.has_bytes = true;
                p.parse_bytes(ev)
            }
            b"rate" => {
                if ev.has_rate {
                    return Err(());
                }
                ev.has_rate = true;
                p.parse_rate(ev)
            }
            b"hosts" => {
                if ev.has_hosts_field {
                    return Err(());
                }
                ev.has_hosts_field = true;
                ev.has_hosts = p.parse_hosts()?;
                Ok(())
            }
            _ => p.skip_value(2),
        })
    }

    fn parse_window(&mut self, ev: &mut ParsedEvent) -> Result<(), ()> {
        self.parse_object(|p, key| match key {
            b"observed_ms" => {
                if ev.has_observed_ms {
                    return Err(());
                }
                ev.observed_ms = p.read_u64()?;
                ev.has_observed_ms = true;
                Ok(())
            }
            _ => p.skip_value(3),
        })
    }

    fn parse_peers(&mut self, ev: &mut ParsedEvent) -> Result<(), ()> {
        self.parse_object(|p, key| match key {
            b"count" => {
                if ev.has_peers_count {
                    return Err(());
                }
                ev.peers_count = p.read_u64()?;
                ev.has_peers_count = true;
                Ok(())
            }
            b"new" => {
                if ev.has_peers_new {
                    return Err(());
                }
                ev.peers_new = p.read_u64()?;
                ev.has_peers_new = true;
                Ok(())
            }
            b"stun" => {
                if ev.has_peers_stun {
                    return Err(());
                }
                ev.peers_stun = p.read_u64()?;
                ev.has_peers_stun = true;
                Ok(())
            }
            b"dtls" => {
                if ev.has_peers_dtls {
                    return Err(());
                }
                ev.peers_dtls = p.read_u64()?;
                ev.has_peers_dtls = true;
                Ok(())
            }
            _ => p.skip_value(3),
        })
    }

    fn parse_geo(&mut self, ev: &mut ParsedEvent) -> Result<(), ()> {
        self.parse_object(|p, key| match key {
            b"asns" => {
                if ev.has_geo_asns {
                    return Err(());
                }
                ev.geo_asns = p.read_u64()?;
                ev.has_geo_asns = true;
                Ok(())
            }
            _ => p.skip_value(3),
        })
    }

    fn parse_bytes(&mut self, ev: &mut ParsedEvent) -> Result<(), ()> {
        self.parse_object(|p, key| match key {
            b"up" => {
                if ev.has_bytes_up {
                    return Err(());
                }
                ev.bytes_up = p.read_u64()?;
                ev.has_bytes_up = true;
                Ok(())
            }
            b"down" => {
                if ev.has_bytes_down {
                    return Err(());
                }
                ev.bytes_down = p.read_u64()?;
                ev.has_bytes_down = true;
                Ok(())
            }
            _ => p.skip_value(3),
        })
    }

    fn parse_rate(&mut self, ev: &mut ParsedEvent) -> Result<(), ()> {
        self.parse_object(|p, key| match key {
            b"up_sustained" => {
                if ev.has_rate_sustained {
                    return Err(());
                }
                ev.rate_up_sustained = p.read_u64()?;
                ev.has_rate_sustained = true;
                Ok(())
            }
            b"up_peak" => {
                if ev.has_rate_peak {
                    return Err(());
                }
                ev.rate_up_peak = p.read_u64()?;
                ev.has_rate_peak = true;
                Ok(())
            }
            _ => p.skip_value(3),
        })
    }

    fn parse_hosts(&mut self) -> Result<bool, ()> {
        self.expect_byte(b'[')?;
        self.skip_ws();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(false);
        }
        loop {
            self.skip_ws();
            self.skip_string()?;
            self.skip_ws();
            match self.next_byte()? {
                b',' => continue,
                b']' => return Ok(true),
                _ => return Err(()),
            }
        }
    }

    fn read_hex4(&mut self) -> Result<u16, ()> {
        let mut acc: u16 = 0;
        for _ in 0..4 {
            let b = self.next_byte()?;
            let nibble = match b {
                b'0'..=b'9' => u16::from(b - b'0'),
                b'a'..=b'f' => u16::from(b - b'a' + 10),
                b'A'..=b'F' => u16::from(b - b'A' + 10),
                _ => return Err(()),
            };
            acc = (acc << 4) | nibble;
        }
        Ok(acc)
    }

    fn read_small_ascii_string(&mut self, buf: &mut [u8; 32]) -> Result<Option<usize>, ()> {
        self.expect_byte(b'"')?;
        let mut len: usize = 0;
        let mut fits = true;
        loop {
            match self.next_byte()? {
                b'"' => return Ok(if fits { Some(len) } else { None }),
                b'\\' => {
                    let decoded = match self.next_byte()? {
                        b'"' => Some(b'"'),
                        b'\\' => Some(b'\\'),
                        b'/' => Some(b'/'),
                        b'b' => Some(0x08),
                        b'f' => Some(0x0C),
                        b'n' => Some(b'\n'),
                        b'r' => Some(b'\r'),
                        b't' => Some(b'\t'),
                        b'u' => {
                            let code = self.read_hex4()?;
                            if code <= 0x7F {
                                Some(code as u8)
                            } else {
                                fits = false;
                                None
                            }
                        }
                        _ => return Err(()),
                    };
                    if let Some(ch) = decoded {
                        if fits && len < buf.len() {
                            buf[len] = ch;
                            len += 1;
                        } else {
                            fits = false;
                        }
                    }
                }
                0x00..=0x1F => return Err(()),
                b => {
                    if fits && len < buf.len() {
                        buf[len] = b;
                        len += 1;
                    } else {
                        fits = false;
                    }
                }
            }
        }
    }

    fn skip_string(&mut self) -> Result<(), ()> {
        self.expect_byte(b'"')?;
        loop {
            match self.next_byte()? {
                b'"' => return Ok(()),
                b'\\' => match self.next_byte()? {
                    b'"' | b'\\' | b'/' | b'b' | b'f' | b'n' | b'r' | b't' => {}
                    b'u' => {
                        let _ = self.read_hex4()?;
                    }
                    _ => return Err(()),
                },
                0x00..=0x1F => return Err(()),
                _ => {}
            }
        }
    }

    fn read_u64(&mut self) -> Result<u64, ()> {
        self.skip_ws();
        let first = self.next_byte()?;
        if !first.is_ascii_digit() {
            return Err(());
        }
        if first == b'0' {
            if matches!(self.peek(), Some(b'0'..=b'9' | b'.' | b'e' | b'E')) {
                return Err(());
            }
            return Ok(0);
        }
        let mut val = u64::from(first - b'0');
        while let Some(b) = self.peek() {
            if b.is_ascii_digit() {
                self.pos += 1;
                val = val
                    .checked_mul(10)
                    .and_then(|v| v.checked_add(u64::from(b - b'0')))
                    .ok_or(())?;
            } else if matches!(b, b'.' | b'e' | b'E') {
                return Err(());
            } else {
                break;
            }
        }
        Ok(val)
    }

    fn skip_number(&mut self) -> Result<(), ()> {
        self.skip_ws();
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        match self.next_byte()? {
            b'0' => {
                if matches!(self.peek(), Some(b'0'..=b'9')) {
                    return Err(());
                }
            }
            b'1'..=b'9' => {
                while matches!(self.peek(), Some(b'0'..=b'9')) {
                    self.pos += 1;
                }
            }
            _ => return Err(()),
        }
        if self.peek() == Some(b'.') {
            self.pos += 1;
            if !matches!(self.next_byte()?, b'0'..=b'9') {
                return Err(());
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            self.pos += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.pos += 1;
            }
            if !matches!(self.next_byte()?, b'0'..=b'9') {
                return Err(());
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }
        Ok(())
    }

    fn skip_literal(&mut self, lit: &[u8]) -> Result<(), ()> {
        let end = self.pos.checked_add(lit.len()).ok_or(())?;
        if self.bytes.get(self.pos..end) == Some(lit) {
            self.pos = end;
            Ok(())
        } else {
            Err(())
        }
    }

    fn skip_value(&mut self, depth: usize) -> Result<(), ()> {
        if depth > MAX_JSON_DEPTH {
            return Err(());
        }
        self.skip_ws();
        match self.peek().ok_or(())? {
            b'"' => self.skip_string(),
            b'{' => {
                self.pos += 1;
                self.skip_ws();
                if self.peek() == Some(b'}') {
                    self.pos += 1;
                    return Ok(());
                }
                loop {
                    self.skip_ws();
                    self.skip_string()?;
                    self.expect_byte(b':')?;
                    self.skip_value(depth + 1)?;
                    self.skip_ws();
                    match self.next_byte()? {
                        b',' => continue,
                        b'}' => return Ok(()),
                        _ => return Err(()),
                    }
                }
            }
            b'[' => {
                self.pos += 1;
                self.skip_ws();
                if self.peek() == Some(b']') {
                    self.pos += 1;
                    return Ok(());
                }
                loop {
                    self.skip_value(depth + 1)?;
                    self.skip_ws();
                    match self.next_byte()? {
                        b',' => continue,
                        b']' => return Ok(()),
                        _ => return Err(()),
                    }
                }
            }
            b't' => self.skip_literal(b"true"),
            b'f' => self.skip_literal(b"false"),
            b'n' => self.skip_literal(b"null"),
            b'-' | b'0'..=b'9' => self.skip_number(),
            _ => Err(()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blocks_clear_pcdn_asymmetric_upload_swarm_with_host() {
        let event = concat!(
            r#"{"event_id":"e-1","flow":{"bytes":{"down":6000000,"up":90000000},"#,
            r#""geo":{"asns":20,"countries":9},"hosts":["video.example.com"],"patterns":[],"#,
            r#""peers":{"count":48,"dtls":40,"new":12,"pattern":0,"stun":45},"#,
            r#""protocols":{"dtls":40,"stun":45},"rate":{"up_peak":2400000,"up_sustained":1500000},"#,
            r#""window":{"length_ms":60000,"observed_ms":60000,"trigger":"window"}},"#,
            r#""kind":"flow_behavior","now_ms":1800000000000,"process":{"category":"browser"}}"#
        );
        assert_eq!(evaluate_event_json(event.as_bytes()), BLOCK_WITH_HOST_JSON);
    }

    #[test]
    fn blocks_clear_pcdn_asymmetric_upload_swarm_without_host() {
        let event = concat!(
            r#"{"event_id":"e-2","flow":{"bytes":{"down":6000000,"up":25000000},"#,
            r#""geo":{"asns":10,"countries":3},"hosts":[],"#,
            r#""peers":{"count":24,"dtls":18,"new":10,"pattern":0,"stun":20},"#,
            r#""protocols":{"dtls":18,"stun":20},"rate":{"up_peak":1900000,"up_sustained":700000},"#,
            r#""window":{"length_ms":60000,"observed_ms":45000,"trigger":"window"}},"#,
            r#""kind":"flow_behavior","now_ms":1800000000000,"process":{"category":"browser"}}"#
        );
        assert_eq!(evaluate_event_json(event.as_bytes()), BLOCK_NO_HOST_JSON);
    }

    #[test]
    fn alerts_on_moderate_asymmetric_upload() {
        let event = concat!(
            r#"{"event_id":"e-3","flow":{"bytes":{"down":4000000,"up":10000000},"#,
            r#""geo":{"asns":5,"countries":2},"hosts":[],"#,
            r#""peers":{"count":14,"dtls":9,"new":4,"pattern":0,"stun":10},"#,
            r#""protocols":{"dtls":9,"stun":10},"rate":{"up_peak":450000,"up_sustained":300000},"#,
            r#""window":{"length_ms":60000,"observed_ms":35000,"trigger":"window"}},"#,
            r#""kind":"flow_behavior","now_ms":1800000000000,"process":{"category":"browser"}}"#
        );
        assert_eq!(evaluate_event_json(event.as_bytes()), ALERT_NO_HOST_JSON);

        let with_host = concat!(
            r#"{"event_id":"e-3b","flow":{"bytes":{"down":4000000,"up":10000000},"#,
            r#""geo":{"asns":5,"countries":2},"hosts":["stream.example.org"],"#,
            r#""peers":{"count":14,"dtls":9,"new":4,"pattern":0,"stun":10},"#,
            r#""protocols":{"dtls":9,"stun":10},"rate":{"up_peak":450000,"up_sustained":300000},"#,
            r#""window":{"length_ms":60000,"observed_ms":35000,"trigger":"window"}},"#,
            r#""kind":"flow_behavior","now_ms":1800000000000,"process":{"category":"browser"}}"#
        );
        assert_eq!(
            evaluate_event_json(with_host.as_bytes()),
            ALERT_WITH_HOST_JSON
        );
    }

    #[test]
    fn passes_large_symmetric_webrtc_mesh_video_call() {
        // 20-peer / 6-ASN / 36 MiB symmetric WebRTC mesh video call must Pass (never Block).
        let mesh_20 = concat!(
            r#"{"event_id":"e-mesh-20","flow":{"bytes":{"down":37748736,"up":37748736},"#,
            r#""geo":{"asns":6,"countries":3},"hosts":["meet.example.com"],"#,
            r#""peers":{"count":20,"dtls":20,"new":2,"pattern":0,"stun":20},"#,
            r#""protocols":{"dtls":20,"stun":20},"rate":{"up_peak":800000,"up_sustained":600000},"#,
            r#""window":{"length_ms":60000,"observed_ms":60000,"trigger":"window"}},"#,
            r#""kind":"flow_behavior","now_ms":1800000000000,"process":{"category":"browser"}}"#
        );
        assert_eq!(evaluate_event_json(mesh_20.as_bytes()), PASS_JSON);

        // Even with high peer churn and 10 ASNs, symmetric traffic stays Pass.
        let symmetric_high_asn = concat!(
            r#"{"event_id":"e-mesh-sym","flow":{"bytes":{"down":37748736,"up":37748736},"#,
            r#""geo":{"asns":10,"countries":4},"hosts":["call.example.com"],"#,
            r#""peers":{"count":24,"dtls":24,"new":12,"pattern":0,"stun":24},"#,
            r#""protocols":{"dtls":24,"stun":24},"rate":{"up_peak":1900000,"up_sustained":700000},"#,
            r#""window":{"length_ms":60000,"observed_ms":60000,"trigger":"window"}},"#,
            r#""kind":"flow_behavior","now_ms":1800000000000,"process":{"category":"browser"}}"#
        );
        assert_eq!(
            evaluate_event_json(symmetric_high_asn.as_bytes()),
            PASS_JSON
        );
    }

    #[test]
    fn passes_high_download_streaming_and_slow_trickle() {
        // High-download normal streaming.
        let streaming = concat!(
            r#"{"event_id":"e-stream","flow":{"bytes":{"down":120000000,"up":10000000},"#,
            r#""geo":{"asns":10,"countries":4},"hosts":["cdn.example.com"],"#,
            r#""peers":{"count":24,"dtls":18,"new":10,"pattern":0,"stun":20},"#,
            r#""protocols":{"dtls":18,"stun":20},"rate":{"up_peak":350000,"up_sustained":260000},"#,
            r#""window":{"length_ms":60000,"observed_ms":60000,"trigger":"window"}},"#,
            r#""kind":"flow_behavior","now_ms":1800000000000,"process":{"category":"browser"}}"#
        );
        assert_eq!(evaluate_event_json(streaming.as_bytes()), PASS_JSON);

        // Slow trickle below 250_000 B/s must Pass even when bytes_up >= 8 MiB.
        let trickle = concat!(
            r#"{"event_id":"e-trickle","flow":{"bytes":{"down":1000000,"up":10000000},"#,
            r#""geo":{"asns":6,"countries":3},"hosts":["video.example.com"],"#,
            r#""peers":{"count":16,"dtls":10,"new":6,"pattern":0,"stun":12},"#,
            r#""protocols":{"dtls":10,"stun":12},"rate":{"up_peak":300000,"up_sustained":200000},"#,
            r#""window":{"length_ms":60000,"observed_ms":60000,"trigger":"window"}},"#,
            r#""kind":"flow_behavior","now_ms":1800000000000,"process":{"category":"browser"}}"#
        );
        assert_eq!(evaluate_event_json(trickle.as_bytes()), PASS_JSON);
    }

    #[test]
    fn handles_missing_individual_fields_safely() {
        // Missing `bytes.down` must NOT default to 0 and trigger Block or Alert.
        let missing_down = concat!(
            r#"{"event_id":"e-nodown","flow":{"bytes":{"up":90000000},"#,
            r#""geo":{"asns":20,"countries":9},"hosts":["video.example.com"],"#,
            r#""peers":{"count":48,"dtls":40,"new":12,"pattern":0,"stun":45},"#,
            r#""protocols":{"dtls":40,"stun":45},"rate":{"up_peak":2400000,"up_sustained":1500000},"#,
            r#""window":{"length_ms":60000,"observed_ms":60000,"trigger":"window"}},"#,
            r#""kind":"flow_behavior","now_ms":1800000000000,"process":{"category":"browser"}}"#
        );
        assert_eq!(evaluate_event_json(missing_down.as_bytes()), PASS_JSON);

        // Missing `rate.up_peak`: when `up_sustained` is below Block floor (600_000)
        // but above Alert floor (250_000), it must downgrade to Alert (never Block).
        let missing_peak_alert = concat!(
            r#"{"event_id":"e-nopeak-a","flow":{"bytes":{"down":2000000,"up":30000000},"#,
            r#""geo":{"asns":12,"countries":5},"hosts":[],"#,
            r#""peers":{"count":30,"dtls":24,"new":12,"pattern":0,"stun":28},"#,
            r#""protocols":{"dtls":24,"stun":28},"rate":{"up_sustained":500000},"#,
            r#""window":{"length_ms":60000,"observed_ms":60000,"trigger":"window"}},"#,
            r#""kind":"flow_behavior","now_ms":1800000000000,"process":{"category":"browser"}}"#
        );
        assert_eq!(
            evaluate_event_json(missing_peak_alert.as_bytes()),
            ALERT_NO_HOST_JSON
        );

        // Missing `rate.up_peak`: when `up_sustained >= 600_000`, Block still fires.
        let missing_peak_block = concat!(
            r#"{"event_id":"e-nopeak-b","flow":{"bytes":{"down":2000000,"up":30000000},"#,
            r#""geo":{"asns":12,"countries":5},"hosts":[],"#,
            r#""peers":{"count":30,"dtls":24,"new":12,"pattern":0,"stun":28},"#,
            r#""protocols":{"dtls":24,"stun":28},"rate":{"up_sustained":650000},"#,
            r#""window":{"length_ms":60000,"observed_ms":60000,"trigger":"window"}},"#,
            r#""kind":"flow_behavior","now_ms":1800000000000,"process":{"category":"browser"}}"#
        );
        assert_eq!(
            evaluate_event_json(missing_peak_block.as_bytes()),
            BLOCK_NO_HOST_JSON
        );

        // Missing `peers.new` must not trigger Block (downgrades to Alert).
        let missing_new = concat!(
            r#"{"event_id":"e-nonew","flow":{"bytes":{"down":2000000,"up":30000000},"#,
            r#""geo":{"asns":12,"countries":5},"hosts":[],"#,
            r#""peers":{"count":30,"dtls":24,"pattern":0,"stun":28},"#,
            r#""protocols":{"dtls":24,"stun":28},"rate":{"up_peak":2000000,"up_sustained":700000},"#,
            r#""window":{"length_ms":60000,"observed_ms":60000,"trigger":"window"}},"#,
            r#""kind":"flow_behavior","now_ms":1800000000000,"process":{"category":"browser"}}"#
        );
        assert_eq!(
            evaluate_event_json(missing_new.as_bytes()),
            ALERT_NO_HOST_JSON
        );

        // Missing `flow.geo` (no local ASN database) must Pass.
        let no_geo = concat!(
            r#"{"event_id":"e-nogeo","flow":{"bytes":{"down":1000000,"up":30000000},"#,
            r#""hosts":["video.example.com"],"#,
            r#""peers":{"count":30,"dtls":24,"new":24,"pattern":0,"stun":28},"#,
            r#""protocols":{"dtls":24,"stun":28},"rate":{"up_peak":2000000,"up_sustained":1500000},"#,
            r#""window":{"length_ms":60000,"observed_ms":60000,"trigger":"window"}},"#,
            r#""kind":"flow_behavior","now_ms":1800000000000,"process":{"category":"browser"}}"#
        );
        assert_eq!(evaluate_event_json(no_geo.as_bytes()), PASS_JSON);
    }

    #[test]
    fn passes_small_video_call_short_window_and_non_browser_full_event() {
        // Typical small SFU WebRTC call (Zoom/Meet/Discord): few peers, 1 ASN.
        let small_sfu = concat!(
            r#"{"event_id":"e-sfu","flow":{"bytes":{"down":18000000,"up":15000000},"#,
            r#""geo":{"asns":1,"countries":1},"hosts":["meet.example.com"],"#,
            r#""peers":{"count":2,"dtls":2,"new":0,"pattern":0,"stun":2},"#,
            r#""protocols":{"dtls":2,"stun":2},"rate":{"up_peak":400000,"up_sustained":260000},"#,
            r#""window":{"length_ms":60000,"observed_ms":60000,"trigger":"window"}},"#,
            r#""kind":"flow_behavior","now_ms":1800000000000,"process":{"category":"browser"}}"#
        );
        assert_eq!(evaluate_event_json(small_sfu.as_bytes()), PASS_JSON);

        // Small 6-peer mesh call: below peer threshold.
        let small_mesh = concat!(
            r#"{"event_id":"e-mesh-6","flow":{"bytes":{"down":5000000,"up":18000000},"#,
            r#""geo":{"asns":5,"countries":2},"hosts":["call.example.com"],"#,
            r#""peers":{"count":6,"dtls":6,"new":6,"pattern":0,"stun":6},"#,
            r#""protocols":{"dtls":6,"stun":6},"rate":{"up_peak":500000,"up_sustained":320000},"#,
            r#""window":{"length_ms":60000,"observed_ms":60000,"trigger":"window"}},"#,
            r#""kind":"flow_behavior","now_ms":1800000000000,"process":{"category":"browser"}}"#
        );
        assert_eq!(evaluate_event_json(small_mesh.as_bytes()), PASS_JSON);

        // Short observation window (`observed_ms < 20_000`) must Pass even with extreme pCDN counts.
        let short_window = concat!(
            r#"{"event_id":"e-short","flow":{"bytes":{"down":1000000,"up":90000000},"#,
            r#""geo":{"asns":20,"countries":9},"hosts":["video.example.com"],"#,
            r#""peers":{"count":48,"dtls":40,"new":24,"pattern":0,"stun":45},"#,
            r#""protocols":{"dtls":40,"stun":45},"rate":{"up_peak":2400000,"up_sustained":1500000},"#,
            r#""window":{"length_ms":60000,"observed_ms":15000,"trigger":"window"}},"#,
            r#""kind":"flow_behavior","now_ms":1800000000000,"process":{"category":"browser"}}"#
        );
        assert_eq!(evaluate_event_json(short_window.as_bytes()), PASS_JSON);

        // Full pCDN metrics from a non-browser process must Pass.
        let non_browser = concat!(
            r#"{"event_id":"e-nonbrowser","flow":{"bytes":{"down":1000000,"up":90000000},"#,
            r#""geo":{"asns":20,"countries":9},"hosts":[],"#,
            r#""peers":{"count":48,"dtls":40,"new":24,"pattern":0,"stun":45},"#,
            r#""protocols":{"dtls":40,"stun":45},"rate":{"up_peak":2400000,"up_sustained":1500000},"#,
            r#""window":{"length_ms":60000,"observed_ms":60000,"trigger":"window"}},"#,
            r#""kind":"flow_behavior","now_ms":1800000000000,"process":{"name":"torrent"}}"#
        );
        assert_eq!(evaluate_event_json(non_browser.as_bytes()), PASS_JSON);
    }

    #[test]
    fn rejects_duplicate_json_keys_oversized_keys_and_malformed_inputs() {
        // Duplicate key inside `bytes`.
        let dup_bytes = concat!(
            r#"{"event_id":"e-dup1","flow":{"bytes":{"down":1000,"up":90000000,"up":90000000},"#,
            r#""geo":{"asns":20,"countries":9},"hosts":[],"#,
            r#""peers":{"count":48,"dtls":40,"new":12,"pattern":0,"stun":45},"#,
            r#""protocols":{"dtls":40,"stun":45},"rate":{"up_peak":2400000,"up_sustained":1500000},"#,
            r#""window":{"length_ms":60000,"observed_ms":60000,"trigger":"window"}},"#,
            r#""kind":"flow_behavior","now_ms":1800000000000,"process":{"category":"browser"}}"#
        );
        assert_eq!(evaluate_event_json(dup_bytes.as_bytes()), PASS_JSON);

        // Duplicate top-level key (`kind`).
        let dup_root = concat!(
            r#"{"kind":"connection","kind":"flow_behavior","flow":{"bytes":{"down":1000,"up":90000000},"#,
            r#""geo":{"asns":20,"countries":9},"hosts":[],"#,
            r#""peers":{"count":48,"dtls":40,"new":12,"pattern":0,"stun":45},"#,
            r#""rate":{"up_peak":2400000,"up_sustained":1500000},"#,
            r#""window":{"length_ms":60000,"observed_ms":60000,"trigger":"window"}},"#,
            r#""process":{"category":"browser"}}"#
        );
        assert_eq!(evaluate_event_json(dup_root.as_bytes()), PASS_JSON);

        // Duplicate unknown key inside a known object.
        let dup_unknown = concat!(
            r#"{"x":1,"x":2,"flow":{"bytes":{"down":1000,"up":90000000},"#,
            r#""geo":{"asns":20,"countries":9},"hosts":[],"#,
            r#""peers":{"count":48,"dtls":40,"new":12,"pattern":0,"stun":45},"#,
            r#""rate":{"up_peak":2400000,"up_sustained":1500000},"#,
            r#""window":{"length_ms":60000,"observed_ms":60000,"trigger":"window"}},"#,
            r#""kind":"flow_behavior","process":{"category":"browser"}}"#
        );
        assert_eq!(evaluate_event_json(dup_unknown.as_bytes()), PASS_JSON);

        // Key exceeding 32 bytes fails closed to Pass (cannot bypass duplicate tracking).
        let long_key = concat!(
            r#"{"key_exceeding_thirty_two_bytes_12345":1,"flow":{"bytes":{"down":1000,"up":90000000},"#,
            r#""geo":{"asns":20,"countries":9},"hosts":[],"#,
            r#""peers":{"count":48,"dtls":40,"new":12,"pattern":0,"stun":45},"#,
            r#""rate":{"up_peak":2400000,"up_sustained":1500000},"#,
            r#""window":{"length_ms":60000,"observed_ms":60000,"trigger":"window"}},"#,
            r#""kind":"flow_behavior","process":{"category":"browser"}}"#
        );
        assert_eq!(evaluate_event_json(long_key.as_bytes()), PASS_JSON);

        // Object with > 24 keys fails closed to Pass (cannot bypass duplicate tracking).
        let too_many_keys = concat!(
            r#"{"k01":1,"k02":1,"k03":1,"k04":1,"k05":1,"k06":1,"k07":1,"k08":1,"k09":1,"k10":1,"#,
            r#""k11":1,"k12":1,"k13":1,"k14":1,"k15":1,"k16":1,"k17":1,"k18":1,"k19":1,"k20":1,"#,
            r#""k21":1,"k22":1,"flow":{"bytes":{"down":1000,"up":90000000},"#,
            r#""geo":{"asns":20,"countries":9},"hosts":[],"#,
            r#""peers":{"count":48,"dtls":40,"new":12,"pattern":0,"stun":45},"#,
            r#""rate":{"up_peak":2400000,"up_sustained":1500000},"#,
            r#""window":{"length_ms":60000,"observed_ms":60000,"trigger":"window"}},"#,
            r#""kind":"flow_behavior","process":{"category":"browser"}}"#
        );
        assert_eq!(evaluate_event_json(too_many_keys.as_bytes()), PASS_JSON);

        // Malformed payloads.
        for bad in [
            b"" as &[u8],
            b"{",
            b"[]",
            b"{\"kind\":\"flow_behavior\"} trailing",
            b"{\"kind\":\"connection\"}",
            b"\xff\xfe",
            b"{\"a\":[[[[[[[[[[[[[[[[[[1]]]]]]]]]]]]]]]]]]}",
        ] {
            assert_eq!(evaluate_event_json(bad), PASS_JSON);
        }
    }

    #[test]
    fn embedded_manifest_sanity() {
        let manifest = include_str!("../charm-manifest.toml");
        assert!(manifest.contains("schema = 1"));
        assert!(manifest.contains("name = \"browser-p2p-guard\""));
        assert!(manifest.contains("kind = \"flow_behavior\""));
        assert!(manifest.contains("prefilter = [\"app_category:browser\"]"));
    }
}
