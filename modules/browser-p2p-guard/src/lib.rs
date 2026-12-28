//! Official Kirika `flow_behavior` WASM Charm: `browser-p2p-guard`.
//!
//! Detects and blocks browser-based WebRTC/P2P background upload swarms (pCDN)
//! while permitting normal web browsing, downloads, and video calls (Zoom, Meet,
//! Discord, etc.).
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
// Conservative Anti-pCDN Scoring Policy
// ---------------------------------------------------------------------------

const MIB: u64 = 1024 * 1024;
const MIN_OBSERVED_MS: u64 = 20_000;
const MIN_ALERT_BYTES_UP: u64 = 8 * MIB;
const MIN_BLOCK_BYTES_UP: u64 = 15 * MIB;

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
struct ParsedEvent {
    kind_is_flow_behavior: bool,
    process_is_browser: bool,
    has_window: bool,
    observed_ms: u64,
    has_peers: bool,
    peers_count: u64,
    peers_stun: u64,
    peers_dtls: u64,
    has_geo_asns: bool,
    geo_asns: u64,
    has_bytes: bool,
    bytes_up: u64,
    bytes_down: u64,
    has_rate: bool,
    rate_up_sustained: u64,
    rate_up_peak: u64,
    has_hosts: bool,
}

/// Evaluate a Kirika canonical `flow_behavior` JSON event and return a static
/// verdict JSON string (`"{}"`, Alert, or Block).
///
/// Fail-safe: any malformed JSON, missing required metric, non-browser process,
/// or unsupported event kind returns `"{}"` (Pass).
pub fn evaluate_event_json(input: &[u8]) -> &'static str {
    match parse_event(input) {
        Ok(ev) => evaluate_parsed(ev),
        Err(()) => PASS_JSON,
    }
}

fn evaluate_parsed(ev: ParsedEvent) -> &'static str {
    // Hard prerequisites: browser `flow_behavior` event with all required metric groups
    // present (also guarantees every emitted evidence reference resolves in Core).
    if !ev.kind_is_flow_behavior
        || !ev.process_is_browser
        || !ev.has_window
        || !ev.has_peers
        || !ev.has_geo_asns
        || !ev.has_bytes
        || !ev.has_rate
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

    // Asymmetric upload check: separates pCDN background upload swarms from normal
    // browser downloads and symmetric video calls.
    if ev.bytes_up < MIN_ALERT_BYTES_UP {
        return PASS_JSON;
    }
    if u128::from(ev.bytes_up) * 2 < u128::from(ev.bytes_down) {
        return PASS_JSON;
    }

    // Block verdict: high-confidence browser pCDN upload swarm.
    let block_standard = ev.peers_count >= 20
        && stun_or_dtls >= 12
        && ev.geo_asns >= 6
        && (ev.rate_up_sustained >= 500_000 || ev.rate_up_peak >= 1_500_000)
        && ev.bytes_up >= MIN_BLOCK_BYTES_UP
        && ev.bytes_up >= ev.bytes_down;

    let block_extreme = ev.peers_count >= 30
        && stun_or_dtls >= 12
        && ev.geo_asns >= 8
        && ev.rate_up_sustained >= 1_000_000;

    if block_standard || block_extreme {
        return if ev.has_hosts {
            BLOCK_WITH_HOST_JSON
        } else {
            BLOCK_NO_HOST_JSON
        };
    }

    // Alert verdict: moderate suspicious browser P2P upload swarm.
    if ev.geo_asns >= 4 && (ev.rate_up_sustained >= 200_000 || ev.bytes_up >= MIN_ALERT_BYTES_UP) {
        return if ev.has_hosts {
            ALERT_WITH_HOST_JSON
        } else {
            ALERT_NO_HOST_JSON
        };
    }

    PASS_JSON
}

// ---------------------------------------------------------------------------
// Zero-Allocation, Zero-Panic RFC 8259 JSON Parser (bounded nesting depth)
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
        Some(b"kind") => {
            let mut val = [0u8; 32];
            let len = p.read_small_ascii_string(&mut val)?;
            ev.kind_is_flow_behavior = len.is_some_and(|n| &val[..n] == b"flow_behavior");
            Ok(())
        }
        Some(b"process") => p.parse_process(&mut ev),
        Some(b"flow") => p.parse_flow(&mut ev),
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
        F: FnMut(&mut Self, Option<&[u8]>) -> Result<(), ()>,
    {
        self.expect_byte(b'{')?;
        self.skip_ws();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Ok(());
        }
        let mut key_buf = [0u8; 32];
        loop {
            self.skip_ws();
            let key_len = self.read_small_ascii_string(&mut key_buf)?;
            self.expect_byte(b':')?;
            let key_slice = key_len.map(|n| &key_buf[..n]);
            on_field(self, key_slice)?;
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
            Some(b"category") => {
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
            Some(b"window") => p.parse_window(ev),
            Some(b"peers") => p.parse_peers(ev),
            Some(b"geo") => p.parse_geo(ev),
            Some(b"bytes") => p.parse_bytes(ev),
            Some(b"rate") => p.parse_rate(ev),
            Some(b"hosts") => {
                ev.has_hosts = p.parse_hosts()?;
                Ok(())
            }
            _ => p.skip_value(2),
        })
    }

    fn parse_window(&mut self, ev: &mut ParsedEvent) -> Result<(), ()> {
        self.parse_object(|p, key| match key {
            Some(b"observed_ms") => {
                ev.observed_ms = p.read_u64()?;
                ev.has_window = true;
                Ok(())
            }
            _ => p.skip_value(3),
        })
    }

    fn parse_peers(&mut self, ev: &mut ParsedEvent) -> Result<(), ()> {
        self.parse_object(|p, key| match key {
            Some(b"count") => {
                ev.peers_count = p.read_u64()?;
                ev.has_peers = true;
                Ok(())
            }
            Some(b"stun") => {
                ev.peers_stun = p.read_u64()?;
                Ok(())
            }
            Some(b"dtls") => {
                ev.peers_dtls = p.read_u64()?;
                Ok(())
            }
            _ => p.skip_value(3),
        })
    }

    fn parse_geo(&mut self, ev: &mut ParsedEvent) -> Result<(), ()> {
        self.parse_object(|p, key| match key {
            Some(b"asns") => {
                ev.geo_asns = p.read_u64()?;
                ev.has_geo_asns = true;
                Ok(())
            }
            _ => p.skip_value(3),
        })
    }

    fn parse_bytes(&mut self, ev: &mut ParsedEvent) -> Result<(), ()> {
        self.parse_object(|p, key| match key {
            Some(b"up") => {
                ev.bytes_up = p.read_u64()?;
                ev.has_bytes = true;
                Ok(())
            }
            Some(b"down") => {
                ev.bytes_down = p.read_u64()?;
                Ok(())
            }
            _ => p.skip_value(3),
        })
    }

    fn parse_rate(&mut self, ev: &mut ParsedEvent) -> Result<(), ()> {
        self.parse_object(|p, key| match key {
            Some(b"up_sustained") => {
                ev.rate_up_sustained = p.read_u64()?;
                ev.has_rate = true;
                Ok(())
            }
            Some(b"up_peak") => {
                ev.rate_up_peak = p.read_u64()?;
                ev.has_rate = true;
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
        let mut non_empty = false;
        loop {
            self.skip_ws();
            self.skip_string()?;
            non_empty = true;
            self.skip_ws();
            match self.next_byte()? {
                b',' => continue,
                b']' => return Ok(non_empty),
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
    fn blocks_heavy_pcdn_upload_swarm_with_host() {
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
    fn blocks_heavy_pcdn_upload_swarm_without_host_when_hosts_empty() {
        let event = concat!(
            r#"{"event_id":"e-2","flow":{"bytes":{"down":5000000,"up":25000000},"#,
            r#""geo":{"asns":8,"countries":3},"hosts":[],"#,
            r#""peers":{"count":24,"dtls":18,"new":10,"pattern":0,"stun":20},"#,
            r#""protocols":{"dtls":18,"stun":20},"rate":{"up_peak":1600000,"up_sustained":600000},"#,
            r#""window":{"length_ms":60000,"observed_ms":45000,"trigger":"window"}},"#,
            r#""kind":"flow_behavior","now_ms":1800000000000,"process":{"category":"browser"}}"#
        );
        assert_eq!(evaluate_event_json(event.as_bytes()), BLOCK_NO_HOST_JSON);
    }

    #[test]
    fn blocks_extreme_high_rate_swarm_even_with_higher_download() {
        let event = concat!(
            r#"{"event_id":"e-3","flow":{"bytes":{"down":90000000,"up":65000000},"#,
            r#""geo":{"asns":10,"countries":4},"hosts":["stream.example.org"],"#,
            r#""peers":{"count":35,"dtls":28,"new":15,"pattern":0,"stun":30},"#,
            r#""protocols":{"dtls":28,"stun":30},"rate":{"up_peak":1800000,"up_sustained":1100000},"#,
            r#""window":{"length_ms":60000,"observed_ms":60000,"trigger":"window"}},"#,
            r#""kind":"flow_behavior","now_ms":1800000000000,"process":{"category":"browser"}}"#
        );
        assert_eq!(evaluate_event_json(event.as_bytes()), BLOCK_WITH_HOST_JSON);
    }

    #[test]
    fn alerts_on_moderate_suspicious_swarm() {
        let event = concat!(
            r#"{"event_id":"e-4","flow":{"bytes":{"down":12000000,"up":10000000},"#,
            r#""geo":{"asns":5,"countries":2},"hosts":[],"#,
            r#""peers":{"count":14,"dtls":9,"new":4,"pattern":0,"stun":10},"#,
            r#""protocols":{"dtls":9,"stun":10},"rate":{"up_peak":450000,"up_sustained":250000},"#,
            r#""window":{"length_ms":60000,"observed_ms":35000,"trigger":"window"}},"#,
            r#""kind":"flow_behavior","now_ms":1800000000000,"process":{"category":"browser"}}"#
        );
        assert_eq!(evaluate_event_json(event.as_bytes()), ALERT_NO_HOST_JSON);
    }

    #[test]
    fn passes_video_call_with_sfu_or_small_mesh() {
        // Typical Zoom/Meet/Discord WebRTC call: few peers, 1-2 ASNs.
        let sfu = concat!(
            r#"{"event_id":"e-5","flow":{"bytes":{"down":18000000,"up":15000000},"#,
            r#""geo":{"asns":1,"countries":1},"hosts":["meet.example.com"],"#,
            r#""peers":{"count":2,"dtls":2,"new":0,"pattern":0,"stun":2},"#,
            r#""protocols":{"dtls":2,"stun":2},"rate":{"up_peak":400000,"up_sustained":260000},"#,
            r#""window":{"length_ms":60000,"observed_ms":60000,"trigger":"window"}},"#,
            r#""kind":"flow_behavior","now_ms":1800000000000,"process":{"category":"browser"}}"#
        );
        assert_eq!(evaluate_event_json(sfu.as_bytes()), PASS_JSON);

        // 6-person WebRTC mesh call: below peer threshold.
        let mesh = concat!(
            r#"{"event_id":"e-6","flow":{"bytes":{"down":20000000,"up":18000000},"#,
            r#""geo":{"asns":5,"countries":2},"hosts":["call.example.com"],"#,
            r#""peers":{"count":6,"dtls":6,"new":0,"pattern":0,"stun":6},"#,
            r#""protocols":{"dtls":6,"stun":6},"rate":{"up_peak":500000,"up_sustained":320000},"#,
            r#""window":{"length_ms":60000,"observed_ms":60000,"trigger":"window"}},"#,
            r#""kind":"flow_behavior","now_ms":1800000000000,"process":{"category":"browser"}}"#
        );
        assert_eq!(evaluate_event_json(mesh.as_bytes()), PASS_JSON);
    }

    #[test]
    fn passes_normal_download_and_short_windows_and_missing_geo() {
        // Download-heavy traffic (bytes.up * 2 < bytes.down).
        let download = concat!(
            r#"{"event_id":"e-7","flow":{"bytes":{"down":120000000,"up":10000000},"#,
            r#""geo":{"asns":10,"countries":4},"hosts":["cdn.example.com"],"#,
            r#""peers":{"count":24,"dtls":18,"new":6,"pattern":0,"stun":20},"#,
            r#""protocols":{"dtls":18,"stun":20},"rate":{"up_peak":300000,"up_sustained":180000},"#,
            r#""window":{"length_ms":60000,"observed_ms":60000,"trigger":"window"}},"#,
            r#""kind":"flow_behavior","now_ms":1800000000000,"process":{"category":"browser"}}"#
        );
        assert_eq!(evaluate_event_json(download.as_bytes()), PASS_JSON);

        // Observed window shorter than 20s.
        let short_win = concat!(
            r#"{"event_id":"e-8","flow":{"bytes":{"down":1000000,"up":30000000},"#,
            r#""geo":{"asns":12,"countries":5},"hosts":["video.example.com"],"#,
            r#""peers":{"count":30,"dtls":24,"new":24,"pattern":0,"stun":28},"#,
            r#""protocols":{"dtls":24,"stun":28},"rate":{"up_peak":2000000,"up_sustained":1500000},"#,
            r#""window":{"length_ms":60000,"observed_ms":15000,"trigger":"window"}},"#,
            r#""kind":"flow_behavior","now_ms":1800000000000,"process":{"category":"browser"}}"#
        );
        assert_eq!(evaluate_event_json(short_win.as_bytes()), PASS_JSON);

        // No local GeoIP/ASN database (`flow.geo` absent).
        let no_geo = concat!(
            r#"{"event_id":"e-9","flow":{"bytes":{"down":1000000,"up":30000000},"#,
            r#""hosts":["video.example.com"],"#,
            r#""peers":{"count":30,"dtls":24,"new":24,"pattern":0,"stun":28},"#,
            r#""protocols":{"dtls":24,"stun":28},"rate":{"up_peak":2000000,"up_sustained":1500000},"#,
            r#""window":{"length_ms":60000,"observed_ms":60000,"trigger":"window"}},"#,
            r#""kind":"flow_behavior","now_ms":1800000000000,"process":{"category":"browser"}}"#
        );
        assert_eq!(evaluate_event_json(no_geo.as_bytes()), PASS_JSON);
    }

    #[test]
    fn passes_non_browser_and_malformed_inputs() {
        let non_browser = concat!(
            r#"{"event_id":"e-10","flow":{"bytes":{"down":1000000,"up":90000000},"#,
            r#""geo":{"asns":20,"countries":9},"hosts":[],"#,
            r#""peers":{"count":48,"dtls":40,"new":12,"pattern":0,"stun":45},"#,
            r#""protocols":{"dtls":40,"stun":45},"rate":{"up_peak":2400000,"up_sustained":1500000},"#,
            r#""window":{"length_ms":60000,"observed_ms":60000,"trigger":"window"}},"#,
            r#""kind":"flow_behavior","now_ms":1800000000000,"process":{"name":"torrent"}}"#
        );
        assert_eq!(evaluate_event_json(non_browser.as_bytes()), PASS_JSON);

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
