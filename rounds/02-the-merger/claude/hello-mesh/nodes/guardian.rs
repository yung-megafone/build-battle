//! guardian.rs — the Rust node of hello-mesh.
//!
//! I am the Rust guardian. The borrow checker vouches for my memory, and I
//! STILL put canaries around my secrets and audit them every 200 ms, because
//! a compile-time guarantee is just a promise, and promises are how they get
//! you. I implement SHA-256 myself (std only, no crates, no network, no
//! strangers), test it against published vectors before trusting it, and then
//! watch every other node in the mesh. My share of the greeting stays locked
//! away unless every single peer checks out. If one doesn't: no hello.
//!
//! Protocol, roles, and failure handling are documented in README.md.

use std::io::{self, BufRead, Write};
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, UdpSocket};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, TryRecvError};
use std::thread;
use std::time::{Duration, Instant};

const LANG: &str = "Rust";
const G_LEN: usize = 13;
const CANARY_LEN: usize = 16;
const MSG_CAP: usize = 1500;
const STALL: f64 = 0.6;

static SIG_TERM: AtomicBool = AtomicBool::new(false);
static SIG_TAMPER: AtomicBool = AtomicBool::new(false);
static SIG_LIE: AtomicBool = AtomicBool::new(false);

// ---------------------------------------------------------------------------
// The handful of libc calls std doesn't expose. std already links libc.
// ---------------------------------------------------------------------------
mod sys {
    extern "C" {
        pub fn signal(signum: i32, handler: usize) -> usize;
        pub fn getppid() -> i32;
        #[cfg(target_os = "linux")]
        pub fn prctl(option: i32, arg2: u64, arg3: u64, arg4: u64, arg5: u64) -> i32;
    }
    pub const SIGINT: i32 = 2;
    pub const SIGTERM: i32 = 15;
    #[cfg(target_os = "linux")]
    pub const SIGKILL: i32 = 9;
    #[cfg(target_os = "linux")]
    pub const SIGUSR1: i32 = 10;
    #[cfg(target_os = "linux")]
    pub const SIGUSR2: i32 = 12;
    #[cfg(not(target_os = "linux"))]
    pub const SIGUSR1: i32 = 30;
    #[cfg(not(target_os = "linux"))]
    pub const SIGUSR2: i32 = 31;
    pub const SIG_IGN: usize = 1;
    #[cfg(target_os = "linux")]
    pub const PR_SET_PDEATHSIG: i32 = 1;
}

extern "C" fn on_term(_: i32) {
    SIG_TERM.store(true, Ordering::SeqCst);
}
extern "C" fn on_usr1(_: i32) {
    SIG_TAMPER.store(true, Ordering::SeqCst);
}
extern "C" fn on_usr2(_: i32) {
    SIG_LIE.store(true, Ordering::SeqCst);
}

fn parent_pid() -> i64 {
    unsafe { sys::getppid() as i64 }
}

// ---------------------------------------------------------------------------
// SHA-256 (FIPS 180-4), hand-rolled, independently of the C sentry's
// ---------------------------------------------------------------------------
const K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

struct Sha256 {
    h: [u32; 8],
    buf: [u8; 64],
    blen: usize,
    total: u64,
}

impl Sha256 {
    fn new() -> Self {
        Sha256 {
            h: [
                0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
                0x5be0cd19,
            ],
            buf: [0u8; 64],
            blen: 0,
            total: 0,
        }
    }

    fn compress(&mut self, p: &[u8; 64]) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([p[4 * i], p[4 * i + 1], p[4 * i + 2], p[4 * i + 3]]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let mut v = self.h;
        for i in 0..64 {
            let (a, b, c, d, e, f, g, h) = (v[0], v[1], v[2], v[3], v[4], v[5], v[6], v[7]);
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ (!e & g);
            let t1 = h
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            v = [t1.wrapping_add(t2), a, b, c, d.wrapping_add(t1), e, f, g];
        }
        for i in 0..8 {
            self.h[i] = self.h[i].wrapping_add(v[i]);
        }
    }

    fn update(&mut self, mut d: &[u8]) {
        self.total = self.total.wrapping_add(d.len() as u64);
        while !d.is_empty() {
            let take = std::cmp::min(64 - self.blen, d.len());
            self.buf[self.blen..self.blen + take].copy_from_slice(&d[..take]);
            self.blen += take;
            d = &d[take..];
            if self.blen == 64 {
                let block = self.buf;
                self.compress(&block);
                self.blen = 0;
            }
        }
    }

    fn finish(mut self) -> [u8; 32] {
        let bits = self.total.wrapping_mul(8);
        self.update(&[0x80]);
        while self.blen != 56 {
            self.update(&[0]);
        }
        self.update(&bits.to_be_bytes());
        let mut out = [0u8; 32];
        for i in 0..8 {
            out[4 * i..4 * i + 4].copy_from_slice(&self.h[i].to_be_bytes());
        }
        out
    }
}

fn sha256(d: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(d);
    h.finish()
}

fn hmac_sha256(key: &[u8], msg: &[u8]) -> [u8; 32] {
    let mut k0 = [0u8; 64];
    if key.len() > 64 {
        k0[..32].copy_from_slice(&sha256(key));
    } else {
        k0[..key.len()].copy_from_slice(key);
    }
    let mut ipad = [0u8; 64];
    let mut opad = [0u8; 64];
    for i in 0..64 {
        ipad[i] = k0[i] ^ 0x36;
        opad[i] = k0[i] ^ 0x5c;
    }
    let mut inner = Sha256::new();
    inner.update(&ipad);
    inner.update(msg);
    let ih = inner.finish();
    let mut outer = Sha256::new();
    outer.update(&opad);
    outer.update(&ih);
    outer.finish()
}

/// Constant-time equality, because of course.
fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for i in 0..a.len() {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

fn to_hex(d: &[u8]) -> String {
    const HX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(d.len() * 2);
    for &b in d {
        s.push(HX[(b >> 4) as usize] as char);
        s.push(HX[(b & 15) as usize] as char);
    }
    s
}

fn from_hex(s: &str, n: usize) -> Option<Vec<u8>> {
    let b = s.as_bytes();
    if b.len() != 2 * n {
        return None;
    }
    fn val(c: u8) -> Option<u8> {
        match c {
            b'0'..=b'9' => Some(c - b'0'),
            b'a'..=b'f' => Some(c - b'a' + 10),
            b'A'..=b'F' => Some(c - b'A' + 10),
            _ => None,
        }
    }
    let mut out = Vec::with_capacity(n);
    for i in 0..n {
        out.push((val(b[2 * i])? << 4) | val(b[2 * i + 1])?);
    }
    Some(out)
}

fn zeroize(buf: &mut [u8]) {
    for b in buf.iter_mut() {
        unsafe { std::ptr::write_volatile(b, 0) };
    }
}

fn run_kats() -> Result<(), &'static str> {
    let check = |m: &[u8], want: &str| to_hex(&sha256(m)) == want;
    if !check(b"", "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855") {
        return Err("sha256-empty");
    }
    if !check(b"abc", "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad") {
        return Err("sha256-abc");
    }
    if !check(
        b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq",
        "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1",
    ) {
        return Err("sha256-448bit");
    }
    if to_hex(&hmac_sha256(b"Jefe", b"what do ya want for nothing?"))
        != "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
    {
        return Err("hmac-rfc4231-2");
    }
    if to_hex(&hmac_sha256(
        &[0xaau8; 131],
        b"Test Using Larger Than Block-Size Key - Hash Key First",
    )) != "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54"
    {
        return Err("hmac-rfc4231-6");
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Output: stdout is my line to the UI. If it breaks, the UI is gone, so am I.
// ---------------------------------------------------------------------------
fn out_line(s: &str) {
    let stdout = io::stdout();
    let mut lock = stdout.lock();
    if writeln!(lock, "{}", s).is_err() || lock.flush().is_err() {
        std::process::exit(0);
    }
}

macro_rules! log {
    ($($t:tt)*) => { out_line(&format!("LOG {}", format!($($t)*))) };
}

// ---------------------------------------------------------------------------
// Node state
// ---------------------------------------------------------------------------
#[derive(Clone, Copy, PartialEq)]
enum St {
    Ok,
    Wait,
    Late,
    Dead,
    Tamper,
}

impl St {
    fn name(self) -> &'static str {
        match self {
            St::Ok => "OK",
            St::Wait => "WAIT",
            St::Late => "LATE",
            St::Dead => "DEAD",
            St::Tamper => "TAMPER",
        }
    }
}

struct Peer {
    name: String,
    commit: [u8; 32],
    port: u16,
    heard: bool,
    last_seen: f64,
    last_seq: u64,
    tampered: Option<String>,
    consent: bool,
    share: [u8; G_LEN],
    have_share: bool,
    share_at: f64,
    last_status: Option<St>,
}

// Vault layout: [canary][integrity copy][canary][release share][canary]
const V_C1: usize = 0;
const V_INTEG: usize = CANARY_LEN;
const V_C2: usize = CANARY_LEN + G_LEN;
const V_SHARE: usize = 2 * CANARY_LEN + G_LEN;
const V_C3: usize = 2 * CANARY_LEN + 2 * G_LEN;
const V_SIZE: usize = 3 * CANARY_LEN + 2 * G_LEN;

struct Cfg {
    epoch: u64,
    key: [u8; 32],
    pexp: [u8; 32],
    share: [u8; G_LEN],
    ui: String,
    nodes: Vec<(String, [u8; 32])>,
    beat: f64,
    late: f64,
    dead: f64,
    ttl: f64,
    orphan: f64,
    alarm: f64,
    cert: u32,
    challenge: Vec<u8>,
    xgen: u64,
    xkey: Option<[u8; 32]>,
    xpeers: Option<Vec<XPeer>>,
}

struct Node {
    cfg: Cfg,
    peers: Vec<Peer>,
    me: usize,
    ui: usize,
    vault: [u8; V_SIZE],
    canary: [u8; CANARY_LEN],
    sock: UdpSocket,
    seq: u64,
    clean: u32,
    consent: bool,
    recon_fail: bool,
    liar: bool,
    alarm_until: f64,
    alarm_why: String,
    reason: String,
    start: Instant,
    t0: f64,
    ppid: i64,
    xm: Option<Xm>,
}

fn arr32(v: &[u8]) -> [u8; 32] {
    let mut a = [0u8; 32];
    a.copy_from_slice(v);
    a
}

fn parse_config(line: &str, myname: &str) -> Option<Cfg> {
    let rest = line.strip_prefix("CONFIG ")?;
    let mut cfg = Cfg {
        epoch: 0,
        key: [0; 32],
        pexp: [0; 32],
        share: [0; G_LEN],
        ui: String::new(),
        nodes: Vec::new(),
        beat: 0.2,
        late: 0.7,
        dead: 1.5,
        ttl: 0.8,
        orphan: 15.0,
        alarm: 3.0,
        cert: 5,
        challenge: Vec::new(),
        xgen: 0,
        xkey: None,
        xpeers: None,
    };
    let (mut gk, mut gp, mut gs, mut gn) = (false, false, false, false);
    for tok in rest.split(' ') {
        let mut kv = tok.splitn(2, '=');
        let k = kv.next().unwrap_or("");
        let v = match kv.next() {
            Some(v) => v,
            None => continue,
        };
        let ms = |v: &str| v.parse::<f64>().ok().map(|x| x / 1000.0);
        match k {
            "name" => {
                if v != myname {
                    return None;
                }
            }
            "epoch" => cfg.epoch = v.parse().ok()?,
            "key" => {
                cfg.key = arr32(&from_hex(v, 32)?);
                gk = true
            }
            "pexp" => {
                cfg.pexp = arr32(&from_hex(v, 32)?);
                gp = true
            }
            "share" => {
                cfg.share.copy_from_slice(&from_hex(v, G_LEN)?);
                gs = true
            }
            "ui" => cfg.ui = v.to_string(),
            "nodes" => {
                for ent in v.split(',') {
                    let mut p = ent.splitn(2, ':');
                    let n = p.next()?.to_string();
                    let c = arr32(&from_hex(p.next()?, 32)?);
                    if n.is_empty() || n.len() > 15 {
                        return None;
                    }
                    cfg.nodes.push((n, c));
                }
                gn = cfg.nodes.len() >= 3;
            }
            "beat" => cfg.beat = ms(v)?,
            "late" => cfg.late = ms(v)?,
            "dead" => cfg.dead = ms(v)?,
            "ttl" => cfg.ttl = ms(v)?,
            "orphan" => cfg.orphan = ms(v)?,
            "alarm" => cfg.alarm = ms(v)?,
            "cert" => cfg.cert = v.parse().ok()?,
            "xgen" => cfg.xgen = v.parse().ok()?,
            "xkey" => cfg.xkey = Some(arr32(&from_hex(v, 32)?)),
            "xpeers" => cfg.xpeers = Some(parse_xpeers(v)?),
            "challenge" => {
                if v.len() % 2 != 0 || v.is_empty() || v.len() > 128 {
                    return None;
                }
                cfg.challenge = from_hex(v, v.len() / 2)?;
            }
            _ => {}
        }
    }
    if !(gk && gp && gs && gn) || cfg.challenge.is_empty() {
        return None;
    }
    if cfg.beat <= 0.0 || cfg.late <= cfg.beat || cfg.dead <= cfg.late || cfg.cert < 1 {
        return None;
    }
    Some(cfg)
}

/// I derive the greeting myself, from a byte-string literal, and refuse to
/// participate if the dealer's digest disagrees with my derivation.
fn derive_greeting() -> [u8; G_LEN] {
    let mut g = [0u8; G_LEN];
    g.copy_from_slice(b"Hello, World!");
    g
}

fn random_bytes(out: &mut [u8]) {
    use std::io::Read;
    let ok = std::fs::File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(out))
        .is_ok();
    if !ok {
        let mut x = Instant::now().elapsed().as_nanos() as u64 ^ ((std::process::id() as u64) << 32) ^ 0x9e3779b97f4a7c15;
        for b in out.iter_mut() {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            *b = x as u8;
        }
    }
}

impl Node {
    fn now(&self) -> f64 {
        self.start.elapsed().as_secs_f64()
    }

    fn bye(&mut self, why: &str, code: i32) -> ! {
        zeroize(&mut self.vault);
        zeroize(&mut self.cfg.key);
        out_line(&format!("BYE {}", why));
        std::process::exit(code);
    }

    fn find(&self, name: &str) -> Option<usize> {
        self.peers.iter().position(|p| p.name == name)
    }

    fn canaries_intact(&self) -> bool {
        ct_eq(&self.vault[V_C1..V_C1 + CANARY_LEN], &self.canary)
            && ct_eq(&self.vault[V_C2..V_C2 + CANARY_LEN], &self.canary)
            && ct_eq(&self.vault[V_C3..V_C3 + CANARY_LEN], &self.canary)
    }

    fn status(&self, i: usize, now: f64) -> St {
        let p = &self.peers[i];
        if p.tampered.is_some() {
            return St::Tamper;
        }
        if !p.heard {
            return St::Wait;
        }
        let age = now - p.last_seen;
        if age > self.cfg.dead {
            St::Dead
        } else if age > self.cfg.late {
            St::Late
        } else {
            St::Ok
        }
    }

    fn raise_alarm(&mut self, now: f64, why: String) {
        log!("ALARM: {}. Withholding my share and re-certifying everyone from scratch.", why);
        self.alarm_why = why;
        self.alarm_until = now + self.cfg.alarm;
    }

    fn mark_tampered(&mut self, i: usize, why: &str) {
        if self.peers[i].tampered.is_some() {
            return;
        }
        let name = self.peers[i].name.clone();
        log!("{} is TAMPERED ({}). I will never trust {} again this epoch.", name, why, name);
        let p = &mut self.peers[i];
        p.tampered = Some(why.to_string());
        p.have_share = false;
        zeroize(&mut p.share);
    }

    fn handle_packet(&mut self, raw: &[u8], from: SocketAddr, now: f64) {
        let from_port = match from {
            SocketAddr::V4(a) if *a.ip() == Ipv4Addr::LOCALHOST => a.port(),
            _ => {
                self.raise_alarm(now, "packet from non-loopback address".to_string());
                return;
            }
        };
        let text = match std::str::from_utf8(raw) {
            Ok(t) => t,
            Err(_) => {
                self.raise_alarm(now, "non-UTF-8 packet".to_string());
                return;
            }
        };
        if self.xm.is_some() && text.starts_with("XM1|") {
            self.handle_xm(text, from_port, now);
            return;
        }
        let bar = match text.rfind('|') {
            Some(b) => b,
            None => {
                self.raise_alarm(now, "malformed packet".to_string());
                return;
            }
        };
        let (body, mac_hex) = (&text[..bar], &text[bar + 1..]);
        let claimed = body.split('|').nth(2).unwrap_or("?").chars().take(15).collect::<String>();
        let want = hmac_sha256(&self.cfg.key, body.as_bytes());
        let good = match from_hex(mac_hex, 32) {
            Some(got) => ct_eq(&got, &want),
            None => false,
        };
        if !good {
            self.raise_alarm(now, format!("FORGED packet claiming to be '{}' (bad HMAC)", claimed));
            return;
        }
        let f: Vec<&str> = body.split('|').collect();
        if f.len() != 11 || f[0] != "HB1" {
            self.raise_alarm(now, "authenticated but malformed packet".to_string());
            return;
        }
        if f[1].parse::<u64>().ok() != Some(self.cfg.epoch) {
            return; // a ghost from a previous epoch
        }
        let s = match self.find(f[2]) {
            Some(s) if s != self.me => s,
            _ => {
                self.raise_alarm(now, format!("packet from unknown or impossible sender '{}'", claimed));
                return;
            }
        };
        if from_port != self.peers[s].port {
            let (n, p) = (self.peers[s].name.clone(), self.peers[s].port);
            self.raise_alarm(now, format!("'{}' spoke from the wrong port ({}, expected {})", n, from_port, p));
            return;
        }
        let seq: u64 = f[3].parse().unwrap_or(0);
        if self.peers[s].heard && seq <= self.peers[s].last_seq {
            let (n, l) = (self.peers[s].name.clone(), self.peers[s].last_seq);
            self.raise_alarm(now, format!("REPLAYED packet from '{}' (seq {} <= {})", n, seq, l));
            return;
        }
        {
            let p = &mut self.peers[s];
            p.heard = true;
            p.last_seen = now;
            p.last_seq = seq;
        }
        let want_pdig = to_hex(&self.cfg.pexp);
        let want_sdig = to_hex(&self.peers[s].commit);
        if s == self.ui {
            if f[5] != "-" {
                self.mark_tampered(s, "ui-claims-a-payload");
            }
        } else if f[5] != want_pdig {
            self.mark_tampered(s, "integrity-digest");
        }
        if f[6] != want_sdig {
            self.mark_tampered(s, "share-digest");
        }
        if f[7] == "1" && self.peers[s].tampered.is_none() {
            let sh = match from_hex(f[8], G_LEN) {
                Some(sh) => sh,
                None => {
                    self.mark_tampered(s, "share-encoding");
                    return;
                }
            };
            // Never trust what a peer SAYS its share hashes to. Hash the actual bytes.
            if !ct_eq(&sha256(&sh), &self.peers[s].commit) {
                self.mark_tampered(s, "share-bytes");
                return;
            }
            let p = &mut self.peers[s];
            p.share.copy_from_slice(&sh);
            p.have_share = true;
            p.share_at = now;
            p.consent = true;
        } else {
            let p = &mut self.peers[s];
            p.consent = false;
            p.have_share = false;
            zeroize(&mut p.share);
        }
    }

    fn evaluate(&mut self, now: f64) {
        let mut why = String::new();
        if now < self.alarm_until {
            why = format!("ALARM {}", self.alarm_why);
        }
        if !self.liar && why.is_empty() {
            if !self.canaries_intact() {
                why = "SELF canary breach in my vault".to_string();
            } else if !ct_eq(&sha256(&self.vault[V_INTEG..V_INTEG + G_LEN]), &self.cfg.pexp) {
                why = "SELF integrity copy corrupt".to_string();
            } else if !ct_eq(&sha256(&self.vault[V_SHARE..V_SHARE + G_LEN]), &self.peers[self.me].commit) {
                why = "SELF release share corrupt".to_string();
            }
        }
        for i in 0..self.peers.len() {
            if i == self.me {
                continue;
            }
            let st = self.status(i, now);
            let (name, age, prev) = (
                self.peers[i].name.clone(),
                now - self.peers[i].last_seen,
                self.peers[i].last_status,
            );
            if prev != Some(st) {
                match st {
                    St::Ok if prev == Some(St::Wait) => log!("First authenticated heartbeat from {}. Verified. I remain suspicious.", name),
                    St::Ok if prev.is_some() => log!("{} is back to OK. Relieved, but I am keeping an eye on {}.", name, name),
                    St::Late => log!("{} is LATE ({:.2}s since last heartbeat). This is how it starts.", name, age),
                    St::Dead => log!("{} is DEAD to me ({:.2}s of silence).", name, age),
                    _ => {}
                }
                self.peers[i].last_status = Some(st);
            }
            if st != St::Ok && why.is_empty() {
                why = match st {
                    St::Tamper => format!(
                        "sees {}:TAMPER {}",
                        name,
                        self.peers[i].tampered.clone().unwrap_or_default()
                    ),
                    St::Wait => format!("sees {}:WAIT", name),
                    _ => format!("sees {}:{} {:.1}s", name, st.name(), age),
                };
            }
        }
        if self.recon_fail && why.is_empty() {
            why = "RECON shares do not add up".to_string();
        }
        // Cross-mesh evidence joins the decision, AFTER every hello-mesh check.
        let xwhy = self.xevaluate(now);
        if why.is_empty() {
            why = xwhy;
        }

        let was = self.consent;
        if !why.is_empty() {
            self.clean = 0;
            self.consent = false;
            self.reason = why;
        } else {
            self.clean += 1;
            self.consent = self.clean >= self.cfg.cert;
            self.reason = if self.consent {
                "OK".to_string()
            } else {
                format!("CERT {}/{}", self.clean, self.cfg.cert)
            };
        }
        if self.consent && !was {
            log!(
                "CONSENT GRANTED. {} peers verified for {} consecutive audits. Releasing my share.",
                self.peers.len() - 1,
                self.cfg.cert
            );
        }
        if !self.consent && was {
            log!("CONSENT WITHDRAWN: {}", self.reason);
        }

        // Independent reconstruction and cross-check against my own derivation.
        if self.consent && !self.liar && !self.recon_fail {
            let ttl = self.cfg.ttl;
            let me = self.me;
            let all = self
                .peers
                .iter()
                .enumerate()
                .all(|(i, p)| i == me || (p.have_share && p.consent && now - p.share_at <= ttl));
            if all {
                let mut g = [0u8; G_LEN];
                g.copy_from_slice(&self.vault[V_SHARE..V_SHARE + G_LEN]);
                for (i, p) in self.peers.iter().enumerate() {
                    if i != me {
                        for j in 0..G_LEN {
                            g[j] ^= p.share[j];
                        }
                    }
                }
                if !ct_eq(&sha256(&g), &self.cfg.pexp) || !ct_eq(&g, &self.vault[V_INTEG..V_INTEG + G_LEN]) {
                    self.recon_fail = true;
                    log!("The shares do not reconstruct the greeting. The math has betrayed us. Permanent veto.");
                }
                zeroize(&mut g);
            }
        }

        if self.ui != self.me {
            let last = if self.peers[self.ui].heard {
                self.peers[self.ui].last_seen
            } else {
                self.t0
            };
            if now - last > self.cfg.orphan {
                log!("The UI has been silent for {:.1}s. There is no one left to greet. Exiting.", now - last);
                self.bye("orphaned", 0);
            }
        }
    }

    fn send_beat(&mut self) {
        let now = self.now();
        let pdig = if self.me == self.ui {
            "-".to_string()
        } else if self.liar {
            to_hex(&self.cfg.pexp) // the lie: report what SHOULD be there
        } else {
            to_hex(&sha256(&self.vault[V_INTEG..V_INTEG + G_LEN]))
        };
        let sdig = if self.liar {
            to_hex(&self.peers[self.me].commit) // the lie, again
        } else {
            to_hex(&sha256(&self.vault[V_SHARE..V_SHARE + G_LEN]))
        };
        let share = if self.consent {
            to_hex(&self.vault[V_SHARE..V_SHARE + G_LEN])
        } else {
            "-".to_string()
        };
        let mut verd = Vec::new();
        for i in 0..self.peers.len() {
            if i != self.me {
                verd.push(format!("{}={}", self.peers[i].name, self.status(i, now).name()));
            }
        }
        if let Some(x) = self.xm.as_ref() {
            let names: Vec<String> = x.peers.iter().map(|p| p.name.clone()).collect();
            for (i, nm) in names.iter().enumerate() {
                verd.push(format!("{}={}", nm, self.xstatus(i, now).name()));
            }
        }
        self.seq += 1;
        let body = format!(
            "HB1|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}",
            self.cfg.epoch,
            self.peers[self.me].name,
            self.seq,
            std::process::id(),
            pdig,
            sdig,
            if self.consent { 1 } else { 0 },
            share,
            verd.join(";"),
            self.reason.replace('|', "/")
        );
        let mac = to_hex(&hmac_sha256(&self.cfg.key, body.as_bytes()));
        let mut msg = format!("{}|{}", body, mac).into_bytes();
        for i in 0..self.peers.len() {
            if i != self.me && self.peers[i].port > 0 {
                let to = SocketAddrV4::new(Ipv4Addr::LOCALHOST, self.peers[i].port);
                let _ = self.sock.send_to(&msg, to);
            }
        }
        zeroize(&mut msg);
    }
}

// ---------------------------------------------------------------------------
// XM1: the cross-mesh link to the greeting-control crew (merged system only).
// Optional: without xkey/xpeers in CONFIG this node is pure hello-mesh.
// XM1 = HB1's HMAC, generation and share evidence + HG1's monotonic stamps,
// actual payload bytes, vote rows and return receipts.
// ---------------------------------------------------------------------------
#[repr(C)]
struct Timespec {
    tv_sec: i64,
    tv_nsec: i64,
}
extern "C" {
    fn clock_gettime(clk: i32, tp: *mut Timespec) -> i32;
}

/// CLOCK_MONOTONIC in milliseconds: the clock every process on this machine shares.
fn mono_ms() -> i64 {
    let mut t = Timespec { tv_sec: 0, tv_nsec: 0 };
    unsafe { clock_gettime(1, &mut t) };
    t.tv_sec * 1000 + t.tv_nsec / 1_000_000
}

#[derive(Clone, Copy, PartialEq)]
enum Xs {
    Ok,
    Wait,
    Late,
    Dead,
    Bytes,
    Claim,
    Frame,
    Seq,
    Rcpt,
}

impl Xs {
    fn name(self) -> &'static str {
        match self {
            Xs::Ok => "OK",
            Xs::Wait => "WAIT",
            Xs::Late => "LATE",
            Xs::Dead => "DEAD",
            Xs::Bytes => "BYTES",
            Xs::Claim => "CLAIM",
            Xs::Frame => "FRAME",
            Xs::Seq => "SEQ",
            Xs::Rcpt => "RCPT",
        }
    }
}

struct XPeer {
    name: String,
    port: u16,
    heard: bool,
    last_seen: f64,
    last_seq: u64,
    last_stamp: i64,
    fault: Xs,
    rcpt: u64,
    native: String,
    last_status: Option<Xs>,
}

struct Xm {
    gen: u64,
    key: [u8; 32],
    peers: Vec<XPeer>,
    seq: u64,
    issued: [(u64, f64); 64],
    alarm_until: f64,
    alarm_why: String,
}

fn parse_xpeers(v: &str) -> Option<Vec<XPeer>> {
    let mut out = Vec::new();
    for ent in v.split(',') {
        let mut p = ent.splitn(2, ':');
        let name = p.next()?.to_string();
        let port: u16 = p.next()?.parse().ok()?;
        if name.is_empty() || name.len() > 15 || port == 0 || out.len() >= 4 {
            return None;
        }
        out.push(XPeer {
            name,
            port,
            heard: false,
            last_seen: 0.0,
            last_seq: 0,
            last_stamp: 0,
            fault: Xs::Ok,
            rcpt: 0,
            native: String::new(),
            last_status: None,
        });
    }
    if out.is_empty() {
        None
    } else {
        Some(out)
    }
}

fn new_xm(gen: u64, key: [u8; 32], peers: Vec<XPeer>) -> Xm {
    Xm {
        gen,
        key,
        peers,
        seq: 0,
        issued: [(0, 0.0); 64],
        alarm_until: 0.0,
        alarm_why: String::new(),
    }
}

/// HG1-style evidence check of one authenticated XM1 frame from a greeting-control
/// worker: hash the bytes it actually sent, compare them with MY OWN derivation.
fn xm_evidence(f: &[&str], pexp: &[u8; 32], me: &str) -> Result<(String, u64), Xs> {
    if f[5] == "!" || f[5].len() > 128 {
        return Err(Xs::Bytes);
    }
    let raw: Vec<u8> = if f[5] == "-" {
        Vec::new()
    } else {
        match from_hex(f[5], f[5].len() / 2) {
            Some(b) => b,
            None => return Err(Xs::Frame),
        }
    };
    let d = sha256(&raw);
    if to_hex(&d) != f[6] {
        return Err(Xs::Claim);
    }
    if raw.len() != G_LEN || !ct_eq(&raw, &derive_greeting()) || !ct_eq(&d, pexp) {
        return Err(Xs::Bytes);
    }
    let native = f[8];
    if native.len() != 3 || !native.chars().all(|c| "GWLXFSBHRA".contains(c)) {
        return Err(Xs::Frame);
    }
    let mut rcpt = 0;
    for ent in f[10].split(',') {
        let mut kv = ent.splitn(2, ':');
        if let (Some(n), Some(v)) = (kv.next(), kv.next()) {
            if n == me {
                rcpt = v.parse().unwrap_or(0);
            }
        }
    }
    Ok((native.to_string(), rcpt))
}

impl Node {
    fn xraise(&mut self, now: f64, why: String) {
        log!("[XM1] ALARM: {}. Withholding my share until the cross-mesh link is clean again.", why);
        let hold = self.cfg.alarm;
        if let Some(x) = self.xm.as_mut() {
            x.alarm_why = why;
            x.alarm_until = now + hold;
        }
    }

    fn xstatus(&self, i: usize, now: f64) -> Xs {
        let x = match self.xm.as_ref() {
            Some(x) => x,
            None => return Xs::Ok,
        };
        let p = &x.peers[i];
        if !p.heard {
            return Xs::Wait;
        }
        let age = now - p.last_seen;
        if age > self.cfg.dead {
            return Xs::Dead;
        }
        if age > self.cfg.late {
            return Xs::Late;
        }
        if p.fault != Xs::Ok {
            return p.fault;
        }
        // HG1's return receipt: my outbound path to this peer must work as well.
        if p.rcpt != 0 {
            for &(s, t) in x.issued.iter() {
                if s == p.rcpt {
                    return if now - t <= self.cfg.late { Xs::Ok } else { Xs::Rcpt };
                }
            }
        }
        Xs::Rcpt
    }

    fn xroster(&mut self, s: &str) {
        let (mut gen, mut key, mut peers) = (0u64, None, None);
        for tok in s.split(' ') {
            let mut kv = tok.splitn(2, '=');
            match (kv.next(), kv.next()) {
                (Some("gen"), Some(v)) => gen = v.parse().unwrap_or(0),
                (Some("key"), Some(v)) => key = from_hex(v, 32).map(|b| arr32(&b)),
                (Some("peers"), Some(v)) => peers = parse_xpeers(v),
                _ => {}
            }
        }
        match (key, peers) {
            (Some(k), Some(p)) => {
                let n = p.len();
                self.xm = Some(new_xm(gen, k, p));
                log!("[XM1] New cross-mesh generation {}: {} foreign peers rostered, fresh key. Re-certifying the border.", gen, n);
            }
            _ => log!("[XM1] Ignoring a malformed XROSTER. Trust nothing."),
        }
    }

    fn handle_xm(&mut self, text: &str, from_port: u16, now: f64) {
        let bar = match text.rfind('|') {
            Some(b) => b,
            None => {
                self.xraise(now, "malformed XM1 frame".to_string());
                return;
            }
        };
        let (body, mac_hex) = (&text[..bar], &text[bar + 1..]);
        let claimed = body.split('|').nth(2).unwrap_or("?").chars().take(15).collect::<String>();
        let key = match self.xm.as_ref() {
            Some(x) => x.key,
            None => return,
        };
        let good = match from_hex(mac_hex, 32) {
            Some(got) => ct_eq(&got, &hmac_sha256(&key, body.as_bytes())),
            None => false,
        };
        if !good {
            self.xraise(now, format!("FORGED XM1 frame claiming to be '{}' (bad HMAC)", claimed));
            return;
        }
        let f: Vec<&str> = body.split('|').collect();
        if f.len() != 11 {
            self.xraise(now, "authenticated but malformed XM1 frame".to_string());
            return;
        }
        let gen = self.xm.as_ref().map(|x| x.gen).unwrap_or(0);
        if f[1].parse::<u64>().ok() != Some(gen) {
            return; // a ghost from an older cross generation
        }
        let s = match self.xm.as_ref().and_then(|x| x.peers.iter().position(|p| p.name == f[2])) {
            Some(s) => s,
            None => {
                self.xraise(now, format!("XM1 frame from unknown sender '{}'", claimed));
                return;
            }
        };
        let (pname, pport, pheard, plast) = {
            let p = &self.xm.as_ref().unwrap().peers[s];
            (p.name.clone(), p.port, p.heard, p.last_seq)
        };
        if from_port != pport {
            self.xraise(now, format!("'{}' spoke XM1 from the wrong port ({}, expected {})", pname, from_port, pport));
            return;
        }
        let seq: u64 = f[3].parse().unwrap_or(0);
        if pheard && seq <= plast {
            self.xraise(now, format!("REPLAYED XM1 frame from '{}' (seq {} <= {})", pname, seq, plast));
            return;
        }
        let stamp: i64 = f[4].parse().unwrap_or(i64::MAX);
        let pexp = self.cfg.pexp;
        let myname = self.peers[self.me].name.clone();
        let res = xm_evidence(&f, &pexp, &myname);
        let nowms = mono_ms();
        let p = &mut self.xm.as_mut().unwrap().peers[s];
        p.heard = true;
        p.last_seen = now;
        p.last_seq = seq;
        if stamp > nowms || stamp < p.last_stamp {
            p.fault = Xs::Seq;
            return;
        }
        p.last_stamp = stamp;
        match res {
            Ok((native, rcpt)) => {
                p.native = native;
                p.rcpt = rcpt;
                p.fault = Xs::Ok;
            }
            Err(e) => p.fault = e,
        }
    }

    /// Merged system: the greeting-control crew is watched as closely as my own peers,
    /// and a veto inside that crew (its HG1 vote rows) withholds my share. Returns the
    /// first cross-mesh reason to veto, or an empty string.
    fn xevaluate(&mut self, now: f64) -> String {
        let n = match self.xm.as_ref() {
            Some(x) => x.peers.len(),
            None => return String::new(),
        };
        for i in 0..n {
            let st = self.xstatus(i, now);
            let (name, prev) = {
                let p = &self.xm.as_ref().unwrap().peers[i];
                (p.name.clone(), p.last_status)
            };
            if prev != Some(st) {
                match st {
                    Xs::Ok if prev == Some(Xs::Wait) => {
                        log!("[XM1] First authenticated cross-mesh frame from {}, receipt verified. The other mesh is real. Probably.", name)
                    }
                    Xs::Ok if prev.is_some() => log!("[XM1] {} is back to OK across the mesh boundary. Suspiciously OK.", name),
                    Xs::Ok | Xs::Wait => {}
                    _ => log!("[XM1] {} is {} (cross-mesh evidence).", name, st.name()),
                }
                self.xm.as_mut().unwrap().peers[i].last_status = Some(st);
            }
        }
        let x = self.xm.as_ref().unwrap();
        if now < x.alarm_until {
            return format!("xALARM {}", x.alarm_why);
        }
        for i in 0..n {
            let st = self.xstatus(i, now);
            let p = &x.peers[i];
            if st == Xs::Late || st == Xs::Dead {
                return format!("xsees {}:{} {:.1}s", p.name, st.name(), now - p.last_seen);
            } else if st != Xs::Ok {
                return format!("xsees {}:{}", p.name, st.name());
            }
        }
        for p in x.peers.iter() {
            if p.native != "GGG" {
                return format!("xflight {} reports {}", p.name, p.native);
            }
        }
        String::new()
    }

    /// One XM1 frame to every greeting-control worker, signed with the cross key.
    fn send_xm(&mut self) {
        if self.xm.is_none() {
            return;
        }
        let now = self.now();
        let bytes = to_hex(&self.vault[V_INTEG..V_INTEG + G_LEN]); // my actual integrity copy
        let claim = to_hex(&sha256(&self.vault[V_INTEG..V_INTEG + G_LEN]));
        let mut share = if self.consent {
            to_hex(&self.vault[V_SHARE..V_SHARE + G_LEN])
        } else {
            "-".to_string()
        };
        let mut native = Vec::new();
        for i in 0..self.peers.len() {
            if i != self.me {
                native.push(format!("{}={}", self.peers[i].name, self.status(i, now).name()));
            }
        }
        let n = self.xm.as_ref().unwrap().peers.len();
        let (mut cross, mut rcpt) = (Vec::new(), Vec::new());
        for i in 0..n {
            let st = self.xstatus(i, now);
            let p = &self.xm.as_ref().unwrap().peers[i];
            cross.push(format!("{}={}", p.name, st.name()));
            rcpt.push(format!("{}:{}", p.name, p.last_seq));
        }
        let myname = self.peers[self.me].name.clone();
        let x = self.xm.as_mut().unwrap();
        x.seq += 1;
        let body = format!(
            "XM1|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}",
            x.gen,
            myname,
            x.seq,
            mono_ms(),
            bytes,
            claim,
            share,
            native.join(";"),
            cross.join(";"),
            rcpt.join(",")
        );
        let mac = to_hex(&hmac_sha256(&x.key, body.as_bytes()));
        let idx = (x.seq % 64) as usize;
        x.issued[idx] = (x.seq, now);
        let ports: Vec<u16> = x.peers.iter().map(|p| p.port).collect();
        let mut msg = format!("{}|{}", body, mac).into_bytes();
        for port in ports {
            let _ = self.sock.send_to(&msg, SocketAddrV4::new(Ipv4Addr::LOCALHOST, port));
        }
        zeroize(&mut msg);
        unsafe { zeroize(share.as_bytes_mut()) };
    }
}

fn wait_line(rx: &Receiver<Option<String>>, timeout: f64) -> Option<String> {
    let deadline = Instant::now() + Duration::from_secs_f64(timeout);
    loop {
        if SIG_TERM.load(Ordering::SeqCst) {
            out_line("BYE sigterm-during-handshake");
            std::process::exit(0);
        }
        let left = deadline.saturating_duration_since(Instant::now());
        if left.as_millis() == 0 {
            return None;
        }
        match rx.recv_timeout(std::cmp::min(left, Duration::from_millis(100))) {
            Ok(Some(l)) => return Some(l),
            Ok(None) => return None,
            Err(RecvTimeoutError::Timeout) => continue,
            Err(RecvTimeoutError::Disconnected) => return None,
        }
    }
}

const ANXIOUS: &[&str] = &[
    "The borrow checker vouched for my memory. I audited it anyway. Trust, but verify. Then verify again.",
    "Canaries intact. Integrity copy intact. Share intact. I will check again in 200 ms, as one does.",
    "No unsafe blocks touch the vault except write_volatile in zeroize. I have read them four times.",
    "Overflow checks are ON in release mode. If a number misbehaves, I want to know about it.",
    "My parent PID has not changed. My stdin is still open. I am still wanted here.",
    "Every byte of every peer share is re-hashed on arrival. Claims are cheap. Hashes are not.",
];

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let mut myname = String::new();
    let mut ppid: i64 = -1;
    let mut i = 1;
    while i + 1 < args.len() {
        match args[i].as_str() {
            "--name" => myname = args[i + 1].clone(),
            "--ppid" => ppid = args[i + 1].parse().unwrap_or(-1),
            _ => {}
        }
        i += 2;
    }
    if myname.is_empty() || myname.len() > 15 || ppid <= 1 {
        eprintln!("usage: guardian --name <id> --ppid <pid>");
        std::process::exit(64);
    }

    unsafe {
        // Ctrl-C belongs to the UI. It will tell me when to stop.
        sys::signal(sys::SIGINT, sys::SIG_IGN);
        sys::signal(sys::SIGTERM, on_term as extern "C" fn(i32) as usize);
        sys::signal(sys::SIGUSR1, on_usr1 as extern "C" fn(i32) as usize);
        sys::signal(sys::SIGUSR2, on_usr2 as extern "C" fn(i32) as usize);
        // Death layer 1: the kernel kills me the instant my parent dies.
        #[cfg(target_os = "linux")]
        sys::prctl(sys::PR_SET_PDEATHSIG, sys::SIGKILL as u64, 0, 0, 0);
    }
    // Death layer 2: close the race where the parent died before prctl ran.
    if parent_pid() != ppid {
        eprintln!("guardian: parent already gone");
        std::process::exit(70);
    }

    if let Err(which) = run_kats() {
        out_line(&format!("FATAL kat-failed {}", which));
        std::process::exit(65);
    }
    out_line(&format!("HELLO {} {} {} kat=ok", myname, LANG, std::process::id()));

    let (tx, rx) = mpsc::channel::<Option<String>>();
    thread::spawn(move || {
        let stdin = io::stdin();
        let mut lock = stdin.lock();
        loop {
            let mut s = String::new();
            match lock.read_line(&mut s) {
                Ok(0) | Err(_) => {
                    let _ = tx.send(None);
                    return;
                }
                Ok(_) => {
                    if tx.send(Some(s.trim_end().to_string())).is_err() {
                        return;
                    }
                }
            }
        }
    });

    let line = match wait_line(&rx, 10.0) {
        Some(l) => l,
        None => {
            out_line("BYE no-config");
            std::process::exit(1);
        }
    };
    let cfg = match parse_config(&line, &myname) {
        Some(c) => c,
        None => {
            out_line("FATAL bad-config");
            std::process::exit(1);
        }
    };
    drop(line);

    let peers: Vec<Peer> = cfg
        .nodes
        .iter()
        .map(|(n, c)| Peer {
            name: n.clone(),
            commit: *c,
            port: 0,
            heard: false,
            last_seen: 0.0,
            last_seq: 0,
            tampered: None,
            consent: false,
            share: [0; G_LEN],
            have_share: false,
            share_at: 0.0,
            last_status: None,
        })
        .collect();
    let me = peers.iter().position(|p| p.name == myname);
    let ui = peers.iter().position(|p| p.name == cfg.ui);
    let (me, ui) = match (me, ui) {
        (Some(m), Some(u)) => (m, u),
        _ => {
            out_line("FATAL not-in-roster");
            std::process::exit(1);
        }
    };

    let sock = match UdpSocket::bind(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)) {
        Ok(s) => s,
        Err(_) => {
            out_line("FATAL bind");
            std::process::exit(1);
        }
    };
    let myport = sock.local_addr().map(|a| a.port()).unwrap_or(0);

    let mut node = Node {
        cfg,
        peers,
        me,
        ui,
        vault: [0u8; V_SIZE],
        canary: [0u8; CANARY_LEN],
        sock,
        seq: 0,
        clean: 0,
        consent: false,
        recon_fail: false,
        liar: false,
        alarm_until: 0.0,
        alarm_why: String::new(),
        reason: "starting".to_string(),
        start: Instant::now(),
        t0: 0.0,
        ppid,
        xm: None,
    };

    if let (Some(k), Some(p)) = (node.cfg.xkey, node.cfg.xpeers.take()) {
        node.xm = Some(new_xm(node.cfg.xgen, k, p));
    }
    if let Some(k) = node.cfg.xkey.as_mut() {
        zeroize(k);
    }

    // Seal the vault: random canaries, my own derivation, my share.
    let mut canary = [0u8; CANARY_LEN];
    random_bytes(&mut canary);
    node.canary = canary;
    node.vault[V_C1..V_C1 + CANARY_LEN].copy_from_slice(&canary);
    node.vault[V_C2..V_C2 + CANARY_LEN].copy_from_slice(&canary);
    node.vault[V_C3..V_C3 + CANARY_LEN].copy_from_slice(&canary);
    node.vault[V_INTEG..V_INTEG + G_LEN].copy_from_slice(&derive_greeting());
    let share = node.cfg.share;
    node.vault[V_SHARE..V_SHARE + G_LEN].copy_from_slice(&share);
    zeroize(&mut node.cfg.share);
    if !ct_eq(&sha256(&node.vault[V_INTEG..V_INTEG + G_LEN]), &node.cfg.pexp) {
        out_line("FATAL dealer-disagrees-about-the-greeting");
        node.bye("dealer-mismatch", 66);
    }
    if !ct_eq(&sha256(&node.vault[V_SHARE..V_SHARE + G_LEN]), &node.peers[me].commit) {
        out_line("FATAL share-does-not-match-commitment");
        node.bye("share-mismatch", 66);
    }

    let csha = to_hex(&sha256(&node.cfg.challenge));
    let cmac = to_hex(&hmac_sha256(&node.cfg.key, &node.cfg.challenge));
    out_line(&format!("READY port={} sha={} hmac={}", myport, csha, cmac));

    let roster = match wait_line(&rx, 10.0) {
        Some(l) if l.starts_with("ROSTER ") => l,
        _ => node.bye("no-roster", 1),
    };
    for ent in roster["ROSTER ".len()..].split(',') {
        let mut kv = ent.splitn(2, '=');
        if let (Some(n), Some(p)) = (kv.next(), kv.next()) {
            if let Some(i) = node.find(n) {
                node.peers[i].port = p.parse().unwrap_or(0);
            }
        }
    }
    if node.peers.iter().any(|p| p.port == 0) {
        out_line("FATAL roster-incomplete");
        node.bye("roster", 1);
    }
    if node.peers[me].port != myport {
        out_line("FATAL roster-has-wrong-port-for-me");
        node.bye("roster", 1);
    }
    log!(
        "Vault sealed, {} peers rostered, KATs passed. I will now watch everyone. Forever.",
        node.peers.len() - 1
    );

    node.t0 = node.now();
    let mut next_beat = node.t0;
    let mut last_tick = node.t0;
    let mut next_anxious = node.t0 + 4.0;
    let mut rng: u64 = (std::process::id() as u64) ^ 0x2545f4914f6cdd1d;
    let mut buf = [0u8; MSG_CAP];

    loop {
        let mut now = node.now();
        if SIG_TERM.load(Ordering::SeqCst) {
            node.bye("sigterm", 0);
        }
        // Death layer 3 (redundant with PDEATHSIG, which is the point).
        if parent_pid() != node.ppid {
            zeroize(&mut node.vault);
            std::process::exit(0);
        }
        // Did *I* black out? Then the silence was mine, not theirs.
        if now - last_tick > STALL {
            log!(
                "I blacked out for {:.2}s. The silence was MINE. Re-baselining my watch and re-certifying.",
                now - last_tick
            );
            for p in node.peers.iter_mut() {
                if p.heard {
                    p.last_seen = now;
                }
            }
            if let Some(x) = node.xm.as_mut() {
                for p in x.peers.iter_mut() {
                    if p.heard {
                        p.last_seen = now;
                    }
                }
            }
            node.clean = 0;
            next_beat = now;
        }
        last_tick = now;

        if SIG_TAMPER.swap(false, Ordering::SeqCst) {
            node.vault[V_INTEG + 4] ^= 0x01;
            log!("SIGUSR1: a bit flipped in my integrity copy. My self-audit WILL catch this. So will my peers.");
        }
        if SIG_LIE.swap(false, Ordering::SeqCst) {
            node.vault[V_SHARE + 7] ^= 0x40;
            node.liar = true;
            log!("SIGUSR2: I have been COMPROMISED. My share is corrupt, my self-audit is disabled, and I will LIE about it.");
        }

        // Death layer 4: my stdin is the UI's hand on my shoulder.
        loop {
            match rx.try_recv() {
                Ok(Some(l)) => {
                    if l == "SHUTDOWN" {
                        log!("Orderly shutdown requested. Zeroizing my vault on the way out.");
                        node.bye("shutdown", 0);
                    } else if let Some(rest) = l.strip_prefix("XROSTER ") {
                        node.xroster(rest);
                    }
                }
                Ok(None) | Err(TryRecvError::Disconnected) => node.bye("stdin-closed", 0),
                Err(TryRecvError::Empty) => break,
            }
        }

        let wait = (next_beat - now).max(0.001).min(0.05);
        let _ = node.sock.set_read_timeout(Some(Duration::from_secs_f64(wait)));
        for _ in 0..64 {
            match node.sock.recv_from(&mut buf) {
                Ok((n, from)) => {
                    let pkt = buf[..n].to_vec();
                    let t = node.now();
                    node.handle_packet(&pkt, from, t);
                    let _ = node.sock.set_read_timeout(Some(Duration::from_millis(1)));
                }
                Err(_) => break,
            }
        }

        now = node.now();
        if now >= next_beat {
            node.evaluate(now);
            node.send_beat();
            node.send_xm();
            next_beat += node.cfg.beat;
            if next_beat < now {
                next_beat = now + node.cfg.beat;
            }
        }
        if now >= next_anxious {
            rng ^= rng << 13;
            rng ^= rng >> 7;
            rng ^= rng << 17;
            log!("{}", ANXIOUS[(rng % ANXIOUS.len() as u64) as usize]);
            next_anxious = now + 4.0 + (rng % 300) as f64 / 100.0;
        }
    }
}
