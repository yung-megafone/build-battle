'use strict';
// Node.js reads Unix SEQPACKET descriptors directly so a short/corrupt
// packet cannot bleed into its neighbour. Every send is one kernel record.
const fs = require('fs');
const crypto = require('crypto');
const [payloadFD, pythonFD, perlFD] = process.argv.slice(2).map(Number);
const me = 2, pulse = 120, deadline = 600;
const original = Buffer.from('Hello, World!', 'ascii');
const pin = 'dffd6021bb2bd5b0af676290809ec3a53191dd81c7f70a4b28688a362182986f';
const now = () => Number(process.hrtime.bigint() / 1000000n);
const digest = bytes => crypto.createHash('sha256').update(bytes || Buffer.alloc(0)).digest('hex');
const born = now();
let wireDrill = 0;
const peers = [pythonFD, perlFD].map((fd, id) => ({fd, id, seq: 0, stamp: 0, fault: 'W'}));
const issued = new Map();
let seq = 0, lastSend = 0, previous = '', falsifyClaim = false;
process.on('SIGUSR2', () => { falsifyClaim = !falsifyClaim; });
process.on('SIGHUP', () => { wireDrill = (wireDrill + 1) % 4; });
const ppid0 = process.ppid;

// ---------------------------------------------------------------------------
// XM1: the cross-mesh link to the hello-mesh crew (merged system only).
// Optional extra argument: a control socket from Python. Without it, this is
// exactly greeting-control's original Node.js voter. XM1 = HG1's bytes,
// claims, vote rows, monotonic stamps and receipts + HB1's HMAC, generation
// and share commitments, over its own loopback UDP socket.
// ---------------------------------------------------------------------------
const dgram = require('dgram');
const xmFD = process.argv.length > 5 ? Number(process.argv[5]) : null;
const XLATE = 700, XDEAD = 1500, XHOLD = 3000;
let xm = null, xsock = null, xmLast = 0, xmVotes = '';
const xqueue = [];
if (xmFD !== null) {
  xsock = dgram.createSocket('udp4');
  xsock.on('message', (msg, rinfo) => { if (xqueue.length < 256) xqueue.push([msg, rinfo]); });
  xsock.on('error', () => {});
  xsock.bind({address: '127.0.0.1', port: 0}, () => {
    try { fs.writeSync(xmFD, Buffer.from('XPORT ' + xsock.address().port)); } catch { /* checked by Python */ }
  });
}
const ctEq = (a, b) => {
  const x = Buffer.from(a, 'latin1'), y = Buffer.from(b, 'latin1');
  return x.length === y.length && crypto.timingSafeEqual(x, y);
};
const hmacHex = (key, body) => crypto.createHmac('sha256', key).update(body, 'latin1').digest('hex');
function xmConfig(line) {
  const kv = {};
  for (const tok of line.split(' ')) { const i = tok.indexOf('='); if (i > 0) kv[tok.slice(0, i)] = tok.slice(i + 1); }
  if (!/^[0-9a-f]{64}$/.test(kv.key || '') || !kv.peers || kv.gen === undefined) return;
  const peers = new Map(), commits = new Map();
  for (const ent of kv.peers.split(',')) {
    const [n, p] = ent.split(':');
    if (/^[0-9]+$/.test(p || '')) peers.set(n, {port: Number(p), heard: false, seq: 0, stamp: 0, seen: 0, fault: 'OK', rcpt: 0});
  }
  for (const ent of (kv.commits || '').split(',')) { const [n, c] = ent.split(':'); if (c) commits.set(n, c); }
  xm = {gen: kv.gen, key: Buffer.from(kv.key, 'hex'), peers, commits, seq: 0, issued: new Map(), alarm: 0};
}
function xmAlarm() { xm.alarm = now() + XHOLD; }
function xmFrame(msg, rinfo) {
  if (rinfo.address !== '127.0.0.1') return xmAlarm();
  const text = msg.toString('latin1');
  const bar = text.lastIndexOf('|');
  if (bar < 0 || !text.startsWith('XM1|')) return xmAlarm();
  const body = text.slice(0, bar);
  if (!ctEq(hmacHex(xm.key, body), text.slice(bar + 1))) return xmAlarm();   // forged
  const f = body.split('|');
  if (f.length !== 11) return xmAlarm();
  if (f[1] !== xm.gen) return;                                                // ghost of an older generation
  const p = xm.peers.get(f[2]);
  if (!p || rinfo.port !== p.port) return xmAlarm();
  // From here on, HG1 semantics: a fault is attributed to the sender.
  const time = now();
  if (!/^[0-9]{1,15}$/.test(f[3]) || !/^[0-9]{1,15}$/.test(f[4])) { p.fault = 'SEQ'; return; }
  const seq = Number(f[3]), stamp = Number(f[4]);
  if ((p.heard && seq <= p.seq) || stamp < p.stamp || stamp > time) { p.fault = 'SEQ'; return; }
  Object.assign(p, {heard: true, seq, stamp, seen: time});
  const [token, claim, share, native, , rcpt] = f.slice(5);
  let raw;
  if (token === '-') raw = f[2] === 'py' ? null : Buffer.alloc(0);   // the hello-mesh UI holds no copy
  else if (/^(?:[0-9a-f]{2}){1,64}$/.test(token)) raw = Buffer.from(token, 'hex');
  else { p.fault = token === '!' ? 'BYTES' : 'FRAME'; return; }
  if (raw !== null) {
    const actual = digest(raw);
    if (actual !== claim) { p.fault = 'CLAIM'; return; }
    if (!original.equals(raw) || actual !== pin) { p.fault = 'BYTES'; return; }
  } else if (claim !== '-') { p.fault = 'FRAME'; return; }
  if (share !== '-') {
    const c = xm.commits.get(f[2]);
    if (!/^[0-9a-f]{26}$/.test(share) || !c || digest(Buffer.from(share, 'hex')) !== c) { p.fault = 'SHARE'; return; }
  }
  p.native = native;
  p.rcpt = 0;
  for (const ent of rcpt.split(',')) { const [n, s] = ent.split(':'); if (n === 'js') p.rcpt = Number(s); }
  p.fault = 'OK';
}
function xmStatus(p, time) {
  if (time < xm.alarm) return 'ALARM';
  if (!p.heard) return 'WAIT';
  const age = time - p.seen;
  if (age > XDEAD) return 'DEAD';
  if (age > XLATE) return 'LATE';
  if (p.fault !== 'OK') return p.fault;
  const t = xm.issued.get(p.rcpt);
  return t !== undefined && time - t <= XLATE ? 'OK' : 'RCPT';
}
function xmSend(time, hex, claim, votes) {
  const names = [...xm.peers.keys()];
  const cross = names.map(n => n + '=' + xmStatus(xm.peers.get(n), time)).join(';');
  const rcpt = names.map(n => n + ':' + xm.peers.get(n).seq).join(',');
  const seqx = ++xm.seq;
  xm.issued.set(seqx, time);
  for (const [s, t] of xm.issued) { if (time - t < 5000) break; xm.issued.delete(s); }
  // (The HUP wire drill stays an HG1 drill, as documented; the false-claim drill
  // applies here too, so the OTHER mesh catches a lying digest as well.)
  const body = ['XM1', xm.gen, 'js', seqx, time, hex, claim, '-', votes, cross, rcpt].join('|');
  const frame = Buffer.from(body + '|' + hmacHex(xm.key, body), 'latin1');
  for (const n of names) xsock.send(frame, xm.peers.get(n).port, '127.0.0.1');
}
function xmTick(time, hex, claim, votes) {
  const buf = Buffer.alloc(4096);
  try {
    const k = fs.readSync(xmFD, buf, 0, buf.length, null);
    if (!k) process.exit(0);   // Python closed the control link: Python is gone
    const line = buf.toString('latin1', 0, k);
    if (line.startsWith('XCFG ')) xmConfig(line.slice(5));
  } catch (err) {
    if (!['EAGAIN', 'EWOULDBLOCK', 'EINTR'].includes(err.code)) process.exit(0);
  }
  if (!xm) return;
  while (xqueue.length) xmFrame(...xqueue.shift());
  if (time - xmLast >= pulse || votes !== xmVotes) {
    xmSend(time, hex, claim, votes);
    xmLast = time;
    xmVotes = votes;
  }
}

function sample() {
  const bytes = Buffer.alloc(65);
  try {
    const n = fs.readSync(payloadFD, bytes, 0, bytes.length, 0);
    return n <= 64 ? bytes.subarray(0, n) : null;
  } catch { return null; }
}
function inspect(bytes, claim) {
  if (bytes === null) return 'R';
  const actual = digest(bytes);
  if (actual !== claim) return 'H';
  if (!original.equals(bytes)) return 'B';
  return actual === pin ? 'G' : 'H';
}
const wire = /^HG1 ([012]) ([1-9][0-9]{0,14}) ([0-9]{1,15}) (!|-|(?:[0-9a-f]{2}){1,64}) ([0-9a-f]{64}) ([GWLXFSBHRA]{3}) ([0-9]{1,15}) ([0-9]{1,15}) ([0-9]{1,15})$/;
function receive(peer) {
  if (peer.fault === 'X') return;
  const bytes = Buffer.alloc(1024);
  let count;
  try { count = fs.readSync(peer.fd, bytes, 0, bytes.length, null); }
  catch (err) {
    if (!['EAGAIN', 'EWOULDBLOCK', 'EINTR'].includes(err.code)) peer.fault = 'X';
    return;
  }
  if (!count) { peer.fault = 'X'; return; }
  const msg = bytes.toString('latin1', 0, count);
  const m = wire.exec(msg);
  if (!m || m[0].length !== count || Number(m[1]) !== peer.id) { peer.fault = 'F'; return; }
  const [next, stamp] = m.slice(2, 4).map(Number);
  if (next <= peer.seq || stamp < peer.stamp || stamp > now()) { peer.fault = 'S'; return; }
  peer.seq = next;
  peer.stamp = stamp;
  peer.bytes = m[4] === '!' ? null : Buffer.from(m[4] === '-' ? '' : m[4], 'hex');
  peer.claim = m[5];
  peer.echo = Number(m[7 + me]);
  peer.fault = null;
}
function verdict(peer, time) {
  if (peer.fault === 'W' && time - born >= deadline) return 'L';
  if (peer.fault) return peer.fault;
  if (time - peer.stamp >= deadline) return 'L';
  const integrity = inspect(peer.bytes, peer.claim);
  if (integrity !== 'G') return integrity;
  const echoStamp = issued.get(peer.echo);
  return echoStamp !== undefined && time - echoStamp < deadline ? 'G' : 'A';
}
function audit() {
  peers.forEach(receive);
  const time = now();
  const bytes = sample();
  const actual = digest(bytes);
  const votes = [...peers.map(p => verdict(p, time)), inspect(bytes, actual)].join('');
  const hex = bytes === null ? '!' : bytes.toString('hex') || '-';
  // Instrument-panel drill: only the transmitted claim is damaged. The two
  // opposite endpoints must catch a fault our local specimen check cannot see.
  const claim = falsifyClaim ? (actual[0] === '0' ? '1' : '0') + actual.slice(1) : actual;
  if (xmFD !== null) xmTick(time, hex, claim, votes);
  // Round-1 fix: a second and third way to notice the director is gone (PDEATHSIG was
  // the only one). Python's own socket closing, or being re-parented, means it died.
  if (peers[0].fault === 'X' || process.ppid !== ppid0) process.exit(0);
  const signature = [votes, hex, claim, wireDrill].join(' ');
  if (signature === previous && time - lastSend < pulse) return;
  previous = signature;
  lastSend = time;
  issued.set(++seq, time);
  for (const [number, stamp] of issued) {
    if (time - stamp < deadline) break;
    issued.delete(number);
  }
  const version = wireDrill === 1 ? 'HG?' : 'HG1';
  const serial = wireDrill === 2 ? 1 : seq;
  const timestamp = wireDrill === 3 ? time + 60000 : time;
  const frame = Buffer.from(`${version} 2 ${serial} ${timestamp} ${hex} ${claim} ${votes} ${peers[0].seq} ${peers[1].seq} 0`);
  for (const p of peers) {
    if (p.fault === 'X') continue;
    try { fs.writeSync(p.fd, frame); }
    catch (err) {
      if (!['EAGAIN', 'EWOULDBLOCK', 'EINTR'].includes(err.code)) p.fault = 'X';
    }
  }
}
audit();
setInterval(audit, 15);
