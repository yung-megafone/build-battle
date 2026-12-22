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
