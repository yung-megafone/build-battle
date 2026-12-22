//go:build linux

// warden.go — the Go node of hello-mesh.
//
// I am the Go warden. The C sentry and the Rust guardian each hand-rolled
// their own SHA-256. I deliberately did NOT: I use Go's standard library, so
// the mesh has genuinely independent implementations (N-version programming)
// and a bug in one cannot silently agree with itself. I still test the
// standard library against published vectors before trusting it, because
// "standard" is not a synonym for "correct".
//
// I watch every other node in the mesh, and my share of the greeting stays
// locked in my vault unless every one of them checks out.
//
// Protocol, roles, and failure handling are documented in README.md.
package main

import (
	"bufio"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"fmt"
	"net"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unsafe"
)

const (
	langName  = "Go"
	gLen      = 13
	canaryLen = 16
	msgCap    = 1500
	stall     = 0.6
)

// Vault layout: [canary][integrity copy][canary][release share][canary]
const (
	vC1    = 0
	vInteg = canaryLen
	vC2    = canaryLen + gLen
	vShare = 2*canaryLen + gLen
	vC3    = 2*canaryLen + 2*gLen
	vSize  = 3*canaryLen + 2*gLen
)

type status int

const (
	stOK status = iota
	stWait
	stLate
	stDead
	stTamper
)

func (s status) String() string {
	return [...]string{"OK", "WAIT", "LATE", "DEAD", "TAMPER"}[s]
}

type peer struct {
	name       string
	commit     []byte
	port       int
	heard      bool
	lastSeen   float64
	lastSeq    uint64
	tampered   string
	consent    bool
	share      []byte
	haveShare  bool
	shareAt    float64
	lastStatus status
	everStatus bool
}

type node struct {
	epoch                              uint64
	key, pexp                          []byte
	peers                              []*peer
	me, ui                             int
	beat, late, dead, ttl, orphan, alH float64
	cert                               int
	vault                              [vSize]byte
	canary                             [canaryLen]byte
	conn                               *net.UDPConn
	seq                                uint64
	clean                              int
	consent, reconFail, liar           bool
	alarmUntil                         float64
	alarmWhy, reason                   string
	start                              time.Time
	t0                                 float64
	ppid                               int
	xm                                 *xmesh
}

var stdout = bufio.NewWriter(os.Stdout)

func outLine(s string) {
	if _, err := stdout.WriteString(s + "\n"); err != nil {
		os.Exit(0)
	}
	if err := stdout.Flush(); err != nil {
		// The UI's end of the pipe is gone. So is the UI. So am I.
		os.Exit(0)
	}
}

func logf(format string, a ...interface{}) { outLine("LOG " + fmt.Sprintf(format, a...)) }

func sum(b []byte) []byte { h := sha256.Sum256(b); return h[:] }

func mac(key, msg []byte) []byte {
	m := hmac.New(sha256.New, key)
	m.Write(msg)
	return m.Sum(nil)
}

func ctEq(a, b []byte) bool { return len(a) == len(b) && subtle.ConstantTimeCompare(a, b) == 1 }

func zeroize(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

func runKATs() error {
	chk := func(m, want string) bool { return hex.EncodeToString(sum([]byte(m))) == want }
	if !chk("", "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855") {
		return fmt.Errorf("sha256-empty")
	}
	if !chk("abc", "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad") {
		return fmt.Errorf("sha256-abc")
	}
	if !chk("abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq",
		"248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1") {
		return fmt.Errorf("sha256-448bit")
	}
	if hex.EncodeToString(mac([]byte("Jefe"), []byte("what do ya want for nothing?"))) !=
		"5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843" {
		return fmt.Errorf("hmac-rfc4231-2")
	}
	big := make([]byte, 131)
	for i := range big {
		big[i] = 0xaa
	}
	if hex.EncodeToString(mac(big, []byte("Test Using Larger Than Block-Size Key - Hash Key First"))) !=
		"60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54" {
		return fmt.Errorf("hmac-rfc4231-6")
	}
	return nil
}

// I derive the greeting myself, by ROT13-decoding a ciphertext, and refuse to
// participate if the dealer's digest disagrees with my derivation.
func deriveGreeting() []byte {
	src := []byte("Uryyb, Jbeyq!")
	for i, c := range src {
		switch {
		case c >= 'a' && c <= 'z':
			src[i] = 'a' + (c-'a'+13)%26
		case c >= 'A' && c <= 'Z':
			src[i] = 'A' + (c-'A'+13)%26
		}
	}
	return src
}

func hexN(s string, n int) ([]byte, bool) {
	if len(s) != 2*n {
		return nil, false
	}
	b, err := hex.DecodeString(s)
	return b, err == nil
}

func (n *node) now() float64 { return time.Since(n.start).Seconds() }

func (n *node) bye(why string, code int) {
	zeroize(n.vault[:])
	zeroize(n.key)
	outLine("BYE " + why)
	os.Exit(code)
}

func (n *node) find(name string) int {
	for i, p := range n.peers {
		if p.name == name {
			return i
		}
	}
	return -1
}

func (n *node) canariesIntact() bool {
	c := n.canary[:]
	return ctEq(n.vault[vC1:vC1+canaryLen], c) && ctEq(n.vault[vC2:vC2+canaryLen], c) &&
		ctEq(n.vault[vC3:vC3+canaryLen], c)
}

func (n *node) status(i int, now float64) status {
	p := n.peers[i]
	switch {
	case p.tampered != "":
		return stTamper
	case !p.heard:
		return stWait
	case now-p.lastSeen > n.dead:
		return stDead
	case now-p.lastSeen > n.late:
		return stLate
	}
	return stOK
}

func (n *node) raiseAlarm(now float64, why string) {
	logf("ALARM: %s. Withholding my share and re-certifying everyone from scratch.", why)
	n.alarmWhy = why
	n.alarmUntil = now + n.alH
}

func (n *node) markTampered(i int, why string) {
	p := n.peers[i]
	if p.tampered != "" {
		return
	}
	p.tampered = why
	p.haveShare = false
	zeroize(p.share)
	logf("%s is TAMPERED (%s). I will never trust %s again this epoch.", p.name, why, p.name)
}

func (n *node) handlePacket(raw []byte, from *net.UDPAddr, now float64) {
	if from == nil || !from.IP.IsLoopback() {
		n.raiseAlarm(now, "packet from non-loopback address")
		return
	}
	text := string(raw)
	if n.xm != nil && strings.HasPrefix(text, "XM1|") {
		n.handleXM(text, from, now)
		return
	}
	bar := strings.LastIndexByte(text, '|')
	if bar < 0 {
		n.raiseAlarm(now, "malformed packet")
		return
	}
	body, macHex := text[:bar], text[bar+1:]
	claimed := "?"
	if parts := strings.SplitN(body, "|", 4); len(parts) >= 3 {
		claimed = parts[2]
		if len(claimed) > 15 {
			claimed = claimed[:15]
		}
	}
	got, ok := hexN(macHex, 32)
	if !ok || !ctEq(got, mac(n.key, []byte(body))) {
		n.raiseAlarm(now, fmt.Sprintf("FORGED packet claiming to be '%s' (bad HMAC)", claimed))
		return
	}
	f := strings.Split(body, "|")
	if len(f) != 11 || f[0] != "HB1" {
		n.raiseAlarm(now, "authenticated but malformed packet")
		return
	}
	if e, err := strconv.ParseUint(f[1], 10, 64); err != nil || e != n.epoch {
		return // a ghost from a previous epoch
	}
	s := n.find(f[2])
	if s < 0 || s == n.me {
		n.raiseAlarm(now, fmt.Sprintf("packet from unknown or impossible sender '%s'", claimed))
		return
	}
	p := n.peers[s]
	if from.Port != p.port {
		n.raiseAlarm(now, fmt.Sprintf("'%s' spoke from the wrong port (%d, expected %d)", p.name, from.Port, p.port))
		return
	}
	seq, _ := strconv.ParseUint(f[3], 10, 64)
	if p.heard && seq <= p.lastSeq {
		n.raiseAlarm(now, fmt.Sprintf("REPLAYED packet from '%s' (seq %d <= %d)", p.name, seq, p.lastSeq))
		return
	}
	p.heard, p.lastSeen, p.lastSeq = true, now, seq

	if s == n.ui {
		if f[5] != "-" {
			n.markTampered(s, "ui-claims-a-payload")
		}
	} else if f[5] != hex.EncodeToString(n.pexp) {
		n.markTampered(s, "integrity-digest")
	}
	if f[6] != hex.EncodeToString(p.commit) {
		n.markTampered(s, "share-digest")
	}
	if f[7] == "1" && p.tampered == "" {
		sh, ok := hexN(f[8], gLen)
		if !ok {
			n.markTampered(s, "share-encoding")
			return
		}
		// Never trust what a peer SAYS its share hashes to. Hash the actual bytes.
		if !ctEq(sum(sh), p.commit) {
			n.markTampered(s, "share-bytes")
			return
		}
		copy(p.share, sh)
		p.haveShare, p.shareAt, p.consent = true, now, true
	} else {
		p.consent, p.haveShare = false, false
		zeroize(p.share)
	}
}

func (n *node) evaluate(now float64) {
	why := ""
	if now < n.alarmUntil {
		why = "ALARM " + n.alarmWhy
	}
	if !n.liar && why == "" {
		switch {
		case !n.canariesIntact():
			why = "SELF canary breach in my vault"
		case !ctEq(sum(n.vault[vInteg:vInteg+gLen]), n.pexp):
			why = "SELF integrity copy corrupt"
		case !ctEq(sum(n.vault[vShare:vShare+gLen]), n.peers[n.me].commit):
			why = "SELF release share corrupt"
		}
	}
	for i, p := range n.peers {
		if i == n.me {
			continue
		}
		st := n.status(i, now)
		age := now - p.lastSeen
		if !p.everStatus || st != p.lastStatus {
			switch {
			case st == stOK && p.everStatus && p.lastStatus == stWait:
				logf("First authenticated heartbeat from %s. Verified. Noted. Filed. Watching.", p.name)
			case st == stOK && p.everStatus:
				logf("%s is back to OK. I will be watching %s even more closely now.", p.name, p.name)
			case st == stLate:
				logf("%s is LATE (%.2fs since last heartbeat). Not great. Not terrible. Not great.", p.name, age)
			case st == stDead:
				logf("%s is DEAD to me (%.2fs of silence).", p.name, age)
			}
			p.lastStatus, p.everStatus = st, true
		}
		if st != stOK && why == "" {
			switch st {
			case stTamper:
				why = fmt.Sprintf("sees %s:TAMPER %s", p.name, p.tampered)
			case stWait:
				why = fmt.Sprintf("sees %s:WAIT", p.name)
			default:
				why = fmt.Sprintf("sees %s:%s %.1fs", p.name, st, age)
			}
		}
	}
	if n.reconFail && why == "" {
		why = "RECON shares do not add up"
	}
	// Cross-mesh evidence joins the decision, AFTER every hello-mesh check.
	if xwhy := n.xevaluate(now); why == "" {
		why = xwhy
	}

	was := n.consent
	if why != "" {
		n.clean, n.consent, n.reason = 0, false, why
	} else {
		n.clean++
		n.consent = n.clean >= n.cert
		if n.consent {
			n.reason = "OK"
		} else {
			n.reason = fmt.Sprintf("CERT %d/%d", n.clean, n.cert)
		}
	}
	if n.consent && !was {
		logf("CONSENT GRANTED. %d peers verified for %d consecutive audits. Releasing my share.", len(n.peers)-1, n.cert)
	}
	if !n.consent && was {
		logf("CONSENT WITHDRAWN: %s", n.reason)
	}

	// Independent reconstruction and cross-check against my own derivation.
	if n.consent && !n.liar && !n.reconFail {
		all := true
		for i, p := range n.peers {
			if i != n.me && !(p.haveShare && p.consent && now-p.shareAt <= n.ttl) {
				all = false
			}
		}
		if all {
			g := make([]byte, gLen)
			copy(g, n.vault[vShare:vShare+gLen])
			for i, p := range n.peers {
				if i != n.me {
					for j := range g {
						g[j] ^= p.share[j]
					}
				}
			}
			if !ctEq(sum(g), n.pexp) || !ctEq(g, n.vault[vInteg:vInteg+gLen]) {
				n.reconFail = true
				logf("The shares do not reconstruct the greeting. The math has betrayed us. Permanent veto.")
			}
			zeroize(g)
		}
	}

	if n.ui != n.me {
		last := n.t0
		if n.peers[n.ui].heard {
			last = n.peers[n.ui].lastSeen
		}
		if now-last > n.orphan {
			logf("The UI has been silent for %.1fs. There is no one left to greet. Exiting.", now-last)
			n.bye("orphaned", 0)
		}
	}
}

func (n *node) sendBeat() {
	now := n.now()
	var pdig, sdig, share string
	switch {
	case n.me == n.ui:
		pdig = "-"
	case n.liar:
		pdig = hex.EncodeToString(n.pexp) // the lie: report what SHOULD be there
	default:
		pdig = hex.EncodeToString(sum(n.vault[vInteg : vInteg+gLen]))
	}
	if n.liar {
		sdig = hex.EncodeToString(n.peers[n.me].commit) // the lie, again
	} else {
		sdig = hex.EncodeToString(sum(n.vault[vShare : vShare+gLen]))
	}
	share = "-"
	if n.consent {
		share = hex.EncodeToString(n.vault[vShare : vShare+gLen])
	}
	var verd []string
	for i, p := range n.peers {
		if i != n.me {
			verd = append(verd, p.name+"="+n.status(i, now).String())
		}
	}
	if n.xm != nil {
		for i, p := range n.xm.peers {
			verd = append(verd, p.name+"="+n.xstatus(i, now).String())
		}
	}
	c := 0
	if n.consent {
		c = 1
	}
	n.seq++
	body := fmt.Sprintf("HB1|%d|%s|%d|%d|%s|%s|%d|%s|%s|%s", n.epoch, n.peers[n.me].name, n.seq,
		os.Getpid(), pdig, sdig, c, share, strings.Join(verd, ";"), strings.ReplaceAll(n.reason, "|", "/"))
	msg := []byte(body + "|" + hex.EncodeToString(mac(n.key, []byte(body))))
	for i, p := range n.peers {
		if i != n.me && p.port > 0 {
			n.conn.WriteToUDP(msg, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: p.port})
		}
	}
	zeroize(msg)
}

// ---------------------------------------------------------------------------
// XM1: the cross-mesh link to the greeting-control crew (merged system only).
// Optional: without xkey/xpeers in CONFIG this node is pure hello-mesh.
// XM1 = HB1's HMAC, generation and share evidence + HG1's monotonic stamps,
// actual payload bytes, vote rows and return receipts.
// ---------------------------------------------------------------------------
type xstat int

const (
	xsOK xstat = iota
	xsWait
	xsLate
	xsDead
	xsBytes
	xsClaim
	xsFrame
	xsSeq
	xsRcpt
)

func (s xstat) String() string {
	return [...]string{"OK", "WAIT", "LATE", "DEAD", "BYTES", "CLAIM", "FRAME", "SEQ", "RCPT"}[s]
}

type xpeer struct {
	name       string
	port       int
	heard      bool
	lastSeen   float64
	lastSeq    uint64
	lastStamp  int64
	fault      xstat
	rcpt       uint64
	native     string
	lastStatus xstat
	ever       bool
}

type issuedRec struct {
	seq uint64
	t   float64
}

type xmesh struct {
	gen        uint64
	key        []byte
	peers      []*xpeer
	seq        uint64
	issued     [64]issuedRec
	alarmUntil float64
	alarmWhy   string
}

// monoMs is CLOCK_MONOTONIC in milliseconds: the clock every process on this machine shares.
func monoMs() int64 {
	var ts syscall.Timespec
	syscall.Syscall(syscall.SYS_CLOCK_GETTIME, 1, uintptr(unsafe.Pointer(&ts)), 0)
	return int64(ts.Sec)*1000 + int64(ts.Nsec)/1000000
}

func parseXpeers(v string) ([]*xpeer, bool) {
	var out []*xpeer
	for _, ent := range strings.Split(v, ",") {
		nc := strings.SplitN(ent, ":", 2)
		if len(nc) != 2 || nc[0] == "" || len(nc[0]) > 15 || len(out) >= 4 {
			return nil, false
		}
		port, err := strconv.Atoi(nc[1])
		if err != nil || port <= 0 {
			return nil, false
		}
		out = append(out, &xpeer{name: nc[0], port: port})
	}
	return out, len(out) > 0
}

func (n *node) xraise(now float64, why string) {
	logf("[XM1] ALARM: %s. Withholding my share until the cross-mesh link is clean again.", why)
	n.xm.alarmWhy = why
	n.xm.alarmUntil = now + n.alH
}

func (n *node) xroster(s string) {
	var gen uint64
	var key []byte
	var peers []*xpeer
	okp := false
	for _, tok := range strings.Split(s, " ") {
		kv := strings.SplitN(tok, "=", 2)
		if len(kv) != 2 {
			continue
		}
		switch kv[0] {
		case "gen":
			gen, _ = strconv.ParseUint(kv[1], 10, 64)
		case "key":
			key, _ = hexN(kv[1], 32)
		case "peers":
			peers, okp = parseXpeers(kv[1])
		}
	}
	if key == nil || !okp {
		logf("[XM1] Ignoring a malformed XROSTER. Trust nothing.")
		return
	}
	n.xm = &xmesh{gen: gen, key: key, peers: peers}
	logf("[XM1] New cross-mesh generation %d: %d foreign peers rostered, fresh key. Re-certifying the border.", gen, len(peers))
}

func (n *node) xstatus(i int, now float64) xstat {
	p := n.xm.peers[i]
	switch {
	case !p.heard:
		return xsWait
	case now-p.lastSeen > n.dead:
		return xsDead
	case now-p.lastSeen > n.late:
		return xsLate
	case p.fault != xsOK:
		return p.fault
	}
	// HG1's return receipt: my outbound path to this peer must work as well.
	if p.rcpt != 0 {
		for _, r := range n.xm.issued {
			if r.seq == p.rcpt {
				if now-r.t <= n.late {
					return xsOK
				}
				return xsRcpt
			}
		}
	}
	return xsRcpt
}

func (n *node) handleXM(text string, from *net.UDPAddr, now float64) {
	bar := strings.LastIndexByte(text, '|')
	if bar < 0 {
		n.xraise(now, "malformed XM1 frame")
		return
	}
	body, macHex := text[:bar], text[bar+1:]
	claimed := "?"
	if parts := strings.SplitN(body, "|", 4); len(parts) >= 3 {
		claimed = parts[2]
		if len(claimed) > 15 {
			claimed = claimed[:15]
		}
	}
	got, ok := hexN(macHex, 32)
	if !ok || !ctEq(got, mac(n.xm.key, []byte(body))) {
		n.xraise(now, fmt.Sprintf("FORGED XM1 frame claiming to be '%s' (bad HMAC)", claimed))
		return
	}
	f := strings.Split(body, "|")
	if len(f) != 11 {
		n.xraise(now, "authenticated but malformed XM1 frame")
		return
	}
	if g, err := strconv.ParseUint(f[1], 10, 64); err != nil || g != n.xm.gen {
		return // a ghost from an older cross generation
	}
	var p *xpeer
	for _, q := range n.xm.peers {
		if q.name == f[2] {
			p = q
		}
	}
	if p == nil {
		n.xraise(now, fmt.Sprintf("XM1 frame from unknown sender '%s'", claimed))
		return
	}
	if from.Port != p.port {
		n.xraise(now, fmt.Sprintf("'%s' spoke XM1 from the wrong port (%d, expected %d)", p.name, from.Port, p.port))
		return
	}
	seq, _ := strconv.ParseUint(f[3], 10, 64)
	if p.heard && seq <= p.lastSeq {
		n.xraise(now, fmt.Sprintf("REPLAYED XM1 frame from '%s' (seq %d <= %d)", p.name, seq, p.lastSeq))
		return
	}
	stamp, err := strconv.ParseInt(f[4], 10, 64)
	p.heard, p.lastSeen, p.lastSeq = true, now, seq
	if err != nil || stamp > monoMs() || stamp < p.lastStamp {
		p.fault = xsSeq
		return
	}
	p.lastStamp = stamp
	// HG1-style evidence: hash the bytes it actually sent; compare with MY OWN derivation.
	if f[5] == "!" || len(f[5]) > 128 {
		p.fault = xsBytes
		return
	}
	raw := []byte{}
	if f[5] != "-" {
		b, ok := hexN(f[5], len(f[5])/2)
		if !ok {
			p.fault = xsFrame
			return
		}
		raw = b
	}
	d := sum(raw)
	if hex.EncodeToString(d) != f[6] {
		p.fault = xsClaim
		return
	}
	if !ctEq(raw, deriveGreeting()) || !ctEq(d, n.pexp) {
		p.fault = xsBytes
		return
	}
	if len(f[8]) != 3 || strings.Trim(f[8], "GWLXFSBHRA") != "" {
		p.fault = xsFrame
		return
	}
	p.native = f[8]
	p.rcpt = 0
	for _, ent := range strings.Split(f[10], ",") {
		kv := strings.SplitN(ent, ":", 2)
		if len(kv) == 2 && kv[0] == n.peers[n.me].name {
			p.rcpt, _ = strconv.ParseUint(kv[1], 10, 64)
		}
	}
	p.fault = xsOK
}

// xevaluate: the greeting-control crew is watched as closely as my own peers, and a veto
// inside that crew (its HG1 vote rows) withholds my share. Returns the first reason or "".
func (n *node) xevaluate(now float64) string {
	if n.xm == nil {
		return ""
	}
	for i, p := range n.xm.peers {
		st := n.xstatus(i, now)
		if !p.ever || st != p.lastStatus {
			switch {
			case st == xsOK && p.ever && p.lastStatus == xsWait:
				logf("[XM1] First authenticated cross-mesh frame from %s, receipt verified. Filed under: unsettling.", p.name)
			case st == xsOK && p.ever:
				logf("[XM1] %s is back to OK across the mesh boundary. I am watching it twice as hard.", p.name)
			case st != xsOK && st != xsWait:
				logf("[XM1] %s is %s (cross-mesh evidence).", p.name, st)
			}
			p.lastStatus, p.ever = st, true
		}
	}
	if now < n.xm.alarmUntil {
		return "xALARM " + n.xm.alarmWhy
	}
	for i, p := range n.xm.peers {
		switch st := n.xstatus(i, now); st {
		case xsOK:
		case xsLate, xsDead:
			return fmt.Sprintf("xsees %s:%s %.1fs", p.name, st, now-p.lastSeen)
		default:
			return fmt.Sprintf("xsees %s:%s", p.name, st)
		}
	}
	for _, p := range n.xm.peers {
		if p.native != "GGG" {
			return fmt.Sprintf("xflight %s reports %s", p.name, p.native)
		}
	}
	return ""
}

// sendXM sends one XM1 frame to every greeting-control worker, signed with the cross key.
func (n *node) sendXM() {
	if n.xm == nil {
		return
	}
	now := n.now()
	integ := n.vault[vInteg : vInteg+gLen]
	share := "-"
	if n.consent {
		share = hex.EncodeToString(n.vault[vShare : vShare+gLen])
	}
	var native, cross, rcpt []string
	for i, p := range n.peers {
		if i != n.me {
			native = append(native, p.name+"="+n.status(i, now).String())
		}
	}
	for i, p := range n.xm.peers {
		cross = append(cross, p.name+"="+n.xstatus(i, now).String())
		rcpt = append(rcpt, fmt.Sprintf("%s:%d", p.name, p.lastSeq))
	}
	n.xm.seq++
	body := fmt.Sprintf("XM1|%d|%s|%d|%d|%s|%s|%s|%s|%s|%s", n.xm.gen, n.peers[n.me].name, n.xm.seq, monoMs(),
		hex.EncodeToString(integ), hex.EncodeToString(sum(integ)), share,
		strings.Join(native, ";"), strings.Join(cross, ";"), strings.Join(rcpt, ","))
	n.xm.issued[n.xm.seq%64] = issuedRec{n.xm.seq, now}
	msg := []byte(body + "|" + hex.EncodeToString(mac(n.xm.key, []byte(body))))
	for _, p := range n.xm.peers {
		n.conn.WriteToUDP(msg, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: p.port})
	}
	zeroize(msg)
}

type packet struct {
	data []byte
	from *net.UDPAddr
}

var anxious = []string{
	"Go's crypto/sha256 passed all five known-answer tests. I will re-run them in my head every night.",
	"Garbage collector, if you are reading this: the vault is a fixed-size array. Please do not move it. Please.",
	"Every goroutine is accounted for. I counted. Then I counted again from the other end.",
	"Canaries intact. Integrity copy intact. Share intact. For the next 200 milliseconds, at least.",
	"I select{} on five channels at once. Each one could be the one that betrays me.",
	"Parent PID unchanged. Stdin open. The UI still needs me. I think.",
}

func waitLine(lines <-chan string, timeout time.Duration) (string, bool) {
	select {
	case l, ok := <-lines:
		return l, ok
	case <-time.After(timeout):
		return "", false
	}
}

func main() {
	myname, ppid := "", -1
	for i := 1; i+1 < len(os.Args); i += 2 {
		switch os.Args[i] {
		case "--name":
			myname = os.Args[i+1]
		case "--ppid":
			ppid, _ = strconv.Atoi(os.Args[i+1])
		}
	}
	if myname == "" || len(myname) > 15 || ppid <= 1 {
		fmt.Fprintln(os.Stderr, "usage: warden --name <id> --ppid <pid>")
		os.Exit(64)
	}

	// Ctrl-C belongs to the UI. It will tell me when to stop.
	signal.Ignore(syscall.SIGINT)
	sigs := make(chan os.Signal, 8)
	signal.Notify(sigs, syscall.SIGTERM, syscall.SIGUSR1, syscall.SIGUSR2)

	// Death layer 1: the kernel kills me the instant my parent dies.
	syscall.RawSyscall(syscall.SYS_PRCTL, syscall.PR_SET_PDEATHSIG, uintptr(syscall.SIGKILL), 0)
	// Death layer 2: close the race where the parent died before prctl ran.
	if os.Getppid() != ppid {
		fmt.Fprintln(os.Stderr, "warden: parent already gone")
		os.Exit(70)
	}

	if err := runKATs(); err != nil {
		outLine("FATAL kat-failed " + err.Error())
		os.Exit(65)
	}
	outLine(fmt.Sprintf("HELLO %s %s %d kat=ok", myname, langName, os.Getpid()))

	lines := make(chan string, 16)
	go func() {
		sc := bufio.NewScanner(os.Stdin)
		sc.Buffer(make([]byte, 8192), 8192)
		for sc.Scan() {
			lines <- strings.TrimRight(sc.Text(), "\r")
		}
		close(lines)
	}()

	cfgLine, ok := waitLine(lines, 10*time.Second)
	if !ok || !strings.HasPrefix(cfgLine, "CONFIG ") {
		outLine("BYE no-config")
		os.Exit(1)
	}
	n := &node{beat: 0.2, late: 0.7, dead: 1.5, ttl: 0.8, orphan: 15, alH: 3, cert: 5, start: time.Now(), ppid: ppid}
	var share, challenge, xkey []byte
	var xgen uint64
	var xpeers []*xpeer
	xok := false
	uiName, good := "", 0
	for _, tok := range strings.Split(cfgLine[len("CONFIG "):], " ") {
		kv := strings.SplitN(tok, "=", 2)
		if len(kv) != 2 {
			continue
		}
		k, v := kv[0], kv[1]
		ms := func() float64 { x, _ := strconv.ParseFloat(v, 64); return x / 1000 }
		switch k {
		case "name":
			if v != myname {
				outLine("FATAL bad-config")
				os.Exit(1)
			}
			good++
		case "epoch":
			n.epoch, _ = strconv.ParseUint(v, 10, 64)
		case "key":
			if b, ok := hexN(v, 32); ok {
				n.key, good = b, good+1
			}
		case "pexp":
			if b, ok := hexN(v, 32); ok {
				n.pexp, good = b, good+1
			}
		case "share":
			if b, ok := hexN(v, gLen); ok {
				share, good = b, good+1
			}
		case "ui":
			uiName = v
		case "nodes":
			for _, ent := range strings.Split(v, ",") {
				nc := strings.SplitN(ent, ":", 2)
				if len(nc) != 2 || nc[0] == "" || len(nc[0]) > 15 {
					continue
				}
				if c, ok := hexN(nc[1], 32); ok {
					n.peers = append(n.peers, &peer{name: nc[0], commit: c, share: make([]byte, gLen)})
				}
			}
			if len(n.peers) >= 3 {
				good++
			}
		case "beat":
			n.beat = ms()
		case "late":
			n.late = ms()
		case "dead":
			n.dead = ms()
		case "ttl":
			n.ttl = ms()
		case "orphan":
			n.orphan = ms()
		case "alarm":
			n.alH = ms()
		case "cert":
			n.cert, _ = strconv.Atoi(v)
		case "challenge":
			if b, err := hex.DecodeString(v); err == nil && len(b) > 0 && len(b) <= 64 {
				challenge = b
			}
		case "xgen":
			xgen, _ = strconv.ParseUint(v, 10, 64)
		case "xkey":
			xkey, _ = hexN(v, 32)
		case "xpeers":
			xpeers, xok = parseXpeers(v)
		}
	}
	if xkey != nil && xok { // merged system only
		n.xm = &xmesh{gen: xgen, key: xkey, peers: xpeers}
	}
	if good != 5 || challenge == nil || n.beat <= 0 || n.late <= n.beat || n.dead <= n.late || n.cert < 1 {
		outLine("FATAL bad-config")
		os.Exit(1)
	}
	n.me, n.ui = n.find(myname), n.find(uiName)
	if n.me < 0 || n.ui < 0 {
		outLine("FATAL not-in-roster")
		os.Exit(1)
	}

	// Seal the vault: random canaries, my own derivation, my share.
	if _, err := rand.Read(n.canary[:]); err != nil {
		outLine("FATAL no-entropy")
		os.Exit(1)
	}
	copy(n.vault[vC1:], n.canary[:])
	copy(n.vault[vC2:], n.canary[:])
	copy(n.vault[vC3:], n.canary[:])
	copy(n.vault[vInteg:], deriveGreeting())
	copy(n.vault[vShare:], share)
	zeroize(share)
	if !ctEq(sum(n.vault[vInteg:vInteg+gLen]), n.pexp) {
		outLine("FATAL dealer-disagrees-about-the-greeting")
		n.bye("dealer-mismatch", 66)
	}
	if !ctEq(sum(n.vault[vShare:vShare+gLen]), n.peers[n.me].commit) {
		outLine("FATAL share-does-not-match-commitment")
		n.bye("share-mismatch", 66)
	}

	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		outLine("FATAL bind")
		os.Exit(1)
	}
	n.conn = conn
	myport := conn.LocalAddr().(*net.UDPAddr).Port
	outLine(fmt.Sprintf("READY port=%d sha=%s hmac=%s", myport, hex.EncodeToString(sum(challenge)),
		hex.EncodeToString(mac(n.key, challenge))))

	roster, ok := waitLine(lines, 10*time.Second)
	if !ok || !strings.HasPrefix(roster, "ROSTER ") {
		n.bye("no-roster", 1)
	}
	for _, ent := range strings.Split(roster[len("ROSTER "):], ",") {
		kv := strings.SplitN(ent, "=", 2)
		if len(kv) == 2 {
			if i := n.find(kv[0]); i >= 0 {
				n.peers[i].port, _ = strconv.Atoi(kv[1])
			}
		}
	}
	for _, p := range n.peers {
		if p.port <= 0 {
			outLine("FATAL roster-incomplete")
			n.bye("roster", 1)
		}
	}
	if n.peers[n.me].port != myport {
		outLine("FATAL roster-has-wrong-port-for-me")
		n.bye("roster", 1)
	}
	logf("Vault sealed, %d peers rostered, KATs passed. I will now watch everyone. Forever.", len(n.peers)-1)

	pkts := make(chan packet, 256)
	go func() {
		buf := make([]byte, msgCap)
		for {
			k, from, err := conn.ReadFromUDP(buf)
			if err != nil {
				continue
			}
			d := make([]byte, k)
			copy(d, buf[:k])
			pkts <- packet{d, from}
		}
	}()

	n.t0 = n.now()
	tick := time.NewTicker(50 * time.Millisecond)
	defer tick.Stop()
	nextBeat, lastTick, nextAnxious := n.t0, n.t0, n.t0+4
	rng := uint64(os.Getpid()) ^ 0x9e3779b97f4a7c15

	for {
		select {
		case s := <-sigs:
			switch s {
			case syscall.SIGTERM:
				n.bye("sigterm", 0)
			case syscall.SIGUSR1:
				n.vault[vInteg+4] ^= 0x01
				logf("SIGUSR1: a bit flipped in my integrity copy. My self-audit WILL catch this. So will my peers.")
			case syscall.SIGUSR2:
				n.vault[vShare+7] ^= 0x40
				n.liar = true
				logf("SIGUSR2: I have been COMPROMISED. My share is corrupt, my self-audit is disabled, and I will LIE about it.")
			}
		case l, ok := <-lines:
			// Death layer 4: my stdin is the UI's hand on my shoulder.
			if !ok {
				n.bye("stdin-closed", 0)
			}
			if l == "SHUTDOWN" {
				logf("Orderly shutdown requested. Zeroizing my vault on the way out.")
				n.bye("shutdown", 0)
			} else if strings.HasPrefix(l, "XROSTER ") {
				n.xroster(l[len("XROSTER "):])
			}
		case pk := <-pkts:
			n.handlePacket(pk.data, pk.from, n.now())
		case <-tick.C:
		}

		now := n.now()
		// Death layer 3 (redundant with PDEATHSIG, which is the point).
		if os.Getppid() != n.ppid {
			zeroize(n.vault[:])
			os.Exit(0)
		}
		// Did *I* black out? Then the silence was mine, not theirs.
		if now-lastTick > stall {
			logf("I blacked out for %.2fs. The silence was MINE. Re-baselining my watch and re-certifying.", now-lastTick)
			for _, p := range n.peers {
				if p.heard {
					p.lastSeen = now
				}
			}
			if n.xm != nil {
				for _, p := range n.xm.peers {
					if p.heard {
						p.lastSeen = now
					}
				}
			}
			n.clean = 0
			nextBeat = now
		}
		lastTick = now

		if now >= nextBeat {
			n.evaluate(now)
			n.sendBeat()
			n.sendXM()
			nextBeat += n.beat
			if nextBeat < now {
				nextBeat = now + n.beat
			}
		}
		if now >= nextAnxious {
			rng ^= rng << 13
			rng ^= rng >> 7
			rng ^= rng << 17
			logf("%s", anxious[rng%uint64(len(anxious))])
			nextAnxious = now + 4 + float64(rng%300)/100
		}
	}
}
