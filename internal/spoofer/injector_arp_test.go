package spoofer

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"net"
	"sync"
	"testing"
	"time"
)

// arpRecordingWriter is a fake packetWriter injected through the
// openSpooferHandle seam. It records every written frame and counts write
// attempts that arrive after Close, so tests can assert total silence once
// the engine has stopped.
type arpRecordingWriter struct {
	mu               sync.Mutex
	frames           [][]byte
	closed           bool
	writesAfterClose int
}

func (w *arpRecordingWriter) WritePacketData(data []byte) error {
	cp := append([]byte(nil), data...)
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.closed {
		w.writesAfterClose++
		return fmt.Errorf("write after close")
	}
	w.frames = append(w.frames, cp)
	return nil
}

func (w *arpRecordingWriter) Close() {
	w.mu.Lock()
	w.closed = true
	w.mu.Unlock()
}

func (w *arpRecordingWriter) snapshot() (frames [][]byte, closed bool, writesAfterClose int) {
	w.mu.Lock()
	defer w.mu.Unlock()
	out := make([][]byte, len(w.frames))
	copy(out, w.frames)
	return out, w.closed, w.writesAfterClose
}

func waitForFrameCount(t *testing.T, w *arpRecordingWriter, n int, timeout time.Duration) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		frames, _, _ := w.snapshot()
		if len(frames) >= n {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	frames, _, _ := w.snapshot()
	t.Fatalf("timed out after %s waiting for %d frames; got %d", timeout, n, len(frames))
}

// arpFields is the decoded content of one Ethernet+ARP frame, using the exact
// layout produced by buildARPFrameFrom: EtherType at [12:14], ARP op at
// [20:22], SHA [22:28], SPA [28:32], THA [32:38], TPA [38:42].
type arpFields struct {
	ethDst net.HardwareAddr
	ethSrc net.HardwareAddr
	op     uint16
	sha    net.HardwareAddr
	spa    net.IP
	tha    net.HardwareAddr
	tpa    net.IP
}

func decodeARPFields(t *testing.T, raw []byte) arpFields {
	t.Helper()
	if len(raw) < 42 {
		t.Fatalf("frame too short for ARP: %d bytes", len(raw))
	}
	if et := binary.BigEndian.Uint16(raw[12:14]); et != 0x0806 {
		t.Fatalf("EtherType = %#04x, want 0x0806 (ARP)", et)
	}
	return arpFields{
		ethDst: append(net.HardwareAddr(nil), raw[0:6]...),
		ethSrc: append(net.HardwareAddr(nil), raw[6:12]...),
		op:     binary.BigEndian.Uint16(raw[20:22]),
		sha:    append(net.HardwareAddr(nil), raw[22:28]...),
		spa:    append(net.IP(nil), raw[28:32]...),
		tha:    append(net.HardwareAddr(nil), raw[32:38]...),
		tpa:    append(net.IP(nil), raw[38:42]...),
	}
}

func (f arpFields) matches(want arpFields) bool {
	return bytes.Equal(f.ethDst, want.ethDst) &&
		bytes.Equal(f.ethSrc, want.ethSrc) &&
		f.op == want.op &&
		bytes.Equal(f.sha, want.sha) &&
		f.spa.Equal(want.spa) &&
		bytes.Equal(f.tha, want.tha) &&
		f.tpa.Equal(want.tpa)
}

func (f arpFields) String() string {
	return fmt.Sprintf("ethDst=%s ethSrc=%s op=%d sha=%s spa=%s tha=%s tpa=%s",
		f.ethDst, f.ethSrc, f.op, f.sha, f.spa, f.tha, f.tpa)
}

func assertARPFrames(t *testing.T, frames [][]byte, want []arpFields, context string) {
	t.Helper()
	if len(frames) != len(want) {
		t.Fatalf("%s: got %d frames, want %d", context, len(frames), len(want))
	}
	for i, raw := range frames {
		got := decodeARPFields(t, raw)
		if !got.matches(want[i]) {
			t.Errorf("%s: frame %d = %s, want %s", context, i, got, want[i])
		}
	}
}

// newIPv4TestEngine builds an IPv4-only engine (GatewayIPv6 nil) so every
// emitted frame is ARP and field-level assertions stay unambiguous.
func newIPv4TestEngine() *Engine {
	hostMAC, _ := net.ParseMAC("02:00:00:00:00:01")
	targetMAC, _ := net.ParseMAC("02:00:00:00:00:02")
	gatewayMAC, _ := net.ParseMAC("02:00:00:00:00:fe")
	return &Engine{
		InterfaceName: "eth0",
		HostMAC:       hostMAC,
		TargetIP:      net.IPv4(192, 168, 1, 20),
		TargetMAC:     targetMAC,
		GatewayIP:     net.IPv4(192, 168, 1, 1),
		GatewayMAC:    gatewayMAC,
		stopChan:      make(chan struct{}),
	}
}

// expectedPoisonBurst lists the four IPv4 ARP frames sendSpoofPackets must
// emit per run, in send order: the two classic op=2 replies followed by the
// two unicast op=1 requests that carry the same poison.
func expectedPoisonBurst(e *Engine) []arpFields {
	return []arpFields{
		// op=2 reply: tell target we are the gateway.
		{ethDst: e.TargetMAC, ethSrc: e.HostMAC, op: 2, sha: e.HostMAC, spa: e.GatewayIP, tha: e.TargetMAC, tpa: e.TargetIP},
		// op=2 reply: tell gateway we are the target.
		{ethDst: e.GatewayMAC, ethSrc: e.HostMAC, op: 2, sha: e.HostMAC, spa: e.TargetIP, tha: e.GatewayMAC, tpa: e.GatewayIP},
		// op=1 request toward target: who-has TargetIP, tell GatewayIP.
		{ethDst: e.TargetMAC, ethSrc: e.HostMAC, op: 1, sha: e.HostMAC, spa: e.GatewayIP, tha: zeroEthMAC, tpa: e.TargetIP},
		// op=1 request toward gateway: who-has GatewayIP, tell TargetIP.
		{ethDst: e.GatewayMAC, ethSrc: e.HostMAC, op: 1, sha: e.HostMAC, spa: e.TargetIP, tha: zeroEthMAC, tpa: e.GatewayIP},
	}
}

// expectedCleanupBurst lists the six corrective frames cleanup() emits: three
// iterations of two op=2 replies advertising the REAL gateway/target MACs.
func expectedCleanupBurst(e *Engine) []arpFields {
	var out []arpFields
	for i := 0; i < 3; i++ {
		out = append(out,
			// Advertise the real gateway MAC to the target.
			arpFields{ethDst: e.TargetMAC, ethSrc: e.HostMAC, op: 2, sha: e.GatewayMAC, spa: e.GatewayIP, tha: e.TargetMAC, tpa: e.TargetIP},
			// Advertise the real target MAC to the gateway.
			arpFields{ethDst: e.GatewayMAC, ethSrc: e.HostMAC, op: 2, sha: e.TargetMAC, spa: e.TargetIP, tha: e.GatewayMAC, tpa: e.GatewayIP},
		)
	}
	return out
}

func TestSpoofLoopSendsARPRequestsAlongsideReplies(t *testing.T) {
	w := &arpRecordingWriter{}
	origOpen := openSpooferHandle
	t.Cleanup(func() { openSpooferHandle = origOpen })
	openSpooferHandle = func(string) (packetWriter, error) { return w, nil }

	e := newIPv4TestEngine()
	if err := e.Start(); err != nil {
		t.Fatalf("Start: %v", err)
	}

	wantPoison := expectedPoisonBurst(e)
	burst := len(wantPoison)

	// The first poisoning runs immediately at spoofLoop start: the op=1
	// requests must be part of that first burst, not deferred to the first
	// 2s tick. One second is well under spoofInterval, so seeing the full
	// burst (replies AND requests) within it proves immediacy.
	waitForFrameCount(t, w, burst, time.Second)
	frames, _, _ := w.snapshot()
	assertARPFrames(t, frames[:burst], wantPoison, "immediate poison burst")

	// Every 2s tick repeats the identical burst.
	waitForFrameCount(t, w, 3*burst, 3*spoofInterval)
	frames, _, _ = w.snapshot()
	assertARPFrames(t, frames[burst:2*burst], wantPoison, "first tick burst")
	assertARPFrames(t, frames[2*burst:3*burst], wantPoison, "second tick burst")

	// Stop: the corrective cleanup burst must stay op=2 advertising the real
	// MACs, and nothing may be written once Stop has returned.
	e.Stop()
	frames, closed, writesAfterClose := w.snapshot()
	if !closed {
		t.Fatal("expected handle to be closed after Stop")
	}
	wantCleanup := expectedCleanupBurst(e)
	if len(frames) < 3*burst+len(wantCleanup) {
		t.Fatalf("got %d frames after Stop, want at least %d", len(frames), 3*burst+len(wantCleanup))
	}
	cleanupStart := len(frames) - len(wantCleanup)
	assertARPFrames(t, frames[cleanupStart:], wantCleanup, "cleanup burst")
	// Everything before the cleanup burst must be a poison frame (op=1
	// request or op=2 reply sourced from HostMAC), never a heal frame.
	for i, raw := range frames[:cleanupStart] {
		got := decodeARPFields(t, raw)
		poison := false
		for _, want := range wantPoison {
			if got.matches(want) {
				poison = true
				break
			}
		}
		if !poison {
			t.Errorf("frame %d before cleanup is not a poison frame: %s", i, got)
		}
	}

	countAfterStop := len(frames)
	time.Sleep(spoofInterval + 500*time.Millisecond)
	frames, _, writesAfterClose = w.snapshot()
	if len(frames) != countAfterStop {
		t.Fatalf("frames written after Stop returned: got %d, want %d", len(frames), countAfterStop)
	}
	if writesAfterClose != 0 {
		t.Fatalf("%d write attempts after handle close", writesAfterClose)
	}
}

func TestHealGatewaySendsOnlyOP2RepliesWithRealMACs(t *testing.T) {
	w := &arpRecordingWriter{}
	origOpen := openSpooferHandle
	t.Cleanup(func() { openSpooferHandle = origOpen })
	openSpooferHandle = func(string) (packetWriter, error) { return w, nil }

	e := newIPv4TestEngine()
	if err := e.Start(); err != nil {
		t.Fatalf("Start: %v", err)
	}
	waitForFrameCount(t, w, 4, time.Second)
	before, _, _ := w.snapshot()

	// HealGateway runs between ticks (well inside the first 2s window), so
	// the only frames it adds are its own corrective burst.
	e.HealGateway()

	frames, _, _ := w.snapshot()
	heal := frames[len(before):]
	if len(heal) != 3 {
		t.Fatalf("HealGateway wrote %d frames, want 3", len(heal))
	}
	want := arpFields{
		ethDst: e.GatewayMAC, ethSrc: e.HostMAC, op: 2,
		sha: e.TargetMAC, spa: e.TargetIP, tha: e.GatewayMAC, tpa: e.GatewayIP,
	}
	for i, raw := range heal {
		got := decodeARPFields(t, raw)
		if got.op != 2 {
			t.Errorf("heal frame %d has op=%d, want op=2 reply", i, got.op)
		}
		if !got.matches(want) {
			t.Errorf("heal frame %d = %s, want %s", i, got, want)
		}
	}
	e.Stop()
}
