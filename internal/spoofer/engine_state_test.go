package spoofer

import (
	"bytes"
	"fmt"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
)

func TestEnginePauseResume(t *testing.T) {
	e := &Engine{stopChan: make(chan struct{})}

	if e.IsPaused() {
		t.Fatal("new engine should not be paused")
	}
	e.Pause()
	e.Pause() // idempotent
	if !e.IsPaused() {
		t.Fatal("expected paused after Pause()")
	}
	e.Resume()
	e.Resume() // idempotent
	if e.IsPaused() {
		t.Fatal("expected running after Resume()")
	}
}

func TestEngineUpdateTargetMAC(t *testing.T) {
	hostMAC, _ := net.ParseMAC("02:00:00:00:00:01")
	gatewayMAC, _ := net.ParseMAC("02:00:00:00:00:fe")
	e := &Engine{
		HostMAC:    hostMAC,
		GatewayMAC: gatewayMAC,
		stopChan:   make(chan struct{}),
	}
	mac, _ := net.ParseMAC("aa:bb:cc:dd:ee:ff")
	e.UpdateTargetMAC(mac)
	if e.TargetMAC.String() != "aa:bb:cc:dd:ee:ff" {
		t.Fatalf("unexpected MAC: %v", e.TargetMAC)
	}
	for _, bad := range []net.HardwareAddr{
		nil,
		{0, 0, 0, 0, 0, 0},
		{0xff, 0xff, 0xff, 0xff, 0xff, 0xff},
		{0x01, 0x00, 0x5e, 0x00, 0x00, 0x01},
		hostMAC,
		gatewayMAC,
	} {
		e.UpdateTargetMAC(bad)
		if e.TargetMAC.String() != "aa:bb:cc:dd:ee:ff" {
			t.Fatalf("invalid MAC %v overwrote cache: %v", bad, e.TargetMAC)
		}
	}
}

func TestHealGatewayNoHandle(t *testing.T) {
	// Zero-value engine (no pcap handle, no IPs/MACs) must no-op, not panic.
	e := &Engine{stopChan: make(chan struct{})}
	e.HealGateway()
}

func TestEngineUpdateTargetMACResetsIPv6(t *testing.T) {
	first, _ := net.ParseMAC("aa:bb:cc:dd:ee:01")
	second, _ := net.ParseMAC("aa:bb:cc:dd:ee:02")
	addr := netip.MustParseAddr("2001:db8::abcd")
	e := &Engine{
		GatewayIPv6:     net.ParseIP("fe80::1"),
		targetLinkLocal: net.ParseIP("fe80::abcd"),
		targetIP6:       map[netip.Addr]struct{}{addr: {}},
		targetIP6Order:  []netip.Addr{addr},
		stopChan:        make(chan struct{}),
	}
	e.UpdateTargetMAC(first)
	e.UpdateTargetMAC(first) // unchanged: keep learned state
	if e.TargetIPv6Count() != 1 || e.targetLinkLocal == nil {
		t.Fatal("unchanged MAC reset IPv6 state")
	}
	e.UpdateTargetMAC(second)
	if e.TargetIPv6Count() != 0 || len(e.targetIP6Order) != 0 || e.targetLinkLocal != nil {
		t.Fatalf("MAC change kept stale IPv6 state: count=%d order=%v ll=%v", e.TargetIPv6Count(), e.targetIP6Order, e.targetLinkLocal)
	}
	if e.GetTargetMAC().String() != second.String() {
		t.Fatalf("target MAC = %v, want %v", e.GetTargetMAC(), second)
	}
}

type recordingWriter struct {
	mu           sync.Mutex
	frames       [][]byte
	closed       bool
	firstEntered chan struct{}
	releaseFirst chan struct{}
	blockedFirst bool
}

func (w *recordingWriter) WritePacketData(data []byte) error {
	w.mu.Lock()
	shouldBlock := !w.blockedFirst && w.firstEntered != nil
	if shouldBlock {
		w.blockedFirst = true
	}
	w.mu.Unlock()

	if shouldBlock {
		close(w.firstEntered)
		<-w.releaseFirst
	}

	cp := append([]byte(nil), data...)
	w.mu.Lock()
	if w.closed {
		w.mu.Unlock()
		return fmt.Errorf("write after close")
	}
	w.frames = append(w.frames, cp)
	w.mu.Unlock()
	return nil
}

func (w *recordingWriter) Close() {
	w.mu.Lock()
	w.closed = true
	w.mu.Unlock()
}

func TestEngineStopWaitsForLoopAndNeverPoisonsAfterHeal(t *testing.T) {
	hostMAC, _ := net.ParseMAC("02:00:00:00:00:01")
	targetMAC, _ := net.ParseMAC("02:00:00:00:00:02")
	gatewayMAC, _ := net.ParseMAC("02:00:00:00:00:fe")

	w := &recordingWriter{
		firstEntered: make(chan struct{}),
		releaseFirst: make(chan struct{}),
	}
	origOpen := openSpooferHandle
	t.Cleanup(func() { openSpooferHandle = origOpen })
	openSpooferHandle = func(string) (packetWriter, error) { return w, nil }

	e := &Engine{
		InterfaceName: "eth0",
		HostMAC:       hostMAC,
		TargetIP:      net.IPv4(192, 168, 1, 20),
		TargetMAC:     targetMAC,
		GatewayIP:     net.IPv4(192, 168, 1, 1),
		GatewayMAC:    gatewayMAC,
		GatewayIPv6:   net.ParseIP("fe80::1"),
		ipv6Prefixes:  []netip.Prefix{netip.MustParsePrefix("2001:db8::/64")},
		stopChan:      make(chan struct{}),
	}

	if err := e.Start(); err != nil {
		t.Fatalf("Start failed: %v", err)
	}
	// Wait until spoofLoop is blocked mid-write inside its first poison burst.
	<-w.firstEntered

	stopDone := make(chan struct{})
	go func() {
		defer close(stopDone)
		e.Stop()
	}()

	// Concurrently feed on-link IPv6 observations while Stop is waiting.
	var obsWG sync.WaitGroup
	obsWG.Add(1)
	go func() {
		defer obsWG.Done()
		for i := 1; i <= 20; i++ {
			e.ObserveTargetIPv6(fmt.Sprintf("2001:db8::%x", i))
			time.Sleep(5 * time.Millisecond)
		}
	}()

	// Hold spoofLoop longer than the legacy 100ms sleep to verify WaitGroup sync.
	time.Sleep(150 * time.Millisecond)
	select {
	case <-stopDone:
		t.Fatal("Stop returned before spoofLoop exited")
	default:
	}

	close(w.releaseFirst)
	<-stopDone
	obsWG.Wait()

	// Idempotent second Stop.
	e.Stop()

	w.mu.Lock()
	defer w.mu.Unlock()
	if !w.closed {
		t.Fatal("expected handle to be closed after Stop")
	}
	if len(w.frames) == 0 {
		t.Fatal("expected frames to be written")
	}

	isHealFrame := func(raw []byte) (isHeal, isPoison bool) {
		pkt := gopacket.NewPacket(raw, layers.LinkTypeEthernet, gopacket.Default)
		if arpLayer := pkt.Layer(layers.LayerTypeARP); arpLayer != nil {
			arp := arpLayer.(*layers.ARP)
			if bytes.Equal(arp.SourceHwAddress, hostMAC) {
				return false, true
			}
			return true, false
		}
		if naLayer := pkt.Layer(layers.LayerTypeICMPv6NeighborAdvertisement); naLayer != nil {
			na := naLayer.(*layers.ICMPv6NeighborAdvertisement)
			if len(na.Options) > 0 && bytes.Equal(na.Options[0].Data, hostMAC) {
				return false, true
			}
			return true, false
		}
		return false, false
	}

	seenHeal := false
	healCount := 0
	for i, raw := range w.frames {
		heal, poison := isHealFrame(raw)
		if heal {
			seenHeal = true
			healCount++
		}
		if poison && seenHeal {
			t.Fatalf("poison frame emitted at index %d after heal burst began", i)
		}
	}
	if healCount == 0 {
		t.Fatal("expected corrective heal frames during Stop")
	}
}
