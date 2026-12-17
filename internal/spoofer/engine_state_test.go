package spoofer

import (
	"net"
	"net/netip"
	"testing"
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
	e := &Engine{stopChan: make(chan struct{})}
	mac, _ := net.ParseMAC("aa:bb:cc:dd:ee:ff")
	e.UpdateTargetMAC(mac)
	if e.TargetMAC.String() != "aa:bb:cc:dd:ee:ff" {
		t.Fatalf("unexpected MAC: %v", e.TargetMAC)
	}
	e.UpdateTargetMAC(nil) // ignored
	if e.TargetMAC.String() != "aa:bb:cc:dd:ee:ff" {
		t.Fatalf("nil MAC overwrote cache: %v", e.TargetMAC)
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
