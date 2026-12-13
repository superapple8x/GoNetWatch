package spoofer

import (
	"net"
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
