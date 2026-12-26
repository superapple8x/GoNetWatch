package session

import (
	"bytes"
	"context"
	"net"
	"testing"
	"time"

	"gonetwatch/internal/spoofer"
)

// probeTestEngine returns a zero-value engine, mirroring
// supervisor_test.go's testEngine: Pause/IsPaused work without root or pcap.
func probeTestEngine() *spoofer.Engine {
	return &spoofer.Engine{}
}

// acceptOne delivers the next accepted connection on the returned channel.
// The channel is never closed, so a receive only fires on a real connection.
func acceptOne(ln net.Listener) <-chan net.Conn {
	ch := make(chan net.Conn, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		ch <- conn
	}()
	return ch
}

// closedTCPPort returns a loopback TCP port with no listener on it.
func closedTCPPort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	return ln.Addr().(*net.TCPAddr).Port
}

// closedUDPPort returns a loopback UDP port with no listener on it.
func closedUDPPort(t *testing.T) int {
	t.Helper()
	pc, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	return pc.LocalAddr().(*net.UDPAddr).Port
}

func listenTCP(t *testing.T) (net.Listener, int) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	return ln, ln.Addr().(*net.TCPAddr).Port
}

// 1. A TCP probe reaches a local listener on 127.0.0.1.
func TestActiveProbeBurstTCPConnects(t *testing.T) {
	ln, port := listenTCP(t)
	accepted := acceptOne(ln)

	cfg := probeConfig{
		Delay:       10 * time.Millisecond,
		DialTimeout: 500 * time.Millisecond,
		TCPPorts:    []int{port},
		NBNSPort:    closedUDPPort(t),
	}
	runActiveProbeBurst(context.Background(), "127.0.0.1", probeTestEngine(), cfg)

	select {
	case conn := <-accepted:
		conn.Close()
	case <-time.After(2 * time.Second):
		t.Fatal("listener did not accept the probe connection within 2s")
	}
}

// 2. Canceling ctx before the delay elapses means no probe ever fires.
func TestActiveProbeBurstCtxCancelBeforeDelay(t *testing.T) {
	ln, port := listenTCP(t)
	accepted := acceptOne(ln)

	ctx, cancel := context.WithCancel(context.Background())
	cfg := probeConfig{
		Delay:       300 * time.Millisecond,
		DialTimeout: 200 * time.Millisecond,
		TCPPorts:    []int{port},
		NBNSPort:    closedUDPPort(t),
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		runActiveProbeBurst(ctx, "127.0.0.1", probeTestEngine(), cfg)
	}()
	time.Sleep(50 * time.Millisecond) // well before the 300ms delay elapses
	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("runActiveProbeBurst did not return after ctx cancel")
	}
	// Wait past the original delay + dial timeout: nothing may connect.
	select {
	case conn := <-accepted:
		conn.Close()
		t.Fatal("probe connected despite canceled context")
	case <-time.After(600 * time.Millisecond):
	}
}

// 3. cfg.Disable suppresses the burst entirely.
func TestActiveProbeBurstDisabled(t *testing.T) {
	ln, port := listenTCP(t)
	accepted := acceptOne(ln)

	cfg := probeConfig{
		Delay:       10 * time.Millisecond,
		DialTimeout: 200 * time.Millisecond,
		TCPPorts:    []int{port},
		NBNSPort:    closedUDPPort(t),
		Disable:     true,
	}
	runActiveProbeBurst(context.Background(), "127.0.0.1", probeTestEngine(), cfg)

	select {
	case conn := <-accepted:
		conn.Close()
		t.Fatal("probe connected despite Disable=true")
	case <-time.After(500 * time.Millisecond):
	}
}

// 4. A paused engine suppresses the burst entirely.
func TestActiveProbeBurstPausedEngine(t *testing.T) {
	ln, port := listenTCP(t)
	accepted := acceptOne(ln)

	engine := probeTestEngine()
	engine.Pause()
	cfg := probeConfig{
		Delay:       10 * time.Millisecond,
		DialTimeout: 200 * time.Millisecond,
		TCPPorts:    []int{port},
		NBNSPort:    closedUDPPort(t),
	}
	runActiveProbeBurst(context.Background(), "127.0.0.1", engine, cfg)

	select {
	case conn := <-accepted:
		conn.Close()
		t.Fatal("probe connected despite paused engine")
	case <-time.After(500 * time.Millisecond):
	}
}

// 5. The NBNS probe sends the ~50-byte NBSTAT node-status query.
func TestActiveProbeBurstNBNSQuery(t *testing.T) {
	pc, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	port := pc.LocalAddr().(*net.UDPAddr).Port

	cfg := probeConfig{
		Delay:       10 * time.Millisecond,
		DialTimeout: 300 * time.Millisecond,
		TCPPorts:    []int{closedTCPPort(t)},
		NBNSPort:    port,
	}
	runActiveProbeBurst(context.Background(), "127.0.0.1", probeTestEngine(), cfg)

	pc.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 512)
	n, _, err := pc.ReadFromUDP(buf)
	if err != nil {
		t.Fatalf("no NBNS datagram received: %v", err)
	}
	if n < 46 || n > 54 {
		t.Fatalf("NBNS datagram length = %d, want ~50", n)
	}
	tail := buf[n-4 : n]
	if tail[0] != 0x00 || tail[1] != 0x21 || tail[2] != 0x00 || tail[3] != 0x01 {
		t.Fatalf("NBNS datagram last 4 bytes = % x, want 00 21 00 01 (NBSTAT type, IN class)", tail)
	}
	if !bytes.Contains(buf[:n], []byte("CKAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")) {
		t.Fatal("NBNS datagram missing the encoded wildcard name")
	}
}

// The constructed query is exactly the well-known 50-byte nmap-style probe.
func TestNBNSNodeStatusQueryFormat(t *testing.T) {
	q := nbnsNodeStatusQuery
	if len(q) != 50 {
		t.Fatalf("len(nbnsNodeStatusQuery) = %d, want 50", len(q))
	}
	if q[4] != 0x00 || q[5] != 0x01 {
		t.Fatalf("QDCOUNT bytes = % x, want 00 01", q[4:6])
	}
	if q[12] != 0x20 {
		t.Fatalf("name length byte = %#x, want 0x20", q[12])
	}
	if string(q[13:45]) != "CKAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA" {
		t.Fatalf("encoded name = %q, want the encoded wildcard", q[13:45])
	}
	tail := q[len(q)-4:]
	if tail[0] != 0x00 || tail[1] != 0x21 || tail[2] != 0x00 || tail[3] != 0x01 {
		t.Fatalf("last 4 bytes = % x, want 00 21 00 01", tail)
	}
}

func TestActiveProbeBurstSSDP(t *testing.T) {
	pc, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	port := pc.LocalAddr().(*net.UDPAddr).Port

	cfg := probeConfig{
		Delay:       10 * time.Millisecond,
		DialTimeout: 300 * time.Millisecond,
		TCPPorts:    []int{closedTCPPort(t)},
		NBNSPort:    closedUDPPort(t),
		SSDPPort:    port,
	}
	runActiveProbeBurst(context.Background(), "127.0.0.1", probeTestEngine(), cfg)

	pc.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 512)
	n, _, err := pc.ReadFromUDP(buf)
	if err != nil {
		t.Fatalf("no SSDP datagram received: %v", err)
	}
	if !bytes.HasPrefix(buf[:n], []byte("M-SEARCH * HTTP/1.1\r\n")) {
		t.Fatalf("unexpected SSDP probe payload: %q", string(buf[:n]))
	}
}
