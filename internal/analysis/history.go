package analysis

import (
	"gonetwatch/internal/models"
	"net"
	"strings"
	"time"
)

const SamplesPerSecond = int(time.Second / rateInterval)
const HistorySize = 300 * SamplesPerSecond

// Sample holds rates for one completed capture interval, not a UI refresh.
type Sample struct {
	Total, Download, Upload, PPS float64
}

type historyBucket struct {
	index int64
	Sample
}

type trafficDir uint8

const (
	dirNone trafficDir = iota
	dirUpload
	dirDownload
)

// maxLocalIPs bounds the local-address set. Android rotates RFC 8981 privacy
// addresses, so a long MITM session must not grow this map without limit.
const maxLocalIPs = 64

// AsymmetricMinUploadBytes is the minimum target upload volume with zero target
// download before flagging one-way MITM (gateway ARP/NDP rejected or bypassed).
const AsymmetricMinUploadBytes int64 = 8 * 1024

// IsAsymmetricMITM reports whether a MITM session has captured sustained
// target upload traffic with zero target download traffic.
func IsAsymmetricMITM(uploadBytes, downloadBytes int64) bool {
	return uploadBytes >= AsymmetricMinUploadBytes && downloadBytes == 0
}

// SetLocalIPs defines the host boundary before processing the first frame.
func (s *TrafficStats) SetLocalIPs(ips []string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.localIPs = make(map[string]bool, len(ips))
	s.localIPOrder = s.localIPOrder[:0]
	for _, ip := range ips {
		if ip == "" || s.localIPs[ip] {
			continue
		}
		s.localIPs[ip] = true
		s.localIPOrder = append(s.localIPOrder, ip)
	}
	// A single local IP means localIPs describes one host (the MITM target).
	// Remember it so traffic from dynamically learned IPv6 addresses can
	// refresh the same liveness timestamp.
	s.localTarget = ""
	if len(s.localIPs) == 1 {
		for ip := range s.localIPs {
			s.localTarget = ip
		}
	}
}

// AddLocalIP extends the local-address set at runtime (used to learn the MITM
// target's rotating IPv6 addresses). It reports whether ip was new.
func (s *TrafficStats) AddLocalIP(ip string) bool {
	ip = strings.TrimSpace(ip)
	if ip == "" {
		return false
	}
	// Fast path: tshark emits canonical addresses, so steady-state packets hit
	// the map without ParseIP/String allocations.
	s.mu.Lock()
	if s.localIPs[ip] {
		s.mu.Unlock()
		return false
	}
	s.mu.Unlock()

	if parsed := net.ParseIP(ip); parsed != nil {
		ip = parsed.String()
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if s.localIPs == nil {
		s.localIPs = make(map[string]bool, 8)
	}
	if s.localIPs[ip] {
		return false
	}
	for len(s.localIPs) >= maxLocalIPs {
		evicted := false
		for i, old := range s.localIPOrder {
			if old == s.localTarget {
				continue
			}
			delete(s.localIPs, old)
			s.localIPOrder = append(s.localIPOrder[:i], s.localIPOrder[i+1:]...)
			evicted = true
			break
		}
		if !evicted {
			return false // only the pinned liveness target remains
		}
	}
	s.localIPs[ip] = true
	s.localIPOrder = append(s.localIPOrder, ip)
	return true
}

func (s *TrafficStats) directionLocked(srcIP, dstIP string) trafficDir {
	if len(s.localIPs) == 0 {
		return dirNone
	}
	src := srcIP != "" && s.localIPs[srcIP]
	dst := dstIP != "" && s.localIPs[dstIP]
	// Loopback, transit and unattributed traffic count only in the total.
	if src && !dst {
		return dirUpload
	}
	if dst && !src {
		return dirDownload
	}
	return dirNone
}

func (s *TrafficStats) recordHistory(index int64, pkt models.PacketData, dir trafficDir) {
	b := &s.history[index%int64(len(s.history))]
	if b.index > index {
		return
	}
	if b.index != index {
		*b = historyBucket{index: index}
	}
	rate := float64(pkt.Length) * 8 * float64(SamplesPerSecond)
	b.Total += rate
	b.PPS += float64(SamplesPerSecond)
	if dir == dirUpload {
		b.Upload += rate
	} else if dir == dirDownload {
		b.Download += rate
	}
}

// Caller holds mu. Copy only scalar aggregates; no per-host history is retained.
func (s *TrafficStats) historyAt(end int64) []Sample {
	start := max(0, end-int64(HistorySize))
	out := make([]Sample, end-start)
	for i := range out {
		index := start + int64(i)
		b := &s.history[index%int64(len(s.history))]
		if b.index == index {
			out[i] = b.Sample
		}
	}
	return out
}
