package arpcap

import (
	"bytes"
	"encoding/binary"
	"testing"

	"github.com/google/gopacket/layers"
)

func buildARPBytes(vlan bool, op uint16, sha, spa []byte) []byte {
	off := 14
	if vlan {
		off = 18
	}
	buf := make([]byte, off+28)
	if vlan {
		binary.BigEndian.PutUint16(buf[12:14], 0x8100)
		binary.BigEndian.PutUint16(buf[16:18], 0x0806)
	} else {
		binary.BigEndian.PutUint16(buf[12:14], 0x0806)
	}
	arp := buf[off:]
	binary.BigEndian.PutUint16(arp[0:2], 1)
	binary.BigEndian.PutUint16(arp[2:4], 0x0800)
	arp[4], arp[5] = 6, 4
	binary.BigEndian.PutUint16(arp[6:8], op)
	copy(arp[8:14], sha)
	copy(arp[14:18], spa)
	return buf
}

func TestParseFrameAndUnicastMAC(t *testing.T) {
	mac := []byte{0x00, 0x11, 0x22, 0x33, 0x44, 0x55}
	ip := []byte{192, 168, 1, 42}

	for _, vlan := range []bool{false, true} {
		raw := buildARPBytes(vlan, OpReply, mac, ip)
		copy(raw[6:12], mac)
		off := 14
		if vlan {
			off = 18
		}
		tha := []byte{0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x01}
		tpa := []byte{192, 168, 1, 1}
		copy(raw[off+18:off+24], tha)
		copy(raw[off+24:off+28], tpa)

		op, gotIP, gotMAC, ok := ParseFrame(raw, layers.LinkTypeEthernet)
		if !ok || op != OpReply || !bytes.Equal(gotIP, ip) || !bytes.Equal(gotMAC, mac) {
			t.Fatalf("vlan=%v: ok=%v op=%d ip=%v mac=%v", vlan, ok, op, gotIP, gotMAC)
		}
		f, ok := ParseARPFrame(raw, layers.LinkTypeEthernet)
		if !ok || f.Op != OpReply || !bytes.Equal(f.EthSrc, mac) || !bytes.Equal(f.SHA, mac) ||
			!bytes.Equal(f.SPA, ip) || !bytes.Equal(f.THA, tha) || !bytes.Equal(f.TPA, tpa) {
			t.Fatalf("ParseARPFrame vlan=%v failed: %+v ok=%v", vlan, f, ok)
		}
	}

	if _, _, _, ok := ParseFrame(make([]byte, 20), layers.LinkTypeEthernet); ok {
		t.Fatal("accepted truncated frame")
	}
	if IsValidUnicastMAC([]byte{0, 0, 0, 0, 0, 0}) || IsValidUnicastMAC([]byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff}) || IsValidUnicastMAC([]byte{0x01, 0x00, 0x5e, 0, 0, 1}) {
		t.Fatal("accepted non-unicast or zero MAC")
	}
	if !IsValidUnicastMAC(mac) {
		t.Fatal("rejected valid unicast MAC")
	}
}
