package discovery

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestParseSSDPLocationAndSameHostGuard(t *testing.T) {
	pkt := []byte("HTTP/1.1 200 OK\r\n" +
		"CACHE-CONTROL: max-age=1800\r\n" +
		"LOCATION: http://192.168.100.108:49152/description.xml\r\n" +
		"SERVER: Linux/5.15 UPnP/1.0 MiniDLNA/1.3\r\n\r\n")

	loc := parseSSDPLocation(pkt)
	if loc != "http://192.168.100.108:49152/description.xml" {
		t.Fatalf("parseSSDPLocation = %q", loc)
	}
	if !sameHostLocation(loc, net.ParseIP("192.168.100.108")) {
		t.Fatal("sameHostLocation rejected matching IP")
	}
	if sameHostLocation(loc, net.ParseIP("192.168.100.13")) {
		t.Fatal("sameHostLocation accepted mismatched IP (SSRF risk)")
	}
	if sameHostLocation("http://127.0.0.1:8080/x.xml", net.ParseIP("192.168.100.108")) {
		t.Fatal("sameHostLocation accepted loopback SSRF")
	}
	if sameHostLocation("file:///etc/passwd", net.ParseIP("192.168.100.108")) {
		t.Fatal("sameHostLocation accepted non-http scheme")
	}
}

func TestParseAndFetchUPnPFriendlyName(t *testing.T) {
	xmlBody := `<?xml version="1.0"?>
<root xmlns="urn:schemas-upnp-org:device-1-0">
  <device>
    <deviceType>urn:schemas-upnp-org:device:MediaRenderer:1</deviceType>
    <friendlyName>Living Room TV &amp; Cast</friendlyName>
  </device>
</root>`

	if got := parseUPnPFriendlyName(strings.NewReader(xmlBody)); got != "Living Room TV & Cast" {
		t.Fatalf("parseUPnPFriendlyName = %q, want Living Room TV & Cast", got)
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(xmlBody))
	}))
	defer srv.Close()

	got := fetchUPnPFriendlyName(context.Background(), srv.Client(), srv.URL)
	if got != "Living Room TV & Cast" {
		t.Fatalf("fetchUPnPFriendlyName = %q, want Living Room TV & Cast", got)
	}
}
