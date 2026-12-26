package discovery

import (
	"bufio"
	"bytes"
	"context"
	"encoding/xml"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

const (
	ssdpMulticastIP    = "239.255.255.250"
	ssdpPort           = 1900
	ssdpFetchTimeout   = 1500 * time.Millisecond
	ssdpMaxXMLBytes    = 64 * 1024
	ssdpRetryDelay     = 3 * time.Second
)

var ssdpMSearchRoot = []byte(
	"M-SEARCH * HTTP/1.1\r\n" +
		"HOST: 239.255.255.250:1900\r\n" +
		"MAN: \"ssdp:discover\"\r\n" +
		"MX: 2\r\n" +
		"ST: upnp:rootdevice\r\n" +
		"\r\n",
)

var ssdpMSearchAll = []byte(
	"M-SEARCH * HTTP/1.1\r\n" +
		"HOST: 239.255.255.250:1900\r\n" +
		"MAN: \"ssdp:discover\"\r\n" +
		"MX: 2\r\n" +
		"ST: ssdp:all\r\n" +
		"\r\n",
)

// watchSSDP discovers UPnP friendly names for target IPs by sending SSDP
// M-SEARCH queries on the scan interface, extracting LOCATION URLs from
// replies, and fetching the device's <friendlyName> XML element (strictly
// pinned to the responder's own IP with no redirects).
func watchSSDP(
	ctx context.Context,
	localIP net.IP,
	ips []net.IP,
	isResolved func(string) bool,
	emit func(ipStr, raw string) bool,
) {
	if len(ips) == 0 || ctx.Err() != nil {
		return
	}

	wantIPs := make(map[string]struct{}, len(ips))
	for _, ip := range ips {
		wantIPs[ip.String()] = struct{}{}
	}

	conn, err := net.ListenUDP("udp4", nil)
	if err != nil {
		return
	}
	defer conn.Close()
	setMulticastIface(conn, localIP)

	go func() {
		<-ctx.Done()
		_ = conn.SetReadDeadline(time.Now())
	}()

	var (
		mu      sync.Mutex
		fetched = make(map[string]struct{})
		fetchWG sync.WaitGroup
	)

	client := &http.Client{
		Timeout: ssdpFetchTimeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	var readWG sync.WaitGroup
	readWG.Add(1)
	go func() {
		defer readWG.Done()
		buf := make([]byte, 2048)
		for {
			n, src, err := conn.ReadFromUDP(buf)
			if err != nil {
				return
			}
			if src == nil || src.IP == nil {
				continue
			}
			ip4 := src.IP.To4()
			if ip4 == nil {
				continue
			}
			ipStr := ip4.String()
			if _, wanted := wantIPs[ipStr]; !wanted || isResolved(ipStr) {
				continue
			}
			loc := parseSSDPLocation(buf[:n])
			if loc == "" || !sameHostLocation(loc, ip4) {
				continue
			}
			mu.Lock()
			if _, seen := fetched[ipStr]; seen {
				mu.Unlock()
				continue
			}
			fetched[ipStr] = struct{}{}
			mu.Unlock()

			fetchWG.Add(1)
			go func(ipStr, loc string) {
				defer fetchWG.Done()
				if name := fetchUPnPFriendlyName(ctx, client, loc); name != "" {
					emit(ipStr, name)
				}
			}(ipStr, loc)
		}
	}()

	dst := &net.UDPAddr{IP: net.ParseIP(ssdpMulticastIP), Port: ssdpPort}
	delays := []time.Duration{0, ssdpRetryDelay}
	for pass := 0; ctx.Err() == nil; pass++ {
		wait := watchRetryInterval
		if pass < len(delays) {
			wait = delays[pass]
		}
		if wait > 0 {
			t := time.NewTimer(wait)
			select {
			case <-ctx.Done():
				t.Stop()
				goto done
			case <-t.C:
			}
		}
		if ctx.Err() != nil {
			break
		}
		_, _ = conn.WriteToUDP(ssdpMSearchRoot, dst)
		_, _ = conn.WriteToUDP(ssdpMSearchAll, dst)
	}

done:
	readWG.Wait()
	fetchWG.Wait()
}

// parseSSDPLocation extracts the LOCATION header value from an SSDP HTTP reply.
func parseSSDPLocation(pkt []byte) string {
	sc := bufio.NewScanner(bytes.NewReader(pkt))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			break
		}
		if len(line) > len("location:") && strings.EqualFold(line[:len("location:")], "location:") {
			return strings.TrimSpace(line[len("location:"):])
		}
	}
	return ""
}

// sameHostLocation ensures a UPnP LOCATION URL uses http/https and points
// strictly to the responder's own IPv4 address (preventing SSRF from spoofed
// LAN SSDP replies).
func sameHostLocation(rawURL string, responderIP net.IP) bool {
	u, err := url.Parse(rawURL)
	if err != nil {
		return false
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return false
	}
	host := u.Hostname()
	if host == "" {
		return false
	}
	parsed := net.ParseIP(host).To4()
	return parsed != nil && parsed.Equal(responderIP.To4())
}

func fetchUPnPFriendlyName(ctx context.Context, client *http.Client, rawURL string) string {
	fctx, cancel := context.WithTimeout(ctx, ssdpFetchTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(fctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return ""
	}
	resp, err := client.Do(req)
	if err != nil {
		return ""
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return ""
	}
	return parseUPnPFriendlyName(io.LimitReader(resp.Body, ssdpMaxXMLBytes))
}

// parseUPnPFriendlyName extracts the first non-empty <friendlyName> text from a
// UPnP device description XML document.
func parseUPnPFriendlyName(r io.Reader) string {
	dec := xml.NewDecoder(r)
	dec.Strict = false
	for {
		tok, err := dec.Token()
		if err != nil {
			if errors.Is(err, io.EOF) {
				return ""
			}
			return ""
		}
		start, ok := tok.(xml.StartElement)
		if !ok || !strings.EqualFold(start.Name.Local, "friendlyName") {
			continue
		}
		var text string
		if err := dec.DecodeElement(&text, &start); err != nil {
			return ""
		}
		if trimmed := strings.TrimSpace(text); trimmed != "" {
			return trimmed
		}
	}
}
