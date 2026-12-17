package reporting

import (
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"io"
	"os"
	"strconv"
	"strings"
	"time"

	"gonetwatch/internal/storage"
)

// Save never truncates an existing destination (especially the history database).
// Reports are created world-readable (0644, in 0755 directories) and chowned to
// SUDO_UID/SUDO_GID when run under sudo so non-root users can open them.
func Save(s storage.Snapshot, format, dir, path string) (string, error) {
	if format != "html" && format != "csv" && format != "json" {
		return "", fmt.Errorf("unsupported format: %s", format)
	}
	var f *os.File
	var err error
	if path == "" {
		_, statErr := os.Stat(dir)
		if err = os.MkdirAll(dir, 0755); err != nil {
			return "", err
		}
		if errors.Is(statErr, os.ErrNotExist) {
			_ = os.Chmod(dir, 0755)
			chownToSudoUser(dir)
		}
		f, err = os.CreateTemp(dir, "report_"+s.End.Format("20060102_150405")+"_*."+format)
	} else {
		f, err = os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0644)
	}
	if err != nil {
		return "", err
	}
	if err = f.Chmod(0644); err != nil {
		f.Close()
		os.Remove(f.Name())
		return "", err
	}
	chownFileToSudoUser(f)
	switch format {
	case "json":
		var families map[string]int
		if ds := summarizeDevices(s); ds != nil && len(ds.FamilyMap) > 0 {
			families = ds.FamilyMap
		}
		err = json.NewEncoder(f).Encode(struct {
			storage.Snapshot
			DNS            *dnsSummary    `json:",omitempty"`
			DeviceFamilies map[string]int `json:",omitempty"`
		}{s, summarizeDNS(s), families})
	case "csv":
		err = writeCSV(f, s)
	case "html":
		err = renderHTML(f, s)
	}
	if err = errors.Join(err, f.Close()); err != nil {
		os.Remove(f.Name())
		return "", err
	}
	return f.Name(), nil
}

func sudoOwner() (uid, gid int, ok bool) {
	if os.Geteuid() != 0 {
		return 0, 0, false
	}
	u, err := strconv.Atoi(os.Getenv("SUDO_UID"))
	if err != nil || u <= 0 {
		return 0, 0, false
	}
	g, err := strconv.Atoi(os.Getenv("SUDO_GID"))
	if err != nil || g < 0 {
		return 0, 0, false
	}
	return u, g, true
}

func chownFileToSudoUser(f *os.File) {
	if uid, gid, ok := sudoOwner(); ok {
		_ = f.Chown(uid, gid)
	}
}

func chownToSudoUser(path string) {
	if uid, gid, ok := sudoOwner(); ok {
		_ = os.Chown(path, uid, gid)
	}
}

func writeCSV(w io.Writer, s storage.Snapshot) error {
	c := csv.NewWriter(w)
	header := []string{"session_id", "start_utc", "duration_ns", "total_bytes", "download_bytes", "upload_bytes", "packets", "parse_errors", "analysis_drops", "incomplete", "status"}
	var dnsWidth int
	var events map[int64]dnsEvents
	if summarizeDNS(s) != nil {
		extra := dnsHeaders()
		dnsWidth = len(extra)
		header = append(header, extra...)
		header = append(header, "dns_alerts_opened", "dns_alerts_recovered")
		events = dnsTransitions(s)
	}
	if err := c.Write(header); err != nil {
		return err
	}
	num := func(n int64) string { return strconv.FormatInt(n, 10) }
	for _, r := range s.Intervals {
		record := []string{num(s.ID), r.Start.UTC().Format(time.RFC3339Nano), num(r.DurationNS), num(r.Bytes), num(r.Download), num(r.Upload), num(r.Packets), num(r.ParseErrors), num(r.AnalysisDrops), strconv.FormatBool(s.Incomplete), s.Status}
		if dnsWidth > 0 {
			record = append(record, dnsCells(r, dnsWidth)...)
			event := events[int64(r.Start.Sub(s.Start)/time.Second)]
			record = append(record, strings.Join(event.opened, "|"), strings.Join(event.recovered, "|"))
		}
		if err := c.Write(record); err != nil {
			return err
		}
	}
	c.Flush()
	return c.Error()
}

type trend struct {
	Name, Peak, Average string
	SVG                 template.HTML
}

// Reduce each time slice to its peak, preserving short spikes on long runs.
func trends(s storage.Snapshot) []trend {
	duration := s.End.Sub(s.Start).Seconds()
	if len(s.Intervals) == 0 || duration <= 0 {
		return nil
	}
	const width = 720
	var bins [4][width]float64
	var peaks, totals [4]float64
	var seconds float64
	for _, r := range s.Intervals {
		d := float64(r.DurationNS) / 1e9
		if d <= 0 {
			continue
		}
		seconds += d
		offset := r.Start.Sub(s.Start).Seconds()
		x := max(0, int(offset/duration*width))
		end := min(width, max(x+1, int((offset+d)/duration*width)))
		for i, n := range []int64{r.Bytes * 8, r.Download * 8, r.Upload * 8, r.Packets} {
			v := float64(n) / d
			peaks[i] = max(peaks[i], v)
			totals[i] += float64(n)
			for j := x; j < end; j++ {
				bins[i][j] = max(bins[i][j], v)
			}
		}
	}
	if seconds == 0 {
		return nil
	}
	var out []trend
	for i, name := range []string{"Total bandwidth", "Download", "Upload", "Packet rate"} {
		format := formatBps
		if i == 3 {
			format = func(v float64) string { return fmt.Sprintf("%.1f pps", v) }
		}
		var svg strings.Builder
		color := []string{"#88aaff", "#73daca", "#bb9af7", "#ffbf69"}[i]
		fmt.Fprintf(&svg, `<svg viewBox="0 0 720 48" width="100%%"><path stroke="%s" d="`, color)
		for j, v := range bins[i] {
			if v > 0 {
				fmt.Fprintf(&svg, "M%d 48v-%.2f", j, max(1, 47*v/peaks[i]))
			}
		}
		svg.WriteString(`"/></svg>`)
		out = append(out, trend{name, format(peaks[i]), format(totals[i] / seconds), template.HTML(svg.String())})
	}
	return out
}
