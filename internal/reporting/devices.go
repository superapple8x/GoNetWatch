package reporting

import (
	"cmp"
	"fmt"
	"slices"
	"strings"

	"gonetwatch/internal/analysis"
	"gonetwatch/internal/storage"
)

type deviceFamilyRow struct {
	Name  string
	Count int
}

type deviceReportRow struct {
	Name       string
	MAC        string
	IP         string
	OSFamily   string
	Confidence string
	Evidence   string
	JA4        string
	Flags      string
	Traffic    string
	LastSeen   string
	Conflict   bool
}

type deviceSummary struct {
	Count     int
	Routers   int
	Conflicts int
	Partial   bool
	Skipped   int64
	IPOnly    bool
	Families  []deviceFamilyRow
	FamilyMap map[string]int
	Rows      []deviceReportRow
}

func summarizeDevices(s storage.Snapshot) *deviceSummary {
	if s.DevicesMeta == nil && len(s.Devices) == 0 {
		return nil
	}
	out := &deviceSummary{
		Count:     len(s.Devices),
		FamilyMap: make(map[string]int),
		Rows:      make([]deviceReportRow, 0, len(s.Devices)),
	}
	if s.DevicesMeta != nil {
		out.Partial = s.DevicesMeta.Partial
		out.Skipped = s.DevicesMeta.Skipped
		out.IPOnly = s.DevicesMeta.IPOnly
	}
	for _, d := range s.Devices {
		if d.BaseFamily != "" {
			out.FamilyMap[d.BaseFamily]++
		}
		if d.IsRouter {
			out.Routers++
		}
		if d.Conflict {
			out.Conflicts++
		}
		out.Rows = append(out.Rows, formatDeviceReportRow(d))
	}
	for name, count := range out.FamilyMap {
		out.Families = append(out.Families, deviceFamilyRow{Name: name, Count: count})
	}
	slices.SortFunc(out.Families, func(a, b deviceFamilyRow) int {
		return cmp.Or(cmp.Compare(b.Count, a.Count), strings.Compare(a.Name, b.Name))
	})
	return out
}

func formatDeviceReportRow(d analysis.Device) deviceReportRow {
	name := d.Hostname
	if name == "" {
		if len(d.MAC) >= 5 {
			name = "dev-" + d.MAC[len(d.MAC)-5:]
		} else if d.IP != "" {
			name = d.IP
		} else {
			name = "—"
		}
	}
	mac := d.MAC
	if mac == "" {
		mac = "—"
	}
	ip := d.IP
	if ip == "" {
		ip = "—"
	}
	osFamily := d.OSFamily
	conf := "—"
	if osFamily == "" {
		osFamily = "—"
	} else {
		conf = fmt.Sprintf("%d%%", d.Confidence)
	}
	ev := "—"
	if len(d.Evidence) > 0 {
		ev = strings.Join(d.Evidence, ", ")
	}
	ja4 := d.JA4
	if ja4 == "" {
		ja4 = "—"
	}
	var flags []string
	if d.IsRouter {
		flags = append(flags, "router")
	}
	if d.RandomizedMAC {
		flags = append(flags, "randomized")
	}
	if d.Conflict {
		flags = append(flags, "conflict")
	}
	flagStr := "—"
	if len(flags) > 0 {
		flagStr = strings.Join(flags, ", ")
	}
	last := "—"
	if !d.LastSeen.IsZero() {
		last = d.LastSeen.Local().Format("15:04:05")
	}
	return deviceReportRow{
		Name:       name,
		MAC:        mac,
		IP:         ip,
		OSFamily:   osFamily,
		Confidence: conf,
		Evidence:   ev,
		JA4:        ja4,
		Flags:      flagStr,
		Traffic:    formatBytes(d.Bytes),
		LastSeen:   last,
		Conflict:   d.Conflict,
	}
}
