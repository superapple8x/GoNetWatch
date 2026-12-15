package tui

import (
	"strings"
	"testing"
	"time"

	"gonetwatch/internal/analysis"
	"gonetwatch/internal/storage"
)

func TestDNSReview(t *testing.T) {
	start := time.Unix(123456, 0)
	s := &storage.Snapshot{Summary: storage.Summary{ID: 42, Start: start, End: start.Add(2500 * time.Millisecond)}, Intervals: []analysis.Interval{
		{Start: start, DurationNS: 1e9, DNS: &analysis.DNSHistory{Queries: 2, Responses: 1, Errors: 1, RTT: 10 * time.Millisecond, Samples: 1}},
		{Start: start.Add(2 * time.Second), DurationNS: 5e8, DNS: &analysis.DNSHistory{Queries: 1, Responses: 3, RTT: 90 * time.Millisecond, Samples: 3}},
	}}
	a := &launcher{review: newReview(s)}
	a.reviewKey("5")
	lines := strings.Join(a.review.lines(80, 20), "\n")
	for _, value := range []string{"Partial", "×", "2.00", "25.00ms", "25.0%", "Intervals 2/3"} {
		if !strings.Contains(lines, value) {
			t.Fatal(value, lines)
		}
	}
	a.reviewKey("c")
	s2 := *s
	s2.ID = 43
	a.finish(result{snapshot: &s2})
	a.reviewKey("shift+tab")
	a.reviewKey("+")
	if a.review.span != 1 || a.review.start != 1 || !strings.Contains(strings.Join(a.review.lines(40, 10), ""), "No DNS samples") {
		t.Fatal(a.review)
	}
	a.reviewKey("right")
	lines = strings.Join(a.review.lines(80, 20), "\n")
	if !strings.Contains(lines, "Baseline #42") || !strings.Contains(lines, "30.00ms") {
		t.Fatal(lines)
	}
	a.reviewKey("c")
	a.reviewKey("c")
	if a.dnsPin != nil {
		t.Fatal("pin not cleared")
	}
	a.reviewKey("tab")
	if a.review.page != 0 {
		t.Fatal(a.review.page)
	}
	a.review = newReview(&storage.Snapshot{})
	a.reviewKey("5")
	if a.review.page != 0 || a.review.pages() != 4 {
		t.Fatal("legacy review changed")
	}
}
