package analysis

import (
	"container/heap"
	"time"
)

type question struct {
	name, transport, client, server string
	clientPort, serverPort          int
	id, typ, class                  uint16
}

type request struct {
	key            question
	sent, deadline time.Time
	retry          bool
	index          int
}

// An indexed heap keeps exactly one deadline per key even under retries.
type requestHeap []*request

func (h requestHeap) Len() int { return len(h) }

func (h requestHeap) Less(i, j int) bool { return h[i].deadline.Before(h[j].deadline) }

func (h requestHeap) Swap(i, j int) { h[i], h[j] = h[j], h[i]; h[i].index = i; h[j].index = j }

func (h *requestHeap) Push(x any) { r := x.(*request); r.index = len(*h); *h = append(*h, r) }

func (h *requestHeap) Pop() any {
	a := *h
	i := len(a) - 1
	r := a[i]
	a[i] = nil
	*h = a[:i]
	return r
}

func (d *dnsAnalyzer) start(k question, t time.Time, b *dnsBucket) {
	if r := d.pending[k]; r != nil {
		r.retry = true
		if t.After(r.sent) {
			r.sent = t
			r.deadline = t.Add(dnsTimeout)
			heap.Fix(&d.deadlines, r.index)
		}
		return
	}
	if len(d.pending) >= maxKeys {
		b.partial = true
		d.history.record(t, DNSHistory{Partial: true})
		return
	}
	r := &request{key: k, sent: t, deadline: t.Add(dnsTimeout)}
	d.pending[k] = r
	heap.Push(&d.deadlines, r)
}

func (d *dnsAnalyzer) remove(r *request) *request {
	heap.Remove(&d.deadlines, r.index)
	delete(d.pending, r.key)
	return r
}

func (d *dnsAnalyzer) finish() {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.closed = true
	if d.history != nil {
		return
	} // final Drain handles idle deadlines before discarding pending requests
	clear(d.pending)
	d.deadlines = nil
}
