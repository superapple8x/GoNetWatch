// Package storage owns the durable session format. One writer per local database,
// with read-only clients using SQLite snapshots while capture continues.
package storage

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	_ "github.com/mattn/go-sqlite3"
	"gonetwatch/internal/analysis"
	"gonetwatch/internal/config"
	"gonetwatch/internal/discovery"
)

type Summary struct {
	ID                                int64
	Interface, Status                 string
	Target                            string `json:",omitempty"`
	Start, End                        time.Time
	Bytes, Packets                    int64
	ParseErrors, AnalysisDrops        uint64
	UnplacedPackets, MissingIntervals int64
	Incomplete                        bool
	AlertCount                        int64 `json:"-"`
	Protocols                         []analysis.ProtocolStat
	Options                           config.Options
}

type Snapshot struct {
	Summary
	Intervals   []analysis.Interval
	Alerts      []analysis.Alert
	Talkers     []analysis.IPStat         `json:",omitempty"`
	Ports       []analysis.PortStat       `json:",omitempty"`
	Domains     []analysis.DomainEntry    `json:",omitempty"`
	Devices     []analysis.Device         `json:",omitempty"`
	DevicesMeta *analysis.FingerprintMeta `json:",omitempty"`
}

type Store struct {
	db              *sql.DB
	lock            *os.File
	writer          bool
	version         int
	sampleStmt      *sql.Stmt
	incidentStmt    *sql.Stmt
	deviceStmt      *sql.Stmt
	sessionStmt     *sql.Stmt
	sessionMetaStmt *sql.Stmt
}

const schema = `
CREATE TABLE sessions(
 id INTEGER PRIMARY KEY AUTOINCREMENT, interface TEXT NOT NULL,
 target TEXT NOT NULL DEFAULT '',
 start_ns INTEGER NOT NULL, end_ns INTEGER NOT NULL, status TEXT NOT NULL,
 bytes INTEGER NOT NULL DEFAULT 0, packets INTEGER NOT NULL DEFAULT 0,
 parse_errors INTEGER NOT NULL DEFAULT 0, analysis_drops INTEGER NOT NULL DEFAULT 0,
 unplaced INTEGER NOT NULL DEFAULT 0, missing INTEGER NOT NULL DEFAULT 0,
 incomplete INTEGER NOT NULL DEFAULT 0, protocols TEXT NOT NULL DEFAULT '[]', options TEXT NOT NULL
);
CREATE TABLE traffic_samples(
 session_id INTEGER REFERENCES sessions ON DELETE CASCADE,
 start_ns INTEGER, duration_ns INTEGER NOT NULL, bytes INTEGER NOT NULL,
 download INTEGER NOT NULL, upload INTEGER NOT NULL, packets INTEGER NOT NULL,
 parse_errors INTEGER NOT NULL, analysis_drops INTEGER NOT NULL,
 PRIMARY KEY(session_id,start_ns)
) WITHOUT ROWID;
CREATE TABLE incidents(
 session_id INTEGER REFERENCES sessions ON DELETE CASCADE,
 sequence INTEGER, event TEXT NOT NULL, PRIMARY KEY(session_id,sequence)
) WITHOUT ROWID;
PRAGMA application_id=0x474e5731;
PRAGMA user_version=2;`

func Open(path string, write bool) (*Store, error) {
	p, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	mode, flags := "ro", os.O_RDONLY|syscall.O_NOFOLLOW
	if write {
		dir := filepath.Dir(p)
		if err = os.MkdirAll(dir, 0o700); err != nil {
			return nil, err
		}
		dirInfo, err := os.Lstat(dir)
		if err != nil {
			return nil, err
		}
		if dirInfo.Mode()&os.ModeSymlink != 0 || !dirInfo.IsDir() {
			return nil, fmt.Errorf("database directory %s is not a real directory", dir)
		}
		if os.Geteuid() == 0 && dirInfo.Mode().Perm()&0o002 != 0 {
			return nil, fmt.Errorf("refusing to open writable database in world-writable directory %s as root", dir)
		}
		mode, flags = "rw", os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW
	}
	f, err := os.OpenFile(p, flags, 0o600)
	if err != nil {
		return nil, err
	}
	info, err := f.Stat()
	if err != nil {
		f.Close()
		return nil, err
	}
	if !info.Mode().IsRegular() {
		f.Close()
		return nil, fmt.Errorf("database path %s is not a regular file", p)
	}
	s := &Store{lock: f, writer: write}
	ok := false
	defer func() {
		if !ok {
			s.Close()
		}
	}()
	if write {
		if err = syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
			return nil, fmt.Errorf("lock history (one monitor per database): %w", err)
		}
	}
	u := url.URL{Scheme: "file", Path: p, RawQuery: "mode=" + mode + "&_busy_timeout=1500&_foreign_keys=on"}
	s.db, err = sql.Open("sqlite3", u.String())
	if err != nil {
		return nil, err
	}
	s.db.SetMaxOpenConns(1)
	var version int
	if err = s.db.QueryRow("PRAGMA user_version").Scan(&version); err != nil {
		return nil, err
	}
	if write && version == 0 {
		var tables int
		if err = s.db.QueryRow("SELECT count(*) FROM sqlite_master").Scan(&tables); err != nil {
			return nil, err
		}
		if tables != 0 {
			return nil, errors.New("refusing to initialize a nonempty database")
		}
		if _, err = s.db.Exec("BEGIN;" + schema + "COMMIT;"); err != nil {
			return nil, err
		}
		version = 2
	}
	if version < 1 || version > 4 {
		return nil, fmt.Errorf("unsupported history schema %d", version)
	}
	var appID int
	if err = s.db.QueryRow("PRAGMA application_id").Scan(&appID); err != nil {
		return nil, err
	}
	if appID != 0x474e5731 {
		return nil, errors.New("not a GoNetWatch history database")
	}
	if write && version == 1 {
		if _, err = s.db.Exec("BEGIN; ALTER TABLE sessions ADD COLUMN target TEXT NOT NULL DEFAULT ''; PRAGMA user_version=2; COMMIT;"); err != nil {
			return nil, err
		}
		version = 2
	}
	if write && version == 2 {
		if _, err = s.db.Exec("BEGIN; ALTER TABLE traffic_samples ADD COLUMN dns TEXT; PRAGMA user_version=3; COMMIT;"); err != nil {
			return nil, err
		}
		version = 3
	}
	if write && version == 3 {
		if _, err = s.db.Exec(`BEGIN;
CREATE TABLE devices(
 session_id INTEGER REFERENCES sessions ON DELETE CASCADE,
 device_key TEXT NOT NULL,
 mac TEXT NOT NULL DEFAULT '',
 ip TEXT NOT NULL DEFAULT '',
 ips TEXT NOT NULL DEFAULT '[]',
 hostname TEXT NOT NULL DEFAULT '',
 vendor_class TEXT NOT NULL DEFAULT '',
 os_family TEXT NOT NULL DEFAULT '',
 base_family TEXT NOT NULL DEFAULT '',
 device_class TEXT NOT NULL DEFAULT '',
 client TEXT NOT NULL DEFAULT '',
 confidence INTEGER NOT NULL DEFAULT 0,
 ja4 TEXT NOT NULL DEFAULT '',
 ja3 TEXT NOT NULL DEFAULT '',
 evidence TEXT NOT NULL DEFAULT '[]',
 randomized_mac INTEGER NOT NULL DEFAULT 0,
 is_router INTEGER NOT NULL DEFAULT 0,
 conflict INTEGER NOT NULL DEFAULT 0,
 min_ttl INTEGER NOT NULL DEFAULT 0,
 max_ttl INTEGER NOT NULL DEFAULT 0,
 first_ns INTEGER NOT NULL,
 last_ns INTEGER NOT NULL,
 bytes INTEGER NOT NULL DEFAULT 0,
 packets INTEGER NOT NULL DEFAULT 0,
 PRIMARY KEY(session_id, device_key)
) WITHOUT ROWID;
ALTER TABLE sessions ADD COLUMN devices_meta TEXT;
PRAGMA user_version=4;
COMMIT;`); err != nil {
			return nil, err
		}
		version = 4
	}
	s.version = version
	if write {
		_, err = s.db.Exec(`PRAGMA journal_mode=WAL;
			UPDATE sessions SET status='interrupted',incomplete=1 WHERE status='running'`)
		if err != nil {
			return nil, err
		}
		if err = s.prepareWriteStmts(); err != nil {
			return nil, err
		}
	}
	ok = true
	return s, nil
}

func (s *Store) prepareWriteStmts() error {
	var err error
	if s.sampleStmt, err = s.db.Prepare("INSERT INTO traffic_samples VALUES(?,?,?,?,?,?,?,?,?,?)"); err != nil {
		return err
	}
	if s.incidentStmt, err = s.db.Prepare("INSERT OR REPLACE INTO incidents VALUES(?,?,?)"); err != nil {
		return err
	}
	if s.deviceStmt, err = s.db.Prepare(`INSERT INTO devices(
		session_id,device_key,mac,ip,ips,hostname,vendor_class,os_family,base_family,
		device_class,client,confidence,ja4,ja3,evidence,randomized_mac,is_router,conflict,
		min_ttl,max_ttl,first_ns,last_ns,bytes,packets
	) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
	ON CONFLICT(session_id,device_key) DO UPDATE SET
		mac=excluded.mac, ip=excluded.ip, ips=excluded.ips, hostname=excluded.hostname,
		vendor_class=excluded.vendor_class, os_family=excluded.os_family, base_family=excluded.base_family,
		device_class=excluded.device_class, client=excluded.client, confidence=excluded.confidence,
		ja4=excluded.ja4, ja3=excluded.ja3, evidence=excluded.evidence,
		randomized_mac=excluded.randomized_mac, is_router=excluded.is_router, conflict=excluded.conflict,
		min_ttl=excluded.min_ttl, max_ttl=excluded.max_ttl, first_ns=excluded.first_ns,
		last_ns=excluded.last_ns, bytes=excluded.bytes, packets=excluded.packets`); err != nil {
		return err
	}
	if s.sessionStmt, err = s.db.Prepare(`UPDATE sessions SET end_ns=?,status=?,bytes=?,packets=?,parse_errors=?,analysis_drops=?,
		unplaced=?,missing=?,incomplete=?,protocols=? WHERE id=?`); err != nil {
		return err
	}
	if s.sessionMetaStmt, err = s.db.Prepare(`UPDATE sessions SET end_ns=?,status=?,bytes=?,packets=?,parse_errors=?,analysis_drops=?,
		unplaced=?,missing=?,incomplete=?,protocols=?,devices_meta=? WHERE id=?`); err != nil {
		return err
	}
	return nil
}

func (s *Store) Close() error {
	var err error
	for _, st := range []*sql.Stmt{s.sampleStmt, s.incidentStmt, s.deviceStmt, s.sessionStmt, s.sessionMetaStmt} {
		if st != nil {
			err = errors.Join(err, st.Close())
		}
	}
	if s.db != nil {
		err = errors.Join(err, s.db.Close())
	}
	return errors.Join(err, s.lock.Close())
}

func (s *Store) Prune(before time.Time) error {
	_, err := s.db.Exec("DELETE FROM sessions WHERE status!='running' AND end_ns<?", before.UnixNano())
	return err
}

// Delete removes one closed session. The foreign keys cascade to samples and incidents.
func (s *Store) Delete(id int64) error {
	result, err := s.db.Exec("DELETE FROM sessions WHERE id=? AND status!='running'", id)
	if err != nil {
		return err
	}
	n, err := result.RowsAffected()
	if err == nil && n == 0 {
		return fmt.Errorf("session %d is running or unavailable", id)
	}
	return err
}

func (s *Store) Start(m *Summary) error {
	opts, err := json.Marshal(m.Options)
	if err != nil {
		return err
	}
	m.Status = "running"
	m.End = m.Start
	r, err := s.db.Exec(`INSERT INTO sessions(interface,target,start_ns,end_ns,status,options) VALUES(?,?,?,?,?,?)`, m.Interface, m.Target, m.Start.UnixNano(), m.End.UnixNano(), m.Status, string(opts))
	if err != nil {
		return err
	}
	m.ID, err = r.LastInsertId()
	return err
}

func (s *Store) Save(m Summary, b analysis.Batch) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if len(b.Rows) > 0 {
		stmt := tx.Stmt(s.sampleStmt)
		defer stmt.Close()
		for _, r := range b.Rows {
			// NULL means unavailable. An empty object is an observed idle interval.
			var dns any
			if r.DNS != nil {
				dns = "{}"
				if *r.DNS != (analysis.DNSHistory{}) {
					raw, e := json.Marshal(r.DNS)
					if e != nil {
						return e
					}
					dns = string(raw)
				}
			}
			if _, err = stmt.Exec(m.ID, r.Start.UnixNano(), r.DurationNS, r.Bytes, r.Download, r.Upload, r.Packets, r.ParseErrors, r.AnalysisDrops, dns); err != nil {
				return err
			}
		}
	}
	if len(b.Changes) > 0 {
		incStmt := tx.Stmt(s.incidentStmt)
		defer incStmt.Close()
		for _, a := range b.Changes {
			data, err := json.Marshal(a)
			if err != nil {
				return err
			}
			if _, err = incStmt.Exec(m.ID, a.ID, string(data)); err != nil {
				return err
			}
		}
	}
	if len(b.Devices) > 0 {
		devStmt := tx.Stmt(s.deviceStmt)
		defer devStmt.Close()
		for _, d := range b.Devices {
			key := d.MAC
			if key == "" {
				key = d.IP
			}
			if key == "" {
				continue
			}
			ipsJSON := "[]"
			if len(d.IPs) > 0 {
				raw, e := json.Marshal(d.IPs)
				if e != nil {
					return e
				}
				ipsJSON = string(raw)
			}
			evJSON := "[]"
			if len(d.Evidence) > 0 {
				raw, e := json.Marshal(d.Evidence)
				if e != nil {
					return e
				}
				evJSON = string(raw)
			}
			if _, err = devStmt.Exec(
				m.ID, key, d.MAC, d.IP, ipsJSON, d.Hostname, d.VendorClass, d.OSFamily, d.BaseFamily,
				d.Class, d.Client, d.Confidence, d.JA4, d.JA3, evJSON,
				boolToInt(d.RandomizedMAC), boolToInt(d.IsRouter), boolToInt(d.Conflict),
				d.MinTTL, d.MaxTTL, d.FirstSeen.UTC().UnixNano(), d.LastSeen.UTC().UnixNano(), d.Bytes, d.Packets,
			); err != nil {
				return err
			}
		}
	}
	protocols, err := json.Marshal(m.Protocols)
	if err != nil {
		return err
	}
	if b.DevicesMeta != nil {
		metaJSON, err := json.Marshal(b.DevicesMeta)
		if err != nil {
			return err
		}
		metaStmt := tx.Stmt(s.sessionMetaStmt)
		defer metaStmt.Close()
		_, err = metaStmt.Exec(
			m.End.UnixNano(), m.Status, m.Bytes, m.Packets, m.ParseErrors, m.AnalysisDrops,
			m.UnplacedPackets, m.MissingIntervals, m.Incomplete, string(protocols), string(metaJSON), m.ID)
	} else {
		sessStmt := tx.Stmt(s.sessionStmt)
		defer sessStmt.Close()
		_, err = sessStmt.Exec(
			m.End.UnixNano(), m.Status, m.Bytes, m.Packets, m.ParseErrors, m.AnalysisDrops,
			m.UnplacedPackets, m.MissingIntervals, m.Incomplete, string(protocols), m.ID)
	}
	if err != nil {
		return err
	}
	return tx.Commit()
}

func boolToInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

func (s *Store) summaries(tx *sql.Tx, id int64, since time.Time) ([]Summary, error) {
	active := s.writer
	if !active {
		err := syscall.Flock(int(s.lock.Fd()), syscall.LOCK_SH|syscall.LOCK_NB)
		if err == nil {
			defer syscall.Flock(int(s.lock.Fd()), syscall.LOCK_UN)
		} else if errors.Is(err, syscall.EWOULDBLOCK) {
			active = true
		} else {
			return nil, err
		}
	}
	targetCol := "target"
	if s.version < 2 {
		targetCol = "''"
	}
	rows, err := tx.Query(`SELECT id,interface,`+targetCol+`,start_ns,end_ns,status,bytes,packets,parse_errors,analysis_drops,
		unplaced,missing,incomplete,protocols,options,
		(SELECT count(*) FROM incidents WHERE session_id=sessions.id)
		FROM sessions WHERE (?=0 OR id=?) AND end_ns>=? ORDER BY id DESC`, id, id, since.UnixNano())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var list []Summary
	for rows.Next() {
		var m Summary
		var start, end int64
		var protocols, opts string
		if err = rows.Scan(&m.ID, &m.Interface, &m.Target, &start, &end, &m.Status, &m.Bytes, &m.Packets, &m.ParseErrors, &m.AnalysisDrops, &m.UnplacedPackets, &m.MissingIntervals, &m.Incomplete, &protocols, &opts, &m.AlertCount); err != nil {
			return nil, err
		}
		m.Start, m.End = time.Unix(0, start).UTC(), time.Unix(0, end).UTC()
		if m.Status == "running" && !active {
			m.Status = "interrupted"
			m.Incomplete = true
		}
		if err = json.Unmarshal([]byte(protocols), &m.Protocols); err != nil {
			return nil, err
		}
		if err = json.Unmarshal([]byte(opts), &m.Options); err != nil {
			return nil, err
		}
		list = append(list, m)
	}
	return list, rows.Err()
}

func (s *Store) List(since time.Time) ([]Summary, error) {
	tx, err := s.db.Begin()
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	return s.summaries(tx, 0, since)
}

func (s *Store) Load(id int64) (Snapshot, error) {
	var snap Snapshot
	tx, err := s.db.Begin()
	if err != nil {
		return snap, err
	}
	defer tx.Rollback()
	list, err := s.summaries(tx, id, time.Unix(0, 0))
	if err != nil {
		return snap, err
	}
	if len(list) != 1 || id <= 0 {
		return snap, fmt.Errorf("session %d not found", id)
	}
	snap.Summary = list[0]
	err = s.readSamples(tx, id, time.Unix(0, 0), func(r analysis.Interval) error { snap.Intervals = append(snap.Intervals, r); return nil })
	if err != nil {
		return snap, err
	}
	if snap.Status == "interrupted" {
		expected := int64((snap.End.Sub(snap.Start) + time.Second - 1) / time.Second)
		snap.MissingIntervals = max(0, expected-int64(len(snap.Intervals)))
	}
	rows, err := tx.Query("SELECT event FROM incidents WHERE session_id=? ORDER BY sequence", id)
	if err != nil {
		return snap, err
	}
	defer rows.Close()
	for rows.Next() {
		var raw []byte
		var a analysis.Alert
		if err = rows.Scan(&raw); err != nil {
			return snap, err
		}
		if err = json.Unmarshal(raw, &a); err != nil {
			return snap, err
		}
		snap.Alerts = append(snap.Alerts, a)
	}
	if err = rows.Err(); err != nil {
		return snap, err
	}
	if s.version >= 4 {
		if err = s.readDevices(tx, id, &snap); err != nil {
			return snap, err
		}
	}
	return snap, nil
}

func (s *Store) readDevices(tx *sql.Tx, id int64, snap *Snapshot) error {
	var meta sql.NullString
	if err := tx.QueryRow("SELECT devices_meta FROM sessions WHERE id=?", id).Scan(&meta); err != nil {
		return err
	}
	if meta.Valid {
		snap.DevicesMeta = new(analysis.FingerprintMeta)
		if err := json.Unmarshal([]byte(meta.String), snap.DevicesMeta); err != nil {
			return fmt.Errorf("devices meta: %w", err)
		}
		snap.Devices = []analysis.Device{}
	}
	rows, err := tx.Query(`SELECT mac,ip,ips,hostname,vendor_class,os_family,base_family,
		device_class,client,confidence,ja4,ja3,evidence,randomized_mac,is_router,conflict,
		min_ttl,max_ttl,first_ns,last_ns,bytes,packets
		FROM devices WHERE session_id=? ORDER BY last_ns DESC, device_key ASC`, id)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var d analysis.Device
		var ipsRaw, evRaw string
		var randInt, routerInt, conflictInt int
		var firstNS, lastNS int64
		if err = rows.Scan(
			&d.MAC, &d.IP, &ipsRaw, &d.Hostname, &d.VendorClass, &d.OSFamily, &d.BaseFamily,
			&d.Class, &d.Client, &d.Confidence, &d.JA4, &d.JA3, &evRaw,
			&randInt, &routerInt, &conflictInt,
			&d.MinTTL, &d.MaxTTL, &firstNS, &lastNS, &d.Bytes, &d.Packets,
		); err != nil {
			return err
		}
		d.RandomizedMAC = randInt != 0
		d.IsRouter = routerInt != 0
		d.Conflict = conflictInt != 0
		d.FirstSeen = time.Unix(0, firstNS).UTC()
		d.LastSeen = time.Unix(0, lastNS).UTC()
		if ipsRaw != "" && ipsRaw != "[]" {
			if err = json.Unmarshal([]byte(ipsRaw), &d.IPs); err != nil {
				return fmt.Errorf("device ips: %w", err)
			}
		}
		if evRaw != "" && evRaw != "[]" {
			if err = json.Unmarshal([]byte(evRaw), &d.Evidence); err != nil {
				return fmt.Errorf("device evidence: %w", err)
			}
		}
		snap.Devices = append(snap.Devices, d)
	}
	return rows.Err()
}

func (s *Store) History(id int64, since time.Time, visit func(analysis.Interval) error) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	return s.readSamples(tx, id, since, visit)
}

func (s *Store) readSamples(tx *sql.Tx, id int64, since time.Time, visit func(analysis.Interval) error) error {
	dnsColumn := "NULL"
	if s.version >= 3 {
		dnsColumn = "dns"
	}
	rows, err := tx.Query(`SELECT start_ns,duration_ns,bytes,download,upload,packets,parse_errors,analysis_drops,`+dnsColumn+`
		FROM traffic_samples WHERE session_id=? AND start_ns>=? ORDER BY start_ns`, id, since.UnixNano())
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var r analysis.Interval
		var dns sql.NullString
		var ns int64
		if err = rows.Scan(&ns, &r.DurationNS, &r.Bytes, &r.Download, &r.Upload, &r.Packets, &r.ParseErrors, &r.AnalysisDrops, &dns); err != nil {
			return err
		}
		if dns.Valid {
			r.DNS = new(analysis.DNSHistory)
			if dns.String != "{}" {
				if err = json.Unmarshal([]byte(dns.String), r.DNS); err != nil {
					return fmt.Errorf("DNS sample: %w", err)
				}
			}
		}
		r.Start = time.Unix(0, ns).UTC()
		if err = visit(r); err != nil {
			return err
		}
	}
	return rows.Err()
}

// DeviceHint holds the most recently observed valid hostname and OS label for a MAC.
type DeviceHint struct {
	Hostname string
	OSFamily string
}

// KnownDeviceHintsByMAC returns the most recently observed valid hostname and
// OS family for each normalized (lowercase) MAC address across recorded sessions.
// Invalid historical hostnames (such as raw NBSTAT wildcard echoes like "*<00>...")
// are skipped so they never shadow valid entries.
func (s *Store) KnownDeviceHintsByMAC() (map[string]DeviceHint, error) {
	if s.version < 4 {
		return nil, nil
	}
	rows, err := s.db.Query(`SELECT mac, hostname, os_family FROM devices
		WHERE mac != '' AND (hostname != '' OR os_family != '')
		ORDER BY last_ns DESC, session_id DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make(map[string]DeviceHint)
	for rows.Next() {
		var mac, host, osFam string
		if err = rows.Scan(&mac, &host, &osFam); err != nil {
			return nil, err
		}
		mac = strings.ToLower(strings.TrimSpace(mac))
		if mac == "" {
			continue
		}
		cleanHost := discovery.CleanHostName(host, nil)
		osFam = strings.TrimSpace(osFam)
		if osFam == "Unknown" {
			osFam = ""
		}
		if cleanHost == "" && osFam == "" {
			continue
		}
		hint := out[mac]
		if hint.Hostname == "" && cleanHost != "" {
			hint.Hostname = cleanHost
		}
		if hint.OSFamily == "" && osFam != "" {
			hint.OSFamily = osFam
		}
		out[mac] = hint
	}
	if err = rows.Err(); err != nil {
		return nil, err
	}
	if len(out) == 0 {
		return nil, nil
	}
	return out, nil
}
