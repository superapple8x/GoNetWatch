package main

import (
	"bufio"
	"flag"
	"fmt"
	"os"
	"time"

	"gonetwatch/internal/analysis"
	"gonetwatch/internal/config"
	"gonetwatch/internal/reporting"
	"gonetwatch/internal/storage"
)

func query(command string, args []string) error {
	f := flag.NewFlagSet(command, flag.ExitOnError)
	path := f.String("db", "", "History database")
	var id int64
	var last time.Duration
	var format, out string
	if command != "sessions" {
		f.Int64Var(&id, "session", 0, "Session ID")
	}
	if command == "report" {
		f.StringVar(&format, "format", "", "html, json or csv")
		f.StringVar(&out, "output", "", "Destination file")
	} else {
		f.DurationVar(&last, "last", 0, "Limit to a recent duration, e.g. 24h")
	}
	if err := f.Parse(args); err != nil {
		return err
	}
	if f.NArg() != 0 || id < 0 || last < 0 || command == "report" && id == 0 {
		return fmt.Errorf("invalid arguments; see %s --help", command)
	}
	if *path == "" {
		opts, err := config.Load()
		if err != nil {
			return err
		}
		p, err := opts.Database()
		if err != nil {
			return err
		}
		*path = p
	}
	db, err := storage.Open(*path, false)
	if err != nil {
		return err
	}
	defer db.Close()
	if command == "report" {
		opts, err := config.Load()
		if err != nil {
			return err
		}
		format = opts.ExportFormat(format, out)
		snap, err := db.Load(id)
		if err != nil {
			return err
		}
		name, err := reporting.Save(snap, format, opts.Reporting.Directory, out)
		if err != nil {
			return err
		}
		fmt.Println(name)
		return nil
	}
	since := time.Unix(0, 0)
	if last > 0 {
		since = time.Now().Add(-last)
	}
	list, err := db.List(since)
	if err != nil {
		return err
	}
	w := bufio.NewWriter(os.Stdout)
	if command == "sessions" {
		fmt.Fprintln(w, "ID\tINTERFACE\tSTART (UTC)\tDURATION\tBYTES\tPACKETS\tSTATUS\tHISTORY\tMODE")
	} else {
		fmt.Fprintln(w, "ID\tSTART (UTC)\tSECONDS\tBYTES\tDOWN_B\tUP_B\tPACKETS\tPARSE_ERRORS\tANALYSIS_DROPS")
	}
	found := false
	for _, m := range list {
		if id != 0 && id != m.ID {
			continue
		}
		found = true
		if command == "sessions" {
			health := "ok"
			if m.Incomplete {
				health = "incomplete"
			}
			mode := "passive"
			if m.Target != "" {
				mode = "mitm:" + m.Target
			}
			fmt.Fprintf(w, "%d\t%s\t%s\t%s\t%d\t%d\t%s\t%s\t%s\n", m.ID, m.Interface, m.Start.Format(time.RFC3339), m.End.Sub(m.Start).Round(time.Millisecond), m.Bytes, m.Packets, m.Status, health, mode)
			continue
		}
		err = db.History(m.ID, since, func(r analysis.Interval) error {
			_, err := fmt.Fprintf(w, "%d\t%s\t%.9f\t%d\t%d\t%d\t%d\t%d\t%d\n", m.ID, r.Start.Format(time.RFC3339Nano), float64(r.DurationNS)/1e9, r.Bytes, r.Download, r.Upload, r.Packets, r.ParseErrors, r.AnalysisDrops)
			return err
		})
		if err != nil {
			return err
		}
	}
	if !found && id != 0 {
		return fmt.Errorf("session %d not found in range", id)
	}
	return w.Flush()
}
