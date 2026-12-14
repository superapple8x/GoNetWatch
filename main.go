package main

import (
	"bufio"
	"context"
	"flag"
	"fmt"
	"gonetwatch/internal/analysis"
	"gonetwatch/internal/config"
	"gonetwatch/internal/discovery"
	"gonetwatch/internal/reporting"
	"gonetwatch/internal/session"
	"gonetwatch/internal/spoofer"
	"gonetwatch/internal/supervisor"
	"gonetwatch/internal/tui"
	"log"
	"log/slog"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	tea "github.com/charmbracelet/bubbletea"
)

func main() {
	if err := run(); err != nil {
		slog.Error("gonetwatch", "error", err)
		os.Exit(1)
	}
}

func run() error {
	args := os.Args[1:]
	monitor := false
	if len(args) > 0 {
		switch args[0] {
		case "sessions", "history", "report":
			return query(args[0], args[1:])
		case "monitor":
			monitor = true
			args = args[1:]
		}
	}
	db := flag.String("db", "", "SQLite history path (enables recording)")
	noHistory := flag.Bool("no-history", false, "Disable persistent history")
	headless := flag.Bool("headless", false, "Passive capture without a terminal")
	duration := flag.Duration("duration", 0, "Headless capture duration (0: until stopped)")
	output := flag.String("output", "", "Write a report to this path on exit")
	format := flag.String("format", "", "Report format: html, json, csv")
	setup := flag.Bool("setup", false, "Review or change saved monitoring settings, then exit")
	reset := flag.Bool("reset", false, "Clear saved monitoring settings and exit")
	interfaceName := flag.String("i", "", "Network interface to capture from (e.g., eth0, wlan0)")
	discover := flag.Bool("discover", false, "Open the interactive discovery prompt")
	targetIP := flag.String("target", "", "Target IP for MITM (requires -gateway)")
	gatewayIP := flag.String("gateway", "", "Gateway IP for MITM (requires -target)")
	scanTimeout := flag.Duration("scan-timeout", 20*time.Second, "Timeout for network discovery scan")
	scanIdleWait := flag.Duration("scan-idle-wait", 1500*time.Millisecond, "Time to wait for late ARP replies after probing")
	scanRate := flag.Duration("scan-rate", 4*time.Millisecond, "Delay between ARP probe sends during discovery")
	scanPasses := flag.Int("scan-passes", 5, "Number of ARP probe passes during discovery")
	scanMaxHosts := flag.Int("scan-max-hosts", 4096, "Maximum hosts to probe during discovery (caps large subnets). Set 0 or negative to scan the full subnet.")
	scanPromisc := flag.Bool("scan-promisc", true, "Open capture in promiscuous mode during discovery")
	targetTimeout := flag.Duration("target-timeout", supervisor.DefaultTargetTimeout, "Silence duration before the MITM target is probed for liveness")
	probeInterval := flag.Duration("probe-interval", supervisor.DefaultProbeInterval, "Minimum gap between target liveness ARP probes")
	probeTimeout := flag.Duration("probe-timeout", supervisor.DefaultProbeTimeout, "Timeout for each target liveness ARP probe")
	if err := flag.CommandLine.Parse(args); err != nil {
		return err
	}
	if *headless {
		slog.SetDefault(slog.New(slog.NewJSONHandler(os.Stderr, nil)))
	}
	if flag.NArg() != 0 {
		return fmt.Errorf("unexpected argument %q", flag.Arg(0))
	}
	if *duration < 0 || *duration != 0 && !*headless {
		return fmt.Errorf("use a nonnegative --duration with --headless")
	}
	if *noHistory && *db != "" {
		return fmt.Errorf("choose --db or --no-history")
	}
	if (*headless || monitor) && (*discover || *targetIP != "" || *gatewayIP != "" || *setup || *reset || *interfaceName == "") {
		return fmt.Errorf("monitor requires passive capture with -i INTERFACE")
	}

	if (*setup || *reset) && flag.NFlag() != 1 {
		return fmt.Errorf("use -setup or -reset on its own")
	}
	if *reset {
		if err := tui.ResetSettings(); err != nil {
			return err
		}
		fmt.Println("Saved monitoring settings cleared.")
		return nil
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	interactive := flag.NFlag() == 0 || *setup || (flag.NFlag() == 1 && *db != "")
	runCapture := func(settings tui.Settings) error {
		// Each launch owns its flag overrides; a previous run must not affect the next.
		iface, target, gateway, historyPath, disabled := *interfaceName, *targetIP, *gatewayIP, *db, *noHistory
		interfaceName, targetIP, gatewayIP, db, noHistory := &iface, &target, &gateway, &historyPath, &disabled
		if interactive {
			*interfaceName = settings.Interface
			*db = ""
			if settings.MITM {
				*targetIP, *gatewayIP = settings.Target, settings.Gateway
			}
		}
		if *targetIP != "" || *discover {
			if *db != "" || *output != "" {
				return fmt.Errorf("database recording and explicit output require passive capture")
			}
			*noHistory = true
		}
		if *db != "" {
			settings.Storage.Enabled = true
		}
		if *noHistory {
			settings.Storage.Enabled = false
		}
		if settings.Storage.Enabled && *db == "" {
			path, err := settings.Database()
			if err != nil {
				return err
			}
			*db = path
		}
		settings.Reporting.Format = settings.ExportFormat(*format, *output)
		if err := settings.Options.Validate(); err != nil {
			return err
		}

		// MITM Setup
		var captureFilter string
		var mitmTarget string

		// Interactive Discovery if target is not specified
		if *targetIP == "" && *discover {
			fmt.Printf("No target specified. Scanning network on %s...\n", *interfaceName)

			// Create a context with a timeout for the scan
			scanCtx, scanCancel := context.WithTimeout(context.Background(), *scanTimeout)
			defer scanCancel()

			hosts, err := discovery.Scan(scanCtx, *interfaceName, &discovery.ScanConfig{
				RateLimit: *scanRate,
				IdleWait:  *scanIdleWait,
				Passes:    *scanPasses,
				MaxHosts:  *scanMaxHosts,
				Promisc:   scanPromisc,
			})
			if err != nil {
				if err == context.DeadlineExceeded {
					fmt.Println("Scan timed out.")
				} else {
					log.Fatalf("Network scan failed: %v", err)
				}
			}

			if len(hosts) == 0 {
				fmt.Println("No hosts found.")
				return nil
			}

			fmt.Println("\nAvailable Targets:")
			for i, host := range hosts {
				fmt.Printf("[%d] IP: %s\tMAC: %s\n", i+1, host.IP, host.MAC)
			}

			reader := bufio.NewReader(os.Stdin)
			fmt.Print("\nSelect target (number): ")
			input, _ := reader.ReadString('\n')
			input = strings.TrimSpace(input)
			index, err := strconv.Atoi(input)
			if err != nil || index < 1 || index > len(hosts) {
				log.Fatal("Invalid selection")
			}

			selectedHost := hosts[index-1]
			*targetIP = selectedHost.IP.String()
			fmt.Printf("Selected Target: %s\n", *targetIP)

			// Ask for Gateway
			fmt.Print("Enter Gateway IP (leave empty to attempt auto-detection or skip MITM): ")
			gwInput, _ := reader.ReadString('\n')
			gwInput = strings.TrimSpace(gwInput)
			if gwInput != "" {
				*gatewayIP = gwInput
			}
		}

		var engine *spoofer.Engine
		var targetMAC string

		if *targetIP != "" && *gatewayIP != "" {
			fmt.Println("Starting MITM setup...")
			mitmTarget = *targetIP

			// 1. Initialize the spoofer engine. It resolves both MACs and
			// discovers the IPv6 default router (nil means IPv4-only).
			var err error
			engine, err = spoofer.NewEngine(*targetIP, *gatewayIP, *interfaceName)
			if err != nil {
				return fmt.Errorf("failed to initialize spoofer (MITM requires root): %w", err)
			}

			// 2. Enable forwarding, saving the original kernel state so a
			// crash-free exit restores it exactly. IPv6 is enabled only when a
			// default route exists.
			fw, err := spoofer.EnableForwarding(*interfaceName, engine.IPv6Active())
			if err != nil {
				return fmt.Errorf("MITM requires root (run with sudo), and IP forwarding must be enabled: %w", err)
			}
			defer func() {
				fmt.Println("Restoring forwarding settings...")
				fw.Restore()
			}()

			// 3. Start spoofing (ARP, plus NDP when IPv6 is available).
			if err := engine.Start(); err != nil {
				return fmt.Errorf("failed to start spoofer: %w", err)
			}
			defer func() {
				fmt.Println("Stopping Spoofer...")
				engine.Stop()
			}()
			targetMAC = engine.GetTargetMAC().String()

			// 4. Keep the original “working” filter: drop host-sourced frames to avoid
			// double-counting forwarded packets. The ARP/NDP MITM ensures the target's
			// traffic passes through us, so capturing everything except our own
			// transmissions is sufficient and historically accurate.
			captureFilter = fmt.Sprintf("not ether src %s", engine.HostMAC.String())
			fmt.Printf("MITM Active. Filter: %s\n", captureFilter)
		} else if *targetIP != "" || *gatewayIP != "" {
			return fmt.Errorf("both -target and -gateway must be specified for MITM mode")
		}

		m := session.Monitor{
			Interface: *interfaceName,
			Filter:    captureFilter,
			Target:    mitmTarget,
			TargetMAC: targetMAC,
			Options:   settings.Options,
			DB:        *db,
			Duration:  *duration,
			Export:    *output != "",
		}
		if engine != nil {
			m.ObserveTargetIPv6 = func(ip string) { engine.ObserveTargetIPv6(ip) }
		}
		if !*headless {
			m.Display = func(ctx context.Context, stats *analysis.TrafficStats) (bool, error) {

				// Supervise MITM target liveness: pause spoofing when the target is
				// confirmed offline, resume (with refreshed MAC) when it returns.
				if engine != nil && mitmTarget != "" {
					go supervisor.Run(ctx, *interfaceName, mitmTarget, engine, stats, supervisor.Config{
						TargetTimeout:    *targetTimeout,
						ProbeInterval:    *probeInterval,
						ProbeTimeout:     *probeTimeout,
						MinProbeFailures: supervisor.DefaultMinProbeFailures,
					})
				}

				// Initialize and run the TUI
				// We pass the mitmTarget string to update the UI header
				model := tui.NewAnalysisModel(stats, *interfaceName, mitmTarget, *targetTimeout)
				model.ApplySettings(settings)
				if engine != nil {
					model.SetPauseChecker(engine.IsPaused)
					model.SetIPv6Status(func() (bool, int) {
						return engine.IPv6Active(), engine.TargetIPv6Count()
					})
				}
				p := tea.NewProgram(model, tea.WithAltScreen(), tea.WithContext(ctx), tea.WithoutSignalHandler())
				final, uiErr := p.Run()
				if ctx.Err() != nil {
					return false, nil
				}
				if uiErr != nil {
					return false, uiErr
				}
				return final.(tui.AnalysisModel).SaveReport, nil
			}
		}
		snap, err := session.Run(ctx, m)
		if err != nil {
			return err
		}
		if snap != nil {
			snap.Target = mitmTarget
			path, err := reporting.Save(*snap, settings.Reporting.Format, settings.Reporting.Directory, *output)
			if err != nil {
				return fmt.Errorf("save report: %w", err)
			}
			if *headless {
				slog.Info("report saved", "path", path)
			} else {
				fmt.Println("Report saved:", path)
			}
		}
		return nil
	}
	if interactive {
		return tui.Startup(ctx, *setup, *db, runCapture)
	}
	if *interfaceName == "" {
		return fmt.Errorf("provide an interface with -i or run without flags for setup")
	}
	settings := tui.DefaultSettings()
	opts, err := config.Load()
	if err != nil {
		return err
	}
	settings.Options = opts
	return runCapture(settings)
}
