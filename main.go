package main

import (
	"bufio"
	"context"
	"flag"
	"fmt"
	"gonetwatch/internal/analysis"
	"gonetwatch/internal/discovery"
	"gonetwatch/internal/reporting"
	"gonetwatch/internal/spoofer"
	"gonetwatch/internal/supervisor"
	"gonetwatch/internal/tshark"
	"gonetwatch/internal/tui"
	"log"
	"net"
	"os"
	"strconv"
	"strings"
	"time"

	tea "github.com/charmbracelet/bubbletea"
)

func main() {
	if err := run(); err != nil {
		log.Fatal(err)
	}
}

func run() error {
	setup := flag.Bool("setup", false, "Review or change saved monitoring settings, then exit")
	reset := flag.Bool("reset", false, "Clear saved monitoring settings and exit")
	interfaceName := flag.String("i", "", "Network interface to capture from (e.g., eth0, wlan0)")
	discover := flag.Bool("discover", false, "Open the interactive discovery prompt")
	targetIP := flag.String("target", "", "Target IP for MITM (requires -gateway)")
	gatewayIP := flag.String("gateway", "", "Gateway IP for MITM (requires -target)")
	scanTimeout := flag.Duration("scan-timeout", 10*time.Second, "Timeout for network discovery scan")
	scanIdleWait := flag.Duration("scan-idle-wait", 500*time.Millisecond, "Time to wait for late ARP replies after probing")
	scanRate := flag.Duration("scan-rate", 50*time.Microsecond, "Delay between ARP probe sends during discovery")
	scanMaxHosts := flag.Int("scan-max-hosts", 4096, "Maximum hosts to probe during discovery (caps large subnets). Set 0 or negative to scan the full subnet.")
	scanPromisc := flag.Bool("scan-promisc", true, "Open capture in promiscuous mode during discovery")
	targetTimeout := flag.Duration("target-timeout", supervisor.DefaultTargetTimeout, "Silence duration before the MITM target is probed for liveness")
	probeInterval := flag.Duration("probe-interval", supervisor.DefaultProbeInterval, "Minimum gap between target liveness ARP probes")
	probeTimeout := flag.Duration("probe-timeout", supervisor.DefaultProbeTimeout, "Timeout for each target liveness ARP probe")
	flag.Parse()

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
	settings := tui.DefaultSettings()
	if *setup {
		saved, err := tui.Configure(true)
		if err != nil {
			return err
		}
		if saved.Interface != "" {
			fmt.Println("Settings saved.")
		}
		return nil
	}
	if flag.NFlag() == 0 {
		var err error
		settings, err = tui.Configure(false)
		if err != nil {
			return err
		}
		if settings.Interface == "" {
			return nil
		}
		*interfaceName = settings.Interface
		// MITM is saved alongside the rest of the setup choices.
		if settings.MITM {
			*targetIP, *gatewayIP = settings.Target, settings.Gateway
		}
	} else if *interfaceName == "" {
		return fmt.Errorf("provide an interface with -i or run without flags for setup")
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

	if *targetIP != "" && *gatewayIP != "" {
		fmt.Println("Starting MITM setup...")
		mitmTarget = *targetIP

		// 1. Enable IP Forwarding
		if err := spoofer.EnableIPForwarding(); err != nil {
			return fmt.Errorf("MITM requires root (run with sudo), and IP forwarding must be enabled: %w", err)
		}
		defer func() {
			fmt.Println("Disabling IP Forwarding...")
			spoofer.DisableIPForwarding()
		}()

		// 2. Initialize Spoofer Engine
		var err error
		engine, err = spoofer.NewEngine(*targetIP, *gatewayIP, *interfaceName)
		if err != nil {
			log.Fatalf("Failed to initialize spoofer: %v", err)
		}

		// 3. Start Spoofing
		if err := engine.Start(); err != nil {
			log.Fatalf("Failed to start spoofer: %v", err)
		}
		defer func() {
			fmt.Println("Stopping Spoofer...")
			engine.Stop()
		}()

		// 4. Keep the original “working” filter: drop host-sourced frames to avoid
		// double-counting forwarded packets. The ARP MITM ensures the target's traffic
		// passes through us, so capturing everything except our own transmissions is sufficient
		// and historically accurate.
		captureFilter = fmt.Sprintf("not ether src %s", engine.HostMAC.String())
		fmt.Printf("MITM Active. Filter: %s\n", captureFilter)
	} else if *targetIP != "" || *gatewayIP != "" {
		log.Fatal("Both -target and -gateway must be specified for MITM mode")
	}

	// Create context for cancellation
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// Initialize analysis engine
	stats := analysis.NewTrafficStats()
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		log.Printf("Local traffic directions unavailable: %v", err)
	}
	var localIPs []string
	for _, addr := range addrs {
		if ip, _, err := net.ParseCIDR(addr.String()); err == nil {
			localIPs = append(localIPs, ip.String())
		}
	}
	stats.SetLocalIPs(localIPs)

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
	model.Settings = settings
	if engine != nil {
		model.SetPauseChecker(engine.IsPaused)
	}
	p := tea.NewProgram(model, tea.WithAltScreen()) // Use AltScreen for full terminal UI

	done := make(chan error, 1)
	go func() {
		err := tshark.Capture(ctx, *interfaceName, captureFilter, stats.ProcessPacket, stats.RecordParseError)
		done <- err
		if err != nil {
			p.Quit()
		}
	}()
	final, uiErr := p.Run()
	cancel()
	captureErr := <-done
	stats.Close()
	if captureErr != nil {
		return captureErr
	}
	if uiErr != nil {
		return uiErr
	}
	if final.(tui.AnalysisModel).SaveReport {
		meta := reporting.SessionMeta{Interface: *interfaceName, MitmTarget: mitmTarget, StartTime: stats.GetStartTime(), EndTime: time.Now()}
		path, err := reporting.GenerateSessionReportWithMeta(stats, meta, "html")
		if err != nil {
			return fmt.Errorf("save report: %w", err)
		}
		fmt.Println("Report saved:", path)
	}
	return nil
}
