package spoofer

import (
	"fmt"
	"os"
	"runtime"
)

const ipForwardProcPath = "/proc/sys/net/ipv4/ip_forward"

// EnableIPForwarding enables the kernel's IP forwarding feature.
// Currently supports Linux via /proc/sys/net/ipv4/ip_forward.
func EnableIPForwarding() error {
	if runtime.GOOS != "linux" {
		return fmt.Errorf("ip forwarding not implemented for %s", runtime.GOOS)
	}

	if err := os.WriteFile(ipForwardProcPath, []byte("1\n"), 0); err != nil {
		return fmt.Errorf("failed to enable ip forwarding: %w", err)
	}
	return nil
}

// DisableIPForwarding disables the kernel's IP forwarding feature.
func DisableIPForwarding() error {
	if runtime.GOOS != "linux" {
		return nil // No-op for non-Linux to avoid errors on cleanup
	}

	if err := os.WriteFile(ipForwardProcPath, []byte("0\n"), 0); err != nil {
		return fmt.Errorf("failed to disable ip forwarding: %w", err)
	}
	return nil
}

