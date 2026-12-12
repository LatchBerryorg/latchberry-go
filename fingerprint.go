package latchberry

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net"
	"os"
	"os/exec"
	"regexp"
	"runtime"
	"strings"
	"sync"
)

// Machine id sources (identical to the Python and JavaScript SDKs, so apps
// in different languages on one machine count as one device):
//   - Windows: HKLM\SOFTWARE\Microsoft\Cryptography\MachineGuid
//   - macOS:   IOPlatformUUID from ioreg
//   - Linux/BSD: /etc/machine-id, /var/lib/dbus/machine-id, /etc/hostid
//   - fallback: hostname + primary MAC address

var (
	machineOnce sync.Once
	machineVal  string
)

var regGUID = regexp.MustCompile(`MachineGuid\s+REG_\w+\s+(\S+)`)
var ioregUUID = regexp.MustCompile(`"IOPlatformUUID"\s*=\s*"([^"]+)"`)

func windowsMachineID() string {
	for _, args := range [][]string{
		{"query", `HKLM\SOFTWARE\Microsoft\Cryptography`, "/v", "MachineGuid", "/reg:64"},
		{"query", `HKLM\SOFTWARE\Microsoft\Cryptography`, "/v", "MachineGuid"},
	} {
		out, err := hiddenCommand("reg", args...).Output()
		if err != nil {
			continue
		}
		if m := regGUID.FindSubmatch(out); m != nil {
			return string(m[1])
		}
	}
	return ""
}

func macMachineID() string {
	out, err := exec.Command("ioreg", "-rd1", "-c", "IOPlatformExpertDevice").Output()
	if err != nil {
		return ""
	}
	if m := ioregUUID.FindSubmatch(out); m != nil {
		return string(m[1])
	}
	return ""
}

func unixMachineID() string {
	for _, p := range []string{"/etc/machine-id", "/var/lib/dbus/machine-id", "/etc/hostid"} {
		b, err := os.ReadFile(p)
		if err == nil {
			if v := strings.TrimSpace(string(b)); v != "" {
				return v
			}
		}
	}
	return ""
}

func fallbackMachineID() string {
	host, _ := os.Hostname()
	mac := "000000000000"
	if ifs, err := net.Interfaces(); err == nil {
		for _, i := range ifs {
			if len(i.HardwareAddr) == 6 && i.Flags&net.FlagLoopback == 0 {
				mac = hex.EncodeToString(i.HardwareAddr)
				break
			}
		}
	}
	return fmt.Sprintf("%s|%s", host, mac)
}

// MachineID returns the raw, lowercased OS machine id. It is never sent
// anywhere; only the salted hash (Fingerprint) is.
func MachineID() string {
	machineOnce.Do(func() {
		var v string
		switch runtime.GOOS {
		case "windows":
			v = windowsMachineID()
		case "darwin":
			v = macMachineID()
		default:
			v = unixMachineID()
		}
		if v == "" {
			v = fallbackMachineID()
		}
		machineVal = strings.ToLower(strings.TrimSpace(v))
	})
	return machineVal
}

// Fingerprint returns sha256_hex(product + ":" + machine id).
func Fingerprint(product string) string {
	sum := sha256.Sum256([]byte(product + ":" + MachineID()))
	return hex.EncodeToString(sum[:])
}
