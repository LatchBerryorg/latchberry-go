//go:build windows

package latchberry

import (
	"os/exec"
	"syscall"
)

// hiddenCommand runs a console tool without flashing a window in GUI apps.
func hiddenCommand(name string, args ...string) *exec.Cmd {
	c := exec.Command(name, args...)
	c.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: 0x08000000} // CREATE_NO_WINDOW
	return c
}
