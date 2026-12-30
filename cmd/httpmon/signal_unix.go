//go:build !windows

package main

import (
	"os"

	"golang.org/x/sys/unix"
)

// inForeground reports whether httpmon's process group is the foreground
// group of its terminal. The wrapped command shares that group, so a Ctrl-C
// reaches it directly from the terminal.
func inForeground() bool {
	tty, err := os.Open("/dev/tty")
	if err != nil {
		return false // no controlling terminal
	}
	defer tty.Close()
	pgrp, err := unix.IoctlGetInt(int(tty.Fd()), unix.TIOCGPGRP)
	return err == nil && pgrp == unix.Getpgrp()
}
