//go:build linux || darwin

package main

import (
	"os"

	"golang.org/x/sys/unix"
)

func openConsoleTerminal() (func(), error) {
	fd := int(os.Stdin.Fd())
	prev, err := unix.IoctlGetTermios(fd, consoleReadMode)
	if err != nil {
		return nil, errConsoleTTY
	}
	if _, err = unix.IoctlGetTermios(int(os.Stdout.Fd()), consoleReadMode); err != nil {
		return nil, errConsoleTTY
	}
	next := *prev
	next.Lflag &^= unix.ECHO | unix.ECHONL | unix.ICANON | unix.IEXTEN | unix.ISIG
	next.Iflag &^= unix.IXON | unix.ICRNL
	next.Cc[unix.VMIN], next.Cc[unix.VTIME] = 1, 0
	if err := unix.IoctlSetTermios(fd, consoleWriteMode, &next); err != nil {
		return nil, err
	}
	return func() { unix.IoctlSetTermios(fd, consoleWriteMode, prev) }, nil
}

func consoleDimensions() (int, int) {
	ws, err := unix.IoctlGetWinsize(int(os.Stdout.Fd()), unix.TIOCGWINSZ)
	if err != nil {
		return 0, 0
	}
	return int(ws.Col), int(ws.Row)
}
