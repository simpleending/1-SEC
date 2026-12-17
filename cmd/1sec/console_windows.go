package main

import (
	"os"

	"golang.org/x/sys/windows"
)

func openConsoleTerminal() (func(), error) {
	in, out := windows.Handle(os.Stdin.Fd()), windows.Handle(os.Stdout.Fd())
	var prevIn, prevOut uint32
	if windows.GetConsoleMode(in, &prevIn) != nil || windows.GetConsoleMode(out, &prevOut) != nil {
		return nil, errConsoleTTY
	}
	raw := prevIn &^ (windows.ENABLE_ECHO_INPUT | windows.ENABLE_PROCESSED_INPUT | windows.ENABLE_LINE_INPUT)
	if err := windows.SetConsoleMode(in, raw|windows.ENABLE_VIRTUAL_TERMINAL_INPUT); err != nil {
		return nil, err
	}
	if err := windows.SetConsoleMode(out, prevOut|windows.ENABLE_PROCESSED_OUTPUT|windows.ENABLE_VIRTUAL_TERMINAL_PROCESSING); err != nil {
		windows.SetConsoleMode(in, prevIn)
		return nil, err
	}
	return func() {
		windows.SetConsoleMode(out, prevOut)
		windows.SetConsoleMode(in, prevIn)
	}, nil
}

func consoleDimensions() (int, int) {
	var info windows.ConsoleScreenBufferInfo
	if windows.GetConsoleScreenBufferInfo(windows.Handle(os.Stdout.Fd()), &info) != nil {
		return 0, 0
	}
	return int(info.Window.Right-info.Window.Left) + 1, int(info.Window.Bottom-info.Window.Top) + 1
}
