//go:build !linux && !darwin && !windows

package main

func openConsoleTerminal() (func(), error) { return nil, errConsoleTTY }
func consoleDimensions() (int, int)        { return 0, 0 }
