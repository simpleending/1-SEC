//go:build !windows

package collect

func systemWindowsLogs() windowsLogs { return nil }
