//go:build !windows

package collect

func systemWindowsLogs() windowsLogs { return nil }

func accountName(string) string { return "" }
