//go:build !windows

package collect

func systemWindowsLogs() windowsLogs { return nil }

func accountName(string) string { return "" }

// ProgramStartsRecorded is a question for Windows.
func ProgramStartsRecorded() (bool, error) { return false, errWindowsEventsOnly }
