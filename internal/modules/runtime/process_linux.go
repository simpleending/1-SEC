package runtime

func newProcessSource() (processSource, error) { return newProcfsSource("/proc") }
