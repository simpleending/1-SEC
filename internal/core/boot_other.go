//go:build !linux && !darwin

package core

// bootID is unknown here. Windows keeps its counters after a shutdown with fast
// startup, so they do not tell a new start from a computer that kept running.
func bootID() string { return "" }
