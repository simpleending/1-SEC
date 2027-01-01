//go:build race

package filecheck

// The race detector makes regular expressions about 15 times slower.
func init() { slow = 15 }
