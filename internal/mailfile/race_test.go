//go:build race

package mailfile

// The race detector makes regular expressions about 15 times slower.
func init() { hostileSize /= 15 }
