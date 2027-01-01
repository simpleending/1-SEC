//go:build race

package mailfile

// The race detector makes regular expressions about 15 times slower. Packed files
// do not get smaller with the mail, so they get more time.
func init() { hostileSize /= 15; hostileTime *= 3 }
