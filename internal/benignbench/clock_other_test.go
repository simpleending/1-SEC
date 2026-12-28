//go:build !windows

package benignbench

import "time"

func newClock() func() int64 {
	origin := time.Now()
	return func() int64 { return time.Since(origin).Nanoseconds() }
}
