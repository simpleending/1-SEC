//go:build !race

// Package racetest tells tests how much slower the race detector makes them.
package racetest

// Slow is the factor for time limits in tests.
const Slow = 1
