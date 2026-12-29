package main

import (
	"os/signal"
	"syscall"
)

// Oasys reads what Prometheus writes. Once Oasys has gone, a Go program dies of its next line,
// before it has closed its data.
func init() {
	signal.Ignore(syscall.SIGPIPE)
}
