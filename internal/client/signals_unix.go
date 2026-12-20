//go:build !windows

package client

import (
	"os"
	"os/signal"
	"syscall"
)

func notifyResizeSignals(ch chan<- os.Signal) {
	signal.Notify(ch, syscall.SIGWINCH)
}

func notifyTerminateSignals(ch chan<- os.Signal) {
	signal.Notify(ch, syscall.SIGTERM, syscall.SIGHUP)
}
