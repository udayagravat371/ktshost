//go:build windows

package client

import (
	"os"
	"os/signal"
)

func notifyResizeSignals(ch chan<- os.Signal) {}

func notifyTerminateSignals(ch chan<- os.Signal) {
	signal.Notify(ch, os.Interrupt)
}
