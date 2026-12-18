//go:build !linux || android || e2e_testing

package udp

import (
	"errors"
	"log/slog"
)

// NewListenerFromFd is only supported on linux.
func NewListenerFromFd(l *slog.Logger, s Settings, fd int) (Conn, error) {
	return nil, errors.New("udp handoff is not supported on this platform")
}
