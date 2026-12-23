//go:build !linux || android || e2e_testing

package nebula

import (
	"errors"
	"log/slog"
	"os"
	"time"

	"github.com/slackhq/nebula/handoff"
	"github.com/slackhq/nebula/udp"
)

const handoffReadTimeout = 0

func closeFd(fd int) error { return nil }

func markShared(u udp.Conn) {}

var handoffSignals []os.Signal

type handoffSettings struct {
	enabled       bool
	binary        string
	timeout       time.Duration
	commitTimeout time.Duration
}

func (c *Control) tryHandoff() bool { return false }

// HandedOff is always false where live handoff is not supported.
func (c *Control) HandedOff() (*handoff.Result, bool) { return nil, false }

// StartFromHandoff is not supported on this platform.
func (c *Control) StartFromHandoff(ch *handoff.Child) error {
	return errors.New("live handoff is only supported on linux")
}

func loadHandoffSettings(l *slog.Logger, cfgEnabled bool, binary string, timeout, commitTimeout time.Duration) handoffSettings {
	if cfgEnabled {
		l.Warn("handoff.enabled is only supported on linux, ignoring")
	}
	return handoffSettings{}
}
