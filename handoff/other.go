//go:build !linux

package handoff

import (
	"context"
	"errors"
	"time"
)

var errUnsupported = errors.New("live handoff is only supported on linux")

func ResolveBinary(arg0 string) (string, error) { return "", errUnsupported }

func CheckBinary(path string) error { return errUnsupported }

func RunParent(ctx context.Context, cfg ParentConfig, src Source) (*Result, error) {
	return nil, errUnsupported
}

// Child is never created off linux.
type Child struct{}

func OpenChild(buildVersion string, timeout time.Duration) (*Child, error) { return nil, nil }

func (ch *Child) Manifest() *HelloAck                     { return nil }
func (ch *Child) TunFds() []int                           { return nil }
func (ch *Child) UDPFds() []int                           { return nil }
func (ch *Child) Receive(s Sink) error                    { return errUnsupported }
func (ch *Child) Committed(tunnels, dropped uint64) error { return errUnsupported }
func (ch *Child) WaitParent(timeout time.Duration)        {}
func (ch *Child) Abort(reason string)                     {}
func (ch *Child) Close()                                  {}
