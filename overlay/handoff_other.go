//go:build !linux || android || e2e_testing

package overlay

import (
	"errors"
	"log/slog"
	"net/netip"

	"github.com/slackhq/nebula/config"
)

type HandoffState struct {
	Name         string
	VnetHdr      bool
	OffloadFlags uint
	Fds          []int
}

var errHandoffUnsupported = errors.New("tun handoff is not supported on this platform")

func DeviceHandoffState(d Device) (HandoffState, error) { return HandoffState{}, errHandoffUnsupported }

func ResumeDevice(d Device) error { return errHandoffUnsupported }

func NewHandoffDeviceFactory(s HandoffState) DeviceFactory {
	return func(c *config.C, l *slog.Logger, vpnNetworks []netip.Prefix, routines int) (Device, error) {
		return nil, errHandoffUnsupported
	}
}
