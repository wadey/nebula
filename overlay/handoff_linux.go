//go:build linux && !android && !e2e_testing

package overlay

import (
	"errors"
	"log/slog"
	"net/netip"

	"github.com/slackhq/nebula/config"
	"github.com/slackhq/nebula/overlay/tio"
	"golang.org/x/sys/unix"
)

// HandoffState describes a tun device well enough for another process to adopt its queue fds.
type HandoffState struct {
	Name         string
	VnetHdr      bool
	OffloadFlags uint
	Fds          []int
}

type queueFds interface {
	Fds() []int
}

type queueResumer interface {
	Resume() error
}

// DeviceHandoffState reports the queue fds of a device so a handoff can pass them on, the fds stay owned by d.
func DeviceHandoffState(d Device) (HandoffState, error) {
	t, ok := d.(*tun)
	if !ok {
		return HandoffState{}, errors.New("this tun device can not be handed off")
	}
	qf, ok := t.readers.(queueFds)
	if !ok {
		return HandoffState{}, errors.New("this tun queue set can not be handed off")
	}
	return HandoffState{Name: t.Device, VnetHdr: t.vnetHdr, OffloadFlags: t.offloadFlags, Fds: qf.Fds()}, nil
}

// ResumeDevice undoes Shutdown on a device whose readers were stopped for a handoff that was abandoned.
func ResumeDevice(d Device) error {
	t, ok := d.(*tun)
	if !ok {
		return errors.New("this tun device can not be resumed")
	}
	r, ok := t.readers.(queueResumer)
	if !ok {
		return errors.New("this tun queue set can not be resumed")
	}
	return r.Resume()
}

// NewHandoffDeviceFactory adopts the tun queue fds a handoff parent passed us. The device, its addresses and
// routes already exist, Activate converges them on our config without taking the interface down.
func NewHandoffDeviceFactory(s HandoffState) DeviceFactory {
	return func(c *config.C, l *slog.Logger, vpnNetworks []netip.Prefix, routines int) (Device, error) {
		if len(s.Fds) == 0 {
			return nil, errors.New("handoff passed no tun queues")
		}
		var qs tio.QueueSet
		var err error
		if s.VnetHdr {
			qs, err = tio.NewOffloadQueueSet(offloadUSOEnabled(s.OffloadFlags), l)
		} else {
			qs, err = tio.NewPollQueueSet()
		}
		if err != nil {
			closeFds(s.Fds)
			return nil, err
		}
		for i, fd := range s.Fds {
			if err := unix.SetNonblock(fd, true); err != nil {
				closeFds(s.Fds[i:])
				_ = qs.Close()
				return nil, err
			}
			if err := qs.Add(fd); err != nil {
				closeFds(s.Fds[i:])
				_ = qs.Close()
				return nil, err
			}
		}

		t, err := newTunFromQueueSet(c, l, qs, s.VnetHdr, s.OffloadFlags, vpnNetworks, s.Name)
		if err != nil {
			return nil, err
		}
		l.Info("Adopted tun device from handoff", "device", s.Name, "queues", len(s.Fds), "tso", s.VnetHdr,
			"uso", offloadUSOEnabled(s.OffloadFlags))
		c.RegisterReloadCallback(func(c *config.C, r *config.Reload) {
			r.RestartRequiredIfChanged("tun.dev", "tun.use_offloads")
		})
		return t, nil
	}
}

func closeFds(fds []int) {
	for _, fd := range fds {
		_ = unix.Close(fd)
	}
}
