//go:build linux && !android

package tio

import (
	"encoding/binary"
	"errors"
	"fmt"
	"sync/atomic"

	"golang.org/x/sys/unix"
)

type pollQueueSet struct {
	pq []*Poll
	// pqi is exactly the same as pq, but stored as the interface type
	pqi        []Queue
	shutdownFd int
	shutdown   atomic.Bool
	closed     atomic.Bool
}

func NewPollQueueSet() (QueueSet, error) {
	shutdownFd, err := unix.Eventfd(0, unix.EFD_NONBLOCK|unix.EFD_CLOEXEC)
	if err != nil {
		return nil, fmt.Errorf("failed to create eventfd: %w", err)
	}

	out := &pollQueueSet{
		pq:         []*Poll{},
		pqi:        []Queue{},
		shutdownFd: shutdownFd,
	}

	return out, nil
}

func (c *pollQueueSet) Queues() []Queue {
	return c.pqi
}

func (c *pollQueueSet) Add(fd int) error {
	if c.closed.Load() {
		return errors.New("queue set already closed")
	}
	x, err := newPoll(fd, c.shutdownFd)
	if err != nil {
		return err
	}
	c.pq = append(c.pq, x)
	c.pqi = append(c.pqi, x)

	return nil
}

func (c *pollQueueSet) wakeForShutdown() error {
	var buf [8]byte
	binary.NativeEndian.PutUint64(buf[:], 1)
	_, err := unix.Write(int(c.shutdownFd), buf[:])
	return err
}

// Shutdown wakes every reader without releasing any fds, they see POLLIN on the eventfd and return os.ErrClosed
func (c *pollQueueSet) Shutdown() error {
	if c.shutdown.Swap(true) {
		return nil
	}
	for _, x := range c.pq {
		x.shutdown.Store(true)
	}
	return c.wakeForShutdown()
}

func (c *pollQueueSet) Close() error {
	if c.closed.Swap(true) {
		return nil
	}

	errs := []error{}

	if err := c.Shutdown(); err != nil {
		errs = append(errs, err)
	}

	// Close the per-queue tun fds; this also unblocks any in-flight reads.
	for _, x := range c.pq {
		if err := x.Close(); err != nil {
			errs = append(errs, err)
		}
	}

	// Close the shutdown eventfd last: every reader's pollfd set references it,
	// so it must outlive the wake + per-queue teardown above.
	if err := unix.Close(c.shutdownFd); err != nil {
		errs = append(errs, err)
	}
	c.shutdownFd = -1

	return errors.Join(errs...)
}

// Resume undoes Shutdown so readers can be started again on the same fds, for a handoff that was abandoned.
func (c *pollQueueSet) Resume() error {
	if c.closed.Load() {
		return errors.New("queue set already closed")
	}
	// Reading the eventfd resets its counter, readers stop seeing POLLIN on it
	var buf [8]byte
	_, _ = unix.Read(c.shutdownFd, buf[:])
	for _, x := range c.pq {
		x.shutdown.Store(false)
	}
	c.shutdown.Store(false)
	return nil
}

// Fds returns the kernel queue fds in the set, for a handoff to pass to the next process.
func (c *pollQueueSet) Fds() []int {
	out := make([]int, len(c.pq))
	for i, x := range c.pq {
		out[i] = x.fd
	}
	return out
}
