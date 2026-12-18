package handoff

import (
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"time"

	"golang.org/x/sys/unix"
)

// Child is the new process's end of a handoff.
type Child struct {
	c         *conn
	parentPid int
	ack       *HelloAck
	tunFiles  []*os.File
	udpFiles  []*os.File
	done      bool
}

// OpenChild connects to the parent that started us, checks it really is our parent, and learns which fds we
// inherited. It returns nil, nil if this process was not started by a handoff.
func OpenChild(buildVersion string, timeout time.Duration) (*Child, error) {
	fd := childEnvFD()
	if fd < 0 {
		return nil, nil
	}
	// Don't leak the env or the socket into anything we start
	_ = os.Unsetenv(EnvFD)
	unix.CloseOnExec(fd)

	if timeout <= 0 {
		timeout = 30 * time.Second
	}

	// The only way to hold the other end of this socketpair is to have created it, the kernel reports the creator
	// as the peer. It must be our parent, running as us.
	cred, err := unix.GetsockoptUcred(fd, unix.SOL_SOCKET, unix.SO_PEERCRED)
	if err != nil {
		_ = unix.Close(fd)
		return nil, fmt.Errorf("failed to identify handoff parent: %w", err)
	}
	if int(cred.Pid) != os.Getppid() {
		_ = unix.Close(fd)
		return nil, fmt.Errorf("handoff socket belongs to pid %d, not our parent %d", cred.Pid, os.Getppid())
	}
	if cred.Uid != uint32(os.Geteuid()) {
		_ = unix.Close(fd)
		return nil, fmt.Errorf("handoff parent runs as uid %d, not %d", cred.Uid, os.Geteuid())
	}

	f := os.NewFile(uintptr(fd), "handoff")
	nc, err := net.FileConn(f)
	_ = f.Close()
	if err != nil {
		return nil, err
	}

	ch, err := openChildConn(nc, buildVersion, timeout)
	if err != nil {
		return nil, err
	}
	ch.parentPid = int(cred.Pid)
	ack := ch.ack

	next := fd + 1
	take := func(n uint32, name string) []*os.File {
		out := make([]*os.File, 0, n)
		for range n {
			unix.CloseOnExec(next)
			out = append(out, os.NewFile(uintptr(next), name))
			next++
		}
		return out
	}
	ch.tunFiles = take(ack.TunQueues, "tun")
	ch.udpFiles = take(uint32(len(ack.UdpAddrs)), "udp")
	return ch, nil
}

// openChildConn says hello over an established connection and reads the manifest.
func openChildConn(nc net.Conn, buildVersion string, timeout time.Duration) (*Child, error) {
	ch := &Child{c: newConn(nc, timeout)}
	ch.c.setDeadline(time.Now().Add(timeout))
	if err := ch.c.write(&Frame{Msg: &Frame_Hello{Hello: &Hello{ProtocolVersion: ProtocolVersion, BuildVersion: buildVersion}}}); err != nil {
		_ = ch.c.Close()
		return nil, err
	}
	fr, err := ch.c.read()
	if err != nil {
		_ = ch.c.Close()
		return nil, fmt.Errorf("handoff parent did not answer: %w", err)
	}
	ack := fr.GetHelloAck()
	if ack == nil {
		ch.Abort("expected HelloAck")
		return nil, errors.New("handoff parent sent an unexpected frame")
	}
	if ack.ProtocolVersion != ProtocolVersion {
		ch.Abort("protocol version mismatch")
		return nil, fmt.Errorf("handoff parent speaks protocol %d, we speak %d", ack.ProtocolVersion, ProtocolVersion)
	}
	ch.ack = ack
	return ch, nil
}

// Manifest is what the parent told us about the fds.
func (ch *Child) Manifest() *HelloAck { return ch.ack }

// TunFds hands over the inherited tun queue fds, the caller owns them from now on.
func (ch *Child) TunFds() []int { return detach(&ch.tunFiles) }

// UDPFds hands over the inherited udp socket fds, the caller owns them from now on.
func (ch *Child) UDPFds() []int { return detach(&ch.udpFiles) }

func detach(files *[]*os.File) []int {
	out := make([]int, 0, len(*files))
	for _, f := range *files {
		// Dup so the os.File (and its finalizer) can be closed without releasing what we hand out
		nfd, err := unix.FcntlInt(f.Fd(), unix.F_DUPFD_CLOEXEC, 0)
		_ = f.Close()
		if err != nil {
			continue
		}
		out = append(out, nfd)
	}
	*files = nil
	return out
}

// Receive takes in the snapshot and final state then tells the parent we are Committing. When it returns nil the
// caller must Install and start, and owns every transferred key. On error it is safe to exit, the parent resumes.
func (ch *Child) Receive(s Sink) error {
	for {
		f, err := ch.c.read()
		if err != nil {
			return fmt.Errorf("failed to read handoff snapshot: %w", err)
		}
		switch m := f.Msg.(type) {
		case *Frame_Tunnels:
			if err := s.StageTunnels(m.Tunnels); err != nil {
				ch.Abort(err.Error())
				return err
			}
		case *Frame_Conntrack:
			if err := s.StageConntrack(m.Conntrack); err != nil {
				ch.Abort(err.Error())
				return err
			}
		case *Frame_SnapshotDone:
			goto ready
		default:
			ch.Abort("unexpected frame during snapshot")
			return fmt.Errorf("unexpected handoff frame %T during snapshot", f.Msg)
		}
	}

ready:
	if err := ch.c.write(&Frame{Msg: &Frame_ReadyToCommit{ReadyToCommit: &ReadyToCommit{}}}); err != nil {
		return err
	}
	f, err := ch.c.read()
	if err != nil {
		return fmt.Errorf("failed to read handoff final state: %w", err)
	}
	final := f.GetFinal()
	if final == nil {
		ch.Abort("expected Final")
		return errors.New("handoff parent sent an unexpected frame instead of Final")
	}
	if err := s.StageFinal(final); err != nil {
		ch.Abort(err.Error())
		return err
	}

	// Once this write succeeds the parent will never use the keys again, even if we die right after. The write
	// lands in the parent's receive buffer, so it reads it even if we are gone by then.
	if err := ch.c.write(&Frame{Msg: &Frame_Committing{Committing: &Committing{}}}); err != nil {
		return fmt.Errorf("failed to tell the handoff parent we are committing: %w", err)
	}
	return nil
}

// Committed tells the parent we are live, it then releases its listeners and exits.
func (ch *Child) Committed(tunnels, dropped uint64) error {
	return ch.c.write(&Frame{Msg: &Frame_Committed{Committed: &Committed{Tunnels: tunnels, Dropped: dropped}}})
}

// WaitParent blocks until the parent has exited, or the timeout. The parent closes its end of the socket as it
// exits, but other fds (its listeners) may close a moment later. A process's fds are all released before its
// children are reparented, so once our parent pid changes every listener it held is free.
func (ch *Child) WaitParent(timeout time.Duration) {
	deadline := time.Now().Add(timeout)
	ch.c.setDeadline(deadline)
	_, _ = io.Copy(io.Discard, ch.c.c)
	ch.Close()
	if ch.parentPid == 0 {
		return
	}
	for os.Getppid() == ch.parentPid && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
}

// Abort tells the parent to resume and closes the socket.
func (ch *Child) Abort(reason string) {
	ch.c.abort(reason)
	ch.Close()
}

func (ch *Child) Close() {
	if ch.done {
		return
	}
	ch.done = true
	_ = ch.c.Close()
	for _, f := range ch.tunFiles {
		_ = f.Close()
	}
	for _, f := range ch.udpFiles {
		_ = f.Close()
	}
}
