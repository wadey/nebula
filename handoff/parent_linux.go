package handoff

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os"
	"os/exec"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// RunParent execs the new binary and hands it everything. On any error the Source has been resumed and the
// caller keeps running as if nothing happened (except, see Source.Resume, if the child got far enough to use
// the keys). On success the child owns every tunnel and the caller must exit without sending anything more.
func RunParent(ctx context.Context, cfg ParentConfig, src Source) (*Result, error) {
	if err := CheckBinary(cfg.Binary); err != nil {
		return nil, err
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = 30 * time.Second
	}

	ack, files, err := src.Manifest()
	if err != nil {
		return nil, fmt.Errorf("failed to build handoff manifest: %w", err)
	}
	defer func() {
		for _, f := range files {
			_ = f.Close()
		}
	}()

	// Both ends are CLOEXEC, exec.Cmd dup2s the child's end into place without the flag
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return nil, fmt.Errorf("failed to create handoff socketpair: %w", err)
	}
	parentFile := os.NewFile(uintptr(fds[0]), "handoff-parent")
	childFile := os.NewFile(uintptr(fds[1]), "handoff-child")
	nc, err := net.FileConn(parentFile)
	_ = parentFile.Close()
	if err != nil {
		_ = childFile.Close()
		return nil, err
	}

	cmd := exec.Command(cfg.Binary, cfg.Args...)
	cmd.Stdin = nil
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	cmd.ExtraFiles = append([]*os.File{childFile}, files...)
	cmd.Env = append(os.Environ(), EnvFD+"=3")
	// Keep the child out of our process group, a ctrl-c meant for us must not reach it
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}

	if err := cmd.Start(); err != nil {
		_ = childFile.Close()
		_ = nc.Close()
		return nil, fmt.Errorf("failed to start handoff child: %w", err)
	}
	// We hold the only other end now, the child is the only thing on the far side of this socket
	_ = childFile.Close()
	cfg.L.Info("Handoff child started", "pid", cmd.Process.Pid, "binary", cfg.Binary)

	exited := make(chan struct{})
	go func() {
		_ = cmd.Wait()
		close(exited)
	}()

	kill := func() {
		_ = cmd.Process.Kill()
		<-exited
	}

	res, err := runParentProtocol(ctx, newConn(nc, cfg.Timeout), cfg, ack, src, kill, exited)
	if res != nil {
		res.ChildPid = cmd.Process.Pid
		res.exited = exited
	}
	return res, err
}

// runParentProtocol drives the parent side over an established connection. kill must stop the child and only
// return once it can no longer write, exited closes if the child goes away on its own.
func runParentProtocol(ctx context.Context, c *conn, cfg ParentConfig, ack *HelloAck, src Source, kill func(), exited <-chan struct{}) (*Result, error) {
	l := cfg.L
	if l == nil {
		l = slog.New(slog.DiscardHandler)
	}
	if cfg.CommitTimeout <= 0 {
		cfg.CommitTimeout = DefaultCommitTimeout
	}
	ack.ProtocolVersion = ProtocolVersion
	ack.BuildVersion = cfg.BuildVersion
	start := time.Now()

	quiesced := false
	gotCommitting := false
	fail := func(err error) (*Result, error) {
		c.abort(err.Error())
		kill()
		if quiesced {
			// The child is dead, anything it wrote is still readable. If it said Committing it may have used the keys.
			if !gotCommitting {
				gotCommitting = drainForCommitting(c)
			}
			src.Resume(gotCommitting)
		}
		_ = c.Close()
		return nil, err
	}

	overall := time.Now().Add(cfg.Timeout)
	c.setDeadline(overall)
	stopWatch := make(chan struct{})
	defer close(stopWatch)
	go func() {
		select {
		case <-ctx.Done():
			c.setDeadline(time.Now())
		case <-exited:
			// A dead child closes its end, reads see EOF without help
		case <-stopWatch:
		}
	}()

	f, err := c.read()
	if err != nil {
		return fail(fmt.Errorf("handoff child did not say hello: %w", err))
	}
	hello := f.GetHello()
	if hello == nil {
		return fail(errors.New("handoff child sent an unexpected first frame"))
	}
	if hello.ProtocolVersion != ProtocolVersion {
		return fail(fmt.Errorf("handoff child speaks protocol %d, we speak %d", hello.ProtocolVersion, ProtocolVersion))
	}
	l.Info("Handoff child connected", "childBuild", hello.BuildVersion)

	if err := c.write(&Frame{Msg: &Frame_HelloAck{HelloAck: ack}}); err != nil {
		return fail(err)
	}

	res := &Result{}
	snapStart := time.Now()
	res.Tunnels, err = src.SnapshotTunnels(func(t *Tunnels) error {
		return c.write(&Frame{Msg: &Frame_Tunnels{Tunnels: t}})
	})
	if err != nil {
		return fail(fmt.Errorf("failed to send tunnels: %w", err))
	}
	res.Conntrack, err = src.SnapshotConntrack(func(ct *Conntrack) error {
		return c.write(&Frame{Msg: &Frame_Conntrack{Conntrack: ct}})
	})
	if err != nil {
		return fail(fmt.Errorf("failed to send conntrack: %w", err))
	}
	if err := c.write(&Frame{Msg: &Frame_SnapshotDone{SnapshotDone: &SnapshotDone{Tunnels: res.Tunnels, Conntrack: res.Conntrack}}}); err != nil {
		return fail(err)
	}
	l.Info("Handoff snapshot sent", "tunnels", res.Tunnels, "conntrack", res.Conntrack, "duration", time.Since(snapStart))

	f, err = c.read()
	if err != nil {
		return fail(fmt.Errorf("handoff child did not get ready: %w", err))
	}
	if f.GetReadyToCommit() == nil {
		return fail(errors.New("handoff child sent an unexpected frame instead of ReadyToCommit"))
	}

	// From here on traffic stops until the child is live, a stall now is an outage so it gets a tighter bound
	gapStart := time.Now()
	commitDeadline := gapStart.Add(cfg.CommitTimeout)
	if commitDeadline.Before(overall) {
		c.setDeadline(commitDeadline)
	}
	if ctx.Err() != nil {
		// The watcher may have fired before we moved the deadline
		c.setDeadline(time.Now())
	}
	quiesced = true
	if err := src.Quiesce(); err != nil {
		return fail(fmt.Errorf("failed to quiesce: %w", err))
	}
	final, err := src.Final()
	if err != nil {
		return fail(fmt.Errorf("failed to build final state: %w", err))
	}
	err = c.write(&Frame{Msg: &Frame_Final{Final: final}})
	zeroFinal(final)
	if err != nil {
		return fail(err)
	}

	f, err = c.read()
	if err != nil {
		return fail(fmt.Errorf("handoff child did not commit: %w", err))
	}
	if f.GetCommitting() == nil {
		return fail(errors.New("handoff child sent an unexpected frame instead of Committing"))
	}
	gotCommitting = true

	f, err = c.read()
	if err != nil {
		return fail(fmt.Errorf("handoff child failed while committing: %w", err))
	}
	committed := f.GetCommitted()
	if committed == nil {
		return fail(errors.New("handoff child sent an unexpected frame instead of Committed"))
	}
	res.Gap = time.Since(gapStart)
	res.Dropped = committed.Dropped
	l.Info("Handoff complete", "tunnels", committed.Tunnels, "dropped", committed.Dropped,
		"gap", res.Gap, "duration", time.Since(start))

	// The child waits for our end to close before it takes over the listeners we still hold. The caller
	// releases those then calls Release, leave the socket open until then.
	c.setDeadline(time.Time{})
	res.Release = func() { _ = c.Close() }
	return res, nil
}

// drainForCommitting reads whatever a dead child left behind and reports whether it got as far as Committing.
func drainForCommitting(c *conn) bool {
	c.setDeadline(time.Now().Add(time.Second))
	for {
		f, err := c.read()
		if err != nil {
			// EOF, a deadline or anything else, it never said Committing
			return false
		}
		if f.GetCommitting() != nil || f.GetCommitted() != nil {
			return true
		}
	}
}
