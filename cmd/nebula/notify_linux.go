package main

import (
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"time"

	"golang.org/x/sys/unix"
)

// SdNotifyReady tells systemd the service is ready and dependent services can now be started
// https://www.freedesktop.org/software/systemd/man/sd_notify.html
// https://www.freedesktop.org/software/systemd/man/systemd.service.html
const SdNotifyReady = "READY=1"

func notifyReady(l *slog.Logger) {
	if sdNotify(l, SdNotifyReady) {
		l.Debug("notified systemd the service is ready")
	}
}

// notifyMainPID tells systemd a live handoff replaced us with pid. We are still the main pid when this is sent,
// so it works with the default NotifyAccess=main. It then waits for systemd to have processed it, so that once
// this returns systemd either supervises pid or (pid was already gone, systemd refuses those) still us.
func notifyMainPID(l *slog.Logger, pid int) {
	if !sdNotify(l, fmt.Sprintf("MAINPID=%d", pid)) {
		return
	}
	l.Debug("notified systemd of the new main pid", "pid", pid)
	if err := sdNotifyBarrier(time.Second); err != nil {
		l.Warn("Could not confirm systemd took the new main pid", "error", err)
	}
}

// sdNotifyBarrier blocks until systemd has processed every notification we sent before it, see sd_notify_barrier(3).
// systemd closes the fd we pass once it gets to the message, a systemd too old to know BARRIER=1 drops the
// message and closes it too.
func sdNotifyBarrier(timeout time.Duration) error {
	sockName := os.Getenv("NOTIFY_SOCKET")
	if sockName == "" {
		return nil
	}

	var p [2]int
	if err := unix.Pipe2(p[:], unix.O_CLOEXEC|unix.O_NONBLOCK); err != nil {
		return err
	}
	r := os.NewFile(uintptr(p[0]), "sd-barrier")
	defer r.Close()

	conn, err := net.DialTimeout("unixgram", sockName, timeout)
	if err != nil {
		_ = unix.Close(p[1])
		return err
	}
	defer conn.Close()
	_ = conn.SetWriteDeadline(time.Now().Add(timeout))
	_, _, err = conn.(*net.UnixConn).WriteMsgUnix([]byte("BARRIER=1"), unix.UnixRights(p[1]), nil)
	// systemd holds its own copy now, ours must go or the read below never sees EOF
	_ = unix.Close(p[1])
	if err != nil {
		return err
	}

	_ = r.SetReadDeadline(time.Now().Add(timeout))
	var b [1]byte
	if _, err := r.Read(b[:]); err != io.EOF {
		if err == nil {
			err = fmt.Errorf("unexpected data on the barrier pipe")
		}
		return err
	}
	return nil
}

func sdNotify(l *slog.Logger, msg string) bool {
	sockName := os.Getenv("NOTIFY_SOCKET")
	if sockName == "" {
		l.Debug("NOTIFY_SOCKET systemd env var not set, not notifying", "message", msg)
		return false
	}

	conn, err := net.DialTimeout("unixgram", sockName, time.Second)
	if err != nil {
		l.Error("failed to connect to systemd notification socket", "error", err)
		return false
	}
	defer conn.Close()

	err = conn.SetWriteDeadline(time.Now().Add(time.Second))
	if err != nil {
		l.Error("failed to set the write deadline for the systemd notification socket", "error", err)
		return false
	}

	if _, err = conn.Write([]byte(msg)); err != nil {
		l.Error("failed to signal the systemd notification socket", "error", err)
		return false
	}
	return true
}
