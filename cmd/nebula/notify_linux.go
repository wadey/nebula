package main

import (
	"fmt"
	"log/slog"
	"net"
	"os"
	"time"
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
// so it works with the default NotifyAccess=main.
func notifyMainPID(l *slog.Logger, pid int) {
	if sdNotify(l, fmt.Sprintf("MAINPID=%d", pid)) {
		l.Debug("notified systemd of the new main pid", "pid", pid)
	}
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
