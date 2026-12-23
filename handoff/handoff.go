package handoff

import (
	"log/slog"
	"os"
	"strconv"
	"time"
)

// DefaultCommitTimeout is ParentConfig.CommitTimeout when unset.
const DefaultCommitTimeout = 5 * time.Second

// EnvFD names the inherited fd of the handoff socket in the child. Its presence is how a process learns
// it was started by a handoff.
const EnvFD = "NEBULA_HANDOFF_FD"

// Source is the running nebula, the side giving its state away.
type Source interface {
	// Manifest describes the tun and udp fds to pass and returns them, the caller closes the files once the
	// child has been started.
	Manifest() (*HelloAck, []*os.File, error)
	// SnapshotTunnels streams every established tunnel while traffic keeps flowing.
	SnapshotTunnels(send func(*Tunnels) error) (uint64, error)
	// SnapshotConntrack streams the conntrack table while traffic keeps flowing.
	SnapshotConntrack(send func(*Conntrack) error) (uint64, error)
	// Quiesce stops every packet reader and the timers that send, without touching the shared fds.
	Quiesce() error
	// Final freezes every session's tx counter and returns the authoritative state, after Quiesce.
	Final() (*Final, error)
	// Resume undoes Quiesce. When keysBurned is true the child may have used the transferred keys, every
	// tunnel must be dropped locally instead of unfrozen.
	Resume(keysBurned bool)
}

// ParentConfig is how a running nebula hands itself off.
type ParentConfig struct {
	Binary       string
	Args         []string
	BuildVersion string
	// Timeout bounds the whole handoff.
	Timeout time.Duration
	// CommitTimeout bounds the part where traffic is stopped, from Quiesce until the child says Committed. A
	// child that stalls there is a full outage, so this is much shorter than Timeout.
	CommitTimeout time.Duration
	L             *slog.Logger
}

// Result describes a completed handoff, the caller must now exit without tearing down the shared state.
type Result struct {
	ChildPid  int
	Tunnels   uint64
	Conntrack uint64
	Dropped   uint64
	Gap       time.Duration
	// Release tells the child we have let go of our listeners (sshd, stats, dns, the local api) so it can
	// bind them. Call it after releasing those, right before exiting.
	Release func()

	// exited closes once the child has exited and been reaped
	exited <-chan struct{}
}

// ChildAlive reports whether the child is still running. The parent must not exit cleanly if it is not, nothing
// would be left holding the tunnels and a supervisor that only restarts on failure would leave nebula down.
func (r *Result) ChildAlive() bool {
	if r.exited == nil {
		return true
	}
	select {
	case <-r.exited:
		return false
	default:
		return true
	}
}

// Sink is the new nebula, the side taking the state over.
type Sink interface {
	// StageTunnels prepares tunnels from the snapshot. Nothing staged may be used to send yet.
	StageTunnels(*Tunnels) error
	// StageConntrack prepares conntrack records from the snapshot.
	StageConntrack(*Conntrack) error
	// StageFinal applies the authoritative counters and the delta, still without sending anything.
	StageFinal(*Final) error
	// Install makes the staged state live, only after the parent has been told we are Committing.
	Install() (tunnels uint64, dropped uint64, err error)
}

// IsChild reports whether this process was started by a handoff.
func IsChild() bool {
	return childEnvFD() >= 0
}

// childEnvFD returns the handoff socket fd number from the environment, or -1.
func childEnvFD() int {
	v := os.Getenv(EnvFD)
	if v == "" {
		return -1
	}
	n, err := strconv.Atoi(v)
	if err != nil || n < 3 {
		return -1
	}
	return n
}

// ZeroTunnel wipes the key material in t, call it once the keys have been copied out or sent.
func ZeroTunnel(t *Tunnel) {
	if t == nil {
		return
	}
	clear(t.EKey)
	clear(t.DKey)
}

func zeroFinal(f *Final) {
	for _, t := range f.NewTunnels {
		ZeroTunnel(t)
	}
}
