//go:build linux && !android && !e2e_testing

package nebula

import (
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"os"
	"sync"
	"syscall"
	"time"

	"github.com/slackhq/nebula/firewall"
	"github.com/slackhq/nebula/handoff"
	"github.com/slackhq/nebula/overlay"
	"github.com/slackhq/nebula/udp"
	"golang.org/x/sys/unix"
)

// handoffSignals asks a running nebula to exec its replacement and hand it every tunnel, see handoff/.
var handoffSignals = []os.Signal{syscall.SIGUSR2}

const (
	// handoffReadTimeout bounds a blocking udp read so a paused reader notices quickly, see udp.StdConn.Pause
	handoffReadTimeout = 250 * time.Millisecond
	// handoffReaderStop is how long Quiesce waits for every reader to stop
	handoffReaderStop = 2 * time.Second
	// tunnels per frame, a hybrid certificate pair is a few KB so this stays around a MB
	handoffTunnelBatch = 128
	// conntrack records per frame, about a MB
	handoffConntrackBatch = 20000
)

type handoffSettings struct {
	enabled       bool
	binary        string
	timeout       time.Duration
	commitTimeout time.Duration
}

// tryHandoff runs a live handoff and reports whether this process must now exit.
func (c *Control) tryHandoff() bool {
	if !c.handoff.enabled {
		c.l.Warn("Ignoring handoff signal, handoff.enabled is false")
		return false
	}

	c.stateLock.Lock()
	started := c.state == StateStarted
	c.stateLock.Unlock()
	if !started {
		c.l.Warn("Ignoring handoff signal, nebula is not running")
		return false
	}

	c.l.Info("Starting live handoff", "binary", c.handoff.binary)
	src := newHandoffSource(c)
	res, err := handoff.RunParent(c.ctx, handoff.ParentConfig{
		Binary:        c.handoff.binary,
		Args:          os.Args[1:],
		BuildVersion:  c.f.version,
		Timeout:       c.handoff.timeout,
		CommitTimeout: c.handoff.commitTimeout,
		L:             c.l,
	}, src)
	if err != nil {
		c.l.Error("Live handoff failed, carrying on", "error", err)
		return false
	}

	c.handoffResult = res
	c.stopForHandoff()
	return true
}

// HandedOff reports whether this process gave its tunnels to a replacement and must exit without cleaning up.
// Call Release on the result once the listeners outside of Control (the local api) are let go, right before
// exiting, and exit with a failure if the replacement is no longer alive.
func (c *Control) HandedOff() (*handoff.Result, bool) {
	return c.handoffResult, c.handoffResult != nil
}

// stopForHandoff is Stop without anything visible from the outside: no CloseTunnel to peers, the tun device
// and udp sockets stay up (the replacement holds them) and host DNS stays as it is.
func (c *Control) stopForHandoff() {
	c.stateLock.Lock()
	defer c.stateLock.Unlock()
	c.state = StateStopping
	c.cancel()
	for _, w := range c.f.writers {
		if s, ok := w.(*udp.StdConn); ok {
			s.SetShared(true)
		}
	}
	if err := c.f.Close(); err != nil {
		c.l.Error("Close interface failed", "error", err)
	}
	c.state = StateStopped
}

// frozenSession is a session whose tx counter we froze, kept so an abandoned handoff can unfreeze it.
type frozenSession struct {
	hi    *HostInfo
	final uint64
}

// handoffSource is the parent side of a handoff, see handoff.Source.
type handoffSource struct {
	c *Control
	f *Interface
	l *slog.Logger

	sent      map[uint32]*HostInfo
	conntrack *FirewallConntrack
	quiesced  bool
	frozen    []frozenSession
}

func newHandoffSource(c *Control) *handoffSource {
	return &handoffSource{c: c, f: c.f, l: c.l, sent: map[uint32]*HostInfo{}}
}

func (s *handoffSource) Manifest() (*handoff.HelloAck, []*os.File, error) {
	ts, err := overlay.DeviceHandoffState(s.f.inside)
	if err != nil {
		return nil, nil, err
	}
	ack := &handoff.HelloAck{
		TunName:         ts.Name,
		TunVnetHdr:      ts.VnetHdr,
		TunOffloadFlags: uint32(ts.OffloadFlags),
		TunQueues:       uint32(len(ts.Fds)),
	}

	var files []*os.File
	fail := func(err error) (*handoff.HelloAck, []*os.File, error) {
		for _, f := range files {
			_ = f.Close()
		}
		return nil, nil, err
	}
	dup := func(fd int, name string) error {
		// The dup shares the open file with ours, it only exists to be passed to the child and closed after
		nfd, err := unix.FcntlInt(uintptr(fd), unix.F_DUPFD_CLOEXEC, 0)
		if err != nil {
			return err
		}
		files = append(files, os.NewFile(uintptr(nfd), name))
		return nil
	}

	for _, fd := range ts.Fds {
		if err := dup(fd, "tun"); err != nil {
			return fail(err)
		}
	}
	for _, w := range s.f.writers {
		sc, ok := w.(*udp.StdConn)
		if !ok {
			return fail(errors.New("this udp listener can not be handed off"))
		}
		addr, err := sc.LocalAddr()
		if err != nil {
			return fail(err)
		}
		if err := dup(sc.Fd(), "udp"); err != nil {
			return fail(err)
		}
		ack.UdpAddrs = append(ack.UdpAddrs, addr.String())
	}
	return ack, files, nil
}

func (s *handoffSource) SnapshotTunnels(send func(*handoff.Tunnels) error) (uint64, error) {
	hm := s.f.hostMap
	hm.RLock()
	his := make([]*HostInfo, 0, len(hm.Indexes))
	for _, hi := range hm.Indexes {
		his = append(his, hi)
	}
	hm.RUnlock()

	var n uint64
	batch := &handoff.Tunnels{}
	flush := func() error {
		if len(batch.Tunnels) == 0 {
			return nil
		}
		err := send(batch)
		for _, t := range batch.Tunnels {
			handoff.ZeroTunnel(t)
		}
		batch = &handoff.Tunnels{}
		return err
	}
	for _, hi := range his {
		t, err := exportTunnel(hi)
		if err != nil {
			hi.logger(s.l).Debug("Not handing off tunnel", "error", err)
			continue
		}
		s.sent[hi.localIndexId] = hi
		batch.Tunnels = append(batch.Tunnels, t)
		n++
		if len(batch.Tunnels) >= handoffTunnelBatch {
			if err := flush(); err != nil {
				return n, err
			}
		}
	}
	return n, flush()
}

func (s *handoffSource) SnapshotConntrack(send func(*handoff.Conntrack) error) (uint64, error) {
	ct := s.f.firewall.Conntrack
	s.conntrack = ct

	// Copy the keys and start collecting new flows under one lock, so nothing added in between is missed
	ct.Lock()
	keys := make([]firewall.Packet, 0, len(ct.Conns))
	for k := range ct.Conns {
		keys = append(keys, k)
	}
	ct.dirty = map[firewall.Packet]struct{}{}
	ct.Unlock()

	var n uint64
	buf := make([]byte, 0, handoffConntrackBatch*conntrackRecordLen)
	for start := 0; start < len(keys); start += handoffConntrackBatch {
		end := min(start+handoffConntrackBatch, len(keys))
		buf = buf[:0]
		now := time.Now()
		// Short lock holds so the data path barely notices
		ct.Lock()
		for _, k := range keys[start:end] {
			if c, ok := ct.Conns[k]; ok {
				buf = appendConntrackRecord(buf, k, c, now)
				n++
			}
		}
		ct.Unlock()
		if len(buf) == 0 {
			continue
		}
		if err := send(&handoff.Conntrack{Records: buf}); err != nil {
			return n, err
		}
	}
	return n, nil
}

func (s *handoffSource) Quiesce() error {
	s.quiesced = true
	// Wait out a traffic check in progress, then keep the connection manager from touching any tunnel
	s.f.connectionManager.pauseLock.Lock()
	return s.f.pauseReaders(handoffReaderStop)
}

func (s *handoffSource) Final() (*handoff.Final, error) {
	final := &handoff.Final{}
	hm := s.f.hostMap

	hm.RLock()
	defer hm.RUnlock()
	for idx, hi := range hm.Indexes {
		cs := hi.ConnectionState
		if cs == nil {
			continue
		}
		tx := cs.freezeTx()
		s.frozen = append(s.frozen, frozenSession{hi: hi, final: tx})

		if s.sent[idx] == hi {
			final.Counters = append(final.Counters, cs.exportCounters(idx, tx))
			continue
		}

		// Completed since the snapshot
		t, err := exportTunnel(hi)
		if err != nil {
			continue
		}
		t.Counters = cs.exportCounters(idx, tx)
		final.NewTunnels = append(final.NewTunnels, t)
	}

	for addr := range hm.Hosts {
		list := hm.unlockedGetHostList(addr)
		b, _ := addr.MarshalBinary()
		hl := &handoff.HostList{Addr: b}
		for _, hi := range list {
			hl.LocalIndexes = append(hl.LocalIndexes, hi.localIndexId)
		}
		final.Hosts = append(final.Hosts, hl)
	}

	if ct := s.conntrack; ct != nil {
		now := time.Now()
		ct.Lock()
		var buf []byte
		for k := range ct.dirty {
			if c, ok := ct.Conns[k]; ok {
				buf = appendConntrackRecord(buf, k, c, now)
			}
		}
		ct.dirty = nil
		ct.Unlock()
		final.Conntrack = buf
	}

	return final, nil
}

func (s *handoffSource) Resume(keysBurned bool) {
	if ct := s.conntrack; ct != nil {
		ct.Lock()
		ct.dirty = nil
		ct.Unlock()
	}
	if !s.quiesced {
		return
	}

	if keysBurned {
		// The replacement may have sent under these keys, reusing a counter would reuse a nonce. Drop them all
		// locally, every peer gets a fresh handshake when traffic needs it.
		s.l.Warn("Handoff failed after the replacement took the keys, dropping every tunnel", "tunnels", len(s.frozen))
		for _, fs := range s.frozen {
			s.f.closeTunnel(fs.hi)
		}
	} else {
		for _, fs := range s.frozen {
			fs.hi.ConnectionState.unfreezeTx(fs.final)
		}
	}
	s.frozen = nil

	if err := s.f.resumeReaders(); err != nil {
		s.l.Error("Failed to restart readers after an abandoned handoff, shutting down", "error", err)
		s.f.onFatal(err)
	}
	s.f.connectionManager.pauseLock.Unlock()
	s.quiesced = false
}

// pauseReaders stops every listenIn and listenOut without touching the fds, which another process shares.
func (f *Interface) pauseReaders(timeout time.Duration) error {
	f.handoffPaused.Store(true)
	for _, w := range f.writers {
		s, ok := w.(*udp.StdConn)
		if !ok {
			return errors.New("this udp listener can not be paused")
		}
		s.Pause()
	}
	if s, ok := f.inside.(shutdowner); ok {
		if err := s.Shutdown(); err != nil {
			return err
		}
	} else {
		return errors.New("this tun device can not be paused")
	}

	done := make(chan struct{})
	go func() {
		f.readers.Wait()
		close(done)
	}()
	select {
	case <-done:
		return nil
	case <-time.After(timeout):
		return fmt.Errorf("readers did not stop within %s", timeout)
	}
}

// resumeReaders undoes pauseReaders for a handoff that was abandoned.
func (f *Interface) resumeReaders() error {
	// Any reader that did not stop in time must be gone before we start its replacement
	f.readers.Wait()
	if err := overlay.ResumeDevice(f.inside); err != nil {
		return err
	}
	for _, w := range f.writers {
		if s, ok := w.(*udp.StdConn); ok {
			s.Resume()
		}
	}
	f.handoffPaused.Store(false)
	f.run()
	return nil
}

// handoffSink is the child side of a handoff, see handoff.Sink.
type handoffSink struct {
	f   *Interface
	l   *slog.Logger
	now time.Time

	staged  map[uint32]*HostInfo
	hosts   []*handoff.HostList
	dropped uint64
}

func newHandoffSink(f *Interface) *handoffSink {
	return &handoffSink{f: f, l: f.l, staged: map[uint32]*HostInfo{}}
}

func (s *handoffSink) stage(ts []*handoff.Tunnel) {
	caPool := s.f.pki.GetCAPool()
	now := time.Now()

	// Certificate verification dominates, spread it out
	type res struct {
		hi  *HostInfo
		err error
	}
	out := make([]res, len(ts))
	var wg sync.WaitGroup
	for i, t := range ts {
		wg.Go(func() {
			hi, err := s.f.importTunnel(t, caPool, now)
			out[i] = res{hi, err}
			handoff.ZeroTunnel(t)
		})
	}
	wg.Wait()

	for i, r := range out {
		if r.err != nil {
			s.dropped++
			s.l.Info("Not taking over tunnel", "localIndex", ts[i].LocalIndex, "error", r.err)
			continue
		}
		s.staged[r.hi.localIndexId] = r.hi
	}
}

func (s *handoffSink) StageTunnels(t *handoff.Tunnels) error {
	s.stage(t.Tunnels)
	return nil
}

func (s *handoffSink) StageConntrack(c *handoff.Conntrack) error {
	_, err := s.f.firewall.importConntrackRecords(c.Records, time.Now())
	return err
}

func (s *handoffSink) StageFinal(final *handoff.Final) error {
	keep := make(map[uint32]*HostInfo, len(final.Counters)+len(final.NewTunnels))
	for _, c := range final.Counters {
		hi, ok := s.staged[c.LocalIndex]
		if !ok {
			// We refused it during the snapshot
			continue
		}
		if err := hi.ConnectionState.applyCounters(c); err != nil {
			s.dropped++
			s.l.Info("Not taking over tunnel", "localIndex", c.LocalIndex, "error", err)
			continue
		}
		keep[c.LocalIndex] = hi
	}
	s.staged = keep
	s.stage(final.NewTunnels)
	s.hosts = final.Hosts

	if len(final.Conntrack) > 0 {
		if _, err := s.f.firewall.importConntrackRecords(final.Conntrack, time.Now()); err != nil {
			return err
		}
	}
	return nil
}

func (s *handoffSink) Install() (uint64, uint64, error) {
	f := s.f
	hm := f.hostMap
	hm.Lock()
	defer hm.Unlock()

	for _, hi := range s.staged {
		hm.unlockedRegisterHostInfo(hi, f)
		for _, idx := range hi.relayState.CopyRelayForIdxs() {
			hm.Relays[idx] = hi
		}
	}

	// Keep the previous process's primaries
	for _, hl := range s.hosts {
		var addr netip.Addr
		if err := addr.UnmarshalBinary(hl.Addr); err != nil {
			continue
		}
		var list []*HostInfo
		for _, idx := range hl.LocalIndexes {
			if hi, ok := s.staged[idx]; ok {
				list = append(list, hi)
			}
		}
		hm.unlockedSetHostsForAddr(addr, list)
	}
	// Anything the lists missed still has to be reachable by address
	for _, hi := range s.staged {
		for _, addr := range hi.vpnAddrs {
			if !hostListContains(hm.unlockedGetHostList(addr), hi) {
				hm.unlockedInnerAddHostInfo(addr, hi, f)
			}
		}
	}

	return uint64(len(s.staged)), s.dropped, nil
}

func hostListContains(list []*HostInfo, hi *HostInfo) bool {
	for _, h := range list {
		if h == hi {
			return true
		}
	}
	return false
}

// StartFromHandoff is Start for a process a handoff started. It takes over the parent's state, starts the data
// path, tells the parent, then waits for it to exit before starting the listeners it held (sshd, stats, dns).
func (c *Control) StartFromHandoff(ch *handoff.Child) error {
	c.stateLock.Lock()
	if c.state != StateReady {
		c.stateLock.Unlock()
		ch.Abort("not ready")
		return ErrUnknownState
	}

	// Only the reader queues for now. The device stays exactly as the parent configured it until we have
	// committed, a handoff that aborts must leave the parent running on its own addresses and routes.
	if err := c.f.prepare(); err != nil {
		c.state = StateStopped
		c.stateLock.Unlock()
		ch.Abort(err.Error())
		c.cancel()
		return err
	}

	sink := newHandoffSink(c.f)
	if err := ch.Receive(sink); err != nil {
		c.stateLock.Unlock()
		ch.Close()
		return err
	}

	tunnels, dropped, err := sink.Install()
	if err != nil {
		c.stateLock.Unlock()
		ch.Close()
		return err
	}

	if c.hostDNSStart != nil {
		go c.hostDNSStart()
	}
	if c.networkChangeStart != nil {
		go c.networkChangeStart(c.RebindUDPServer)
	}
	if c.connectionManagerStart != nil {
		go c.connectionManagerStart(c.ctx)
	}
	if c.lighthouseStart != nil {
		c.lighthouseStart()
	}
	c.f.triggerShutdown = func() { go c.Stop() }
	c.f.run()
	c.state = StateStarted
	c.stateLock.Unlock()

	c.l.Info("Took over from handoff parent", "tunnels", tunnels, "dropped", dropped)
	if err := ch.Committed(tunnels, dropped); err != nil {
		// We own everything already, the parent will notice and exit on its own
		c.l.Warn("Failed to tell the handoff parent we are live", "error", err)
	}

	// The parent can not take the device back anymore, converge it on our config (addresses, mtu, routes). Past
	// the commit there is nothing to fall back to: failing here exits and a supervisor starts nebula from scratch.
	if err := c.f.inside.Activate(); err != nil {
		ch.Close()
		return fmt.Errorf("failed to configure the adopted tun device: %w", err)
	}

	ch.WaitParent(c.handoff.timeout)
	// The parent is gone, the sockets are ours alone and a later Stop must wake readers the normal way
	for _, w := range c.f.writers {
		if s, ok := w.(*udp.StdConn); ok {
			s.SetShared(false)
		}
	}

	if c.sshStart != nil {
		go c.sshStart()
	}
	if c.statsStart != nil {
		go c.statsStart()
	}
	if c.dnsStart != nil {
		go c.dnsStart()
	}
	return nil
}

func loadHandoffSettings(l *slog.Logger, cfgEnabled bool, binary string, timeout, commitTimeout time.Duration) handoffSettings {
	s := handoffSettings{enabled: cfgEnabled, timeout: timeout, commitTimeout: commitTimeout}
	if !cfgEnabled {
		return s
	}
	if binary == "" {
		var err error
		binary, err = handoff.ResolveBinary(os.Args[0])
		if err != nil {
			l.Warn("Could not work out which binary to hand off to, set handoff.binary", "error", err)
			s.enabled = false
			return s
		}
	}
	s.binary = binary
	return s
}

func closeFd(fd int) error {
	if fd < 0 {
		return nil
	}
	return unix.Close(fd)
}

// markShared flags an adopted udp socket so nothing we do before the parent is gone can shut it down under it.
func markShared(u udp.Conn) {
	if s, ok := u.(*udp.StdConn); ok {
		s.SetShared(true)
	}
}
