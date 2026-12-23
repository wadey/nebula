package handoff

import (
	"context"
	"errors"
	"io"
	"net"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

type fakeSource struct {
	mu         sync.Mutex
	quiesced   bool
	finalized  bool
	resumed    bool
	keysBurned bool
}

func (s *fakeSource) Manifest() (*HelloAck, []*os.File, error) {
	return &HelloAck{TunName: "nebula1", TunQueues: 0}, nil, nil
}

func (s *fakeSource) SnapshotTunnels(send func(*Tunnels) error) (uint64, error) {
	for i := range 3 {
		if err := send(&Tunnels{Tunnels: []*Tunnel{{LocalIndex: uint32(i + 1), EKey: make([]byte, 32), DKey: make([]byte, 32)}}}); err != nil {
			return 0, err
		}
	}
	return 3, nil
}

func (s *fakeSource) SnapshotConntrack(send func(*Conntrack) error) (uint64, error) {
	return 1, send(&Conntrack{Records: []byte{1, 2, 3}})
}

func (s *fakeSource) Quiesce() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.quiesced = true
	return nil
}

func (s *fakeSource) Final() (*Final, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.finalized = true
	return &Final{Counters: []*Counters{{LocalIndex: 1, TxCounter: 99}}}, nil
}

func (s *fakeSource) Resume(keysBurned bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.resumed = true
	s.keysBurned = keysBurned
}

type fakeSink struct {
	tunnels   int
	conntrack int
	final     *Final
	failAt    string
}

func (s *fakeSink) StageTunnels(t *Tunnels) error {
	if s.failAt == "tunnels" {
		return errors.New("nope")
	}
	s.tunnels += len(t.Tunnels)
	return nil
}

func (s *fakeSink) StageConntrack(*Conntrack) error {
	s.conntrack++
	return nil
}

func (s *fakeSink) StageFinal(f *Final) error {
	if s.failAt == "final" {
		return errors.New("bad final")
	}
	s.final = f
	return nil
}

func (s *fakeSink) Install() (uint64, uint64, error) { return uint64(s.tunnels), 0, nil }

func socketpair(t *testing.T) (net.Conn, net.Conn) {
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	require.NoError(t, err)
	mk := func(fd int) net.Conn {
		f := os.NewFile(uintptr(fd), "sp")
		c, err := net.FileConn(f)
		require.NoError(t, err)
		_ = f.Close()
		return c
	}
	return mk(fds[0]), mk(fds[1])
}

// runPair runs the parent protocol against child, which plays the new process. child returning ends the "process".
func runPair(t *testing.T, src *fakeSource, child func(nc net.Conn)) (*Result, error) {
	return runPairConfig(t, ParentConfig{Timeout: 5 * time.Second}, src, child)
}

func runPairConfig(t *testing.T, cfg ParentConfig, src *fakeSource, child func(nc net.Conn)) (*Result, error) {
	pc, cc := socketpair(t)
	exited := make(chan struct{})
	go func() {
		defer close(exited)
		child(cc)
		_ = cc.Close()
	}()
	kill := func() {
		_ = cc.Close()
		<-exited
	}
	res, err := runParentProtocol(context.Background(), newConn(pc, cfg.Timeout), cfg, &HelloAck{}, src, kill, exited)
	if res != nil {
		res.exited = exited
	}
	return res, err
}

func TestProtocolHappyPath(t *testing.T) {
	src := &fakeSource{}
	sink := &fakeSink{}
	var childErr error
	childDone := make(chan struct{})
	res, err := runPair(t, src, func(nc net.Conn) {
		defer close(childDone)
		ch, err := openChildConn(nc, "child", 5*time.Second)
		if err != nil {
			childErr = err
			return
		}
		if childErr = ch.Receive(sink); childErr != nil {
			return
		}
		n, d, _ := sink.Install()
		childErr = ch.Committed(n, d)
		ch.WaitParent(5 * time.Second)
	})
	require.NoError(t, err)
	require.NotNil(t, res)
	res.Release()
	assert.Equal(t, uint64(3), res.Tunnels)
	assert.True(t, src.quiesced)
	assert.False(t, src.resumed)

	<-childDone
	require.NoError(t, childErr)
	assert.Equal(t, 3, sink.tunnels)
	assert.Equal(t, 1, sink.conntrack)
	require.NotNil(t, sink.final)
	assert.Equal(t, uint64(99), sink.final.Counters[0].TxCounter)
}

func TestProtocolChildAbortsBeforeQuiesce(t *testing.T) {
	src := &fakeSource{}
	_, err := runPair(t, src, func(nc net.Conn) {
		ch, err := openChildConn(nc, "child", 5*time.Second)
		if err != nil {
			return
		}
		_ = ch.Receive(&fakeSink{failAt: "tunnels"})
	})
	require.Error(t, err)
	assert.False(t, src.quiesced, "an abort during the snapshot must not stop traffic")
	assert.False(t, src.resumed)
}

func TestProtocolChildFailsFinalResumesWithKeys(t *testing.T) {
	src := &fakeSource{}
	_, err := runPair(t, src, func(nc net.Conn) {
		ch, err := openChildConn(nc, "child", 5*time.Second)
		if err != nil {
			return
		}
		_ = ch.Receive(&fakeSink{failAt: "final"})
	})
	require.Error(t, err)
	assert.True(t, src.quiesced)
	assert.True(t, src.resumed)
	assert.False(t, src.keysBurned, "the child never said Committing, the parent keeps its keys")
}

func TestProtocolChildDiesAfterCommitting(t *testing.T) {
	src := &fakeSource{}
	_, err := runPair(t, src, func(nc net.Conn) {
		ch, err := openChildConn(nc, "child", 5*time.Second)
		if err != nil {
			return
		}
		// Says Committing then dies before Committed
		_ = ch.Receive(&fakeSink{})
	})
	require.Error(t, err)
	assert.True(t, src.resumed)
	assert.True(t, src.keysBurned, "the child may have used the keys, the parent must not")
}

func TestProtocolVersionMismatch(t *testing.T) {
	src := &fakeSource{}
	_, err := runPair(t, src, func(nc net.Conn) {
		c := newConn(nc, time.Second)
		_ = c.write(&Frame{Msg: &Frame_Hello{Hello: &Hello{ProtocolVersion: ProtocolVersion + 1}}})
		_, _ = c.read()
	})
	require.Error(t, err)
	assert.False(t, src.quiesced)
}

func TestCheckBinary(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, os.Chmod(dir, 0755))
	bin := dir + "/nebula"
	require.NoError(t, os.WriteFile(bin, []byte("#!/bin/sh\n"), 0755))
	if err := CheckBinary(bin); err != nil {
		// The temp dir may live under a directory we don't control (a shared CI mount), nothing to assert then
		t.Skipf("temp dir is not trusted: %v", err)
	}

	require.NoError(t, os.Chmod(bin, 0777))
	assert.ErrorContains(t, CheckBinary(bin), "writable")

	require.NoError(t, os.Chmod(bin, 0755))
	require.NoError(t, os.Chmod(dir, 0777))
	assert.ErrorContains(t, CheckBinary(bin), "writable")
	require.NoError(t, os.Chmod(dir, 0755))

	assert.Error(t, CheckBinary("relative/nebula"))
}

// stallAfterFinal plays a child that takes the final state then hangs, optionally after saying Committing.
func stallAfterFinal(committing bool) func(nc net.Conn) {
	return func(nc net.Conn) {
		ch, err := openChildConn(nc, "child", 5*time.Second)
		if err != nil {
			return
		}
		for {
			f, err := ch.c.read()
			if err != nil {
				return
			}
			if f.GetSnapshotDone() != nil {
				break
			}
		}
		if ch.c.write(&Frame{Msg: &Frame_ReadyToCommit{ReadyToCommit: &ReadyToCommit{}}}) != nil {
			return
		}
		if f, err := ch.c.read(); err != nil || f.GetFinal() == nil {
			return
		}
		if committing && ch.c.write(&Frame{Msg: &Frame_Committing{Committing: &Committing{}}}) != nil {
			return
		}
		// Hang until the parent kills us
		ch.c.setDeadline(time.Time{})
		_, _ = io.Copy(io.Discard, nc)
	}
}

func TestProtocolCommitTimeoutBeforeCommitting(t *testing.T) {
	src := &fakeSource{}
	start := time.Now()
	_, err := runPairConfig(t, ParentConfig{Timeout: 10 * time.Second, CommitTimeout: 200 * time.Millisecond}, src, stallAfterFinal(false))
	require.Error(t, err)
	assert.Less(t, time.Since(start), 5*time.Second, "a stall with traffic stopped must be cut short by the commit timeout")
	assert.True(t, src.resumed)
	assert.False(t, src.keysBurned, "the child never said Committing, the parent keeps its keys")
}

func TestProtocolCommitTimeoutAfterCommitting(t *testing.T) {
	src := &fakeSource{}
	start := time.Now()
	_, err := runPairConfig(t, ParentConfig{Timeout: 10 * time.Second, CommitTimeout: 200 * time.Millisecond}, src, stallAfterFinal(true))
	require.Error(t, err)
	assert.Less(t, time.Since(start), 5*time.Second)
	assert.True(t, src.resumed)
	assert.True(t, src.keysBurned, "the child may have used the keys, the parent must not")
}

func TestResultChildAlive(t *testing.T) {
	src := &fakeSource{}
	childDone := make(chan struct{})
	res, err := runPair(t, src, func(nc net.Conn) {
		defer close(childDone)
		ch, err := openChildConn(nc, "child", 5*time.Second)
		if err != nil {
			return
		}
		sink := &fakeSink{}
		if ch.Receive(sink) != nil {
			return
		}
		n, d, _ := sink.Install()
		_ = ch.Committed(n, d)
		// Dies right after saying it is live, before the parent has exited
	})
	require.NoError(t, err)
	<-childDone
	require.Eventually(t, func() bool { return !res.ChildAlive() }, time.Second, 5*time.Millisecond,
		"a child that died after Committed must be reported so the parent exits with a failure")
	res.Release()
}
