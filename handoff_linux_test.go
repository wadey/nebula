//go:build linux && !android && !e2e_testing

package nebula

import (
	"net/netip"
	"testing"
	"time"

	"github.com/slackhq/nebula/firewall"
	"github.com/slackhq/nebula/handoff"
	"github.com/slackhq/nebula/iputil"
	"github.com/slackhq/nebula/test"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// handoffTestNode is an Interface wired just enough to be a handoff Source or Sink.
func handoffTestNode(t *testing.T, p *handoffTestPeers) *Interface {
	f := newHandoffTestInterface()
	f.pki = &PKI{}
	f.pki.caPool.Store(p.caPool)
	f.firewall = NewFirewall(test.NewLogger(), time.Minute, time.Minute, time.Minute, &dummyCert{})
	f.connectionManager = &connectionManager{trafficTimer: NewLockingTimerWheel[uint32](time.Second, time.Minute)}
	return f
}

// newSecondSession makes another session under its own CA, which it trusts in p's pool.
func newSecondSession(t *testing.T, p *handoffTestPeers, vpnAddr netip.Addr) *HostInfo {
	initR, _, pool := runTestHandshakeWithPool(t)
	for _, ca := range pool.CAs {
		require.NoError(t, p.caPool.AddCA(ca.Certificate))
	}
	cs, err := newConnectionStateFromResult(initR)
	require.NoError(t, err)
	return &HostInfo{
		ConnectionState: cs,
		localIndexId:    initR.LocalIndex + 5000,
		remoteIndexId:   initR.RemoteIndex + 5000,
		vpnAddrs:        []netip.Addr{vpnAddr},
		relayState:      RelayState{relayForByAddr: map[netip.Addr]*Relay{}, relayForByIdx: map[uint32]*Relay{}},
	}
}

func TestHandoff_SourceToSink(t *testing.T) {
	p := newHandoffTestPeers(t)
	parent := handoffTestNode(t, p)
	vpnAddr := p.hiA.vpnAddrs[0]

	// hiA is primary, an older session to the same address sits behind it
	older := newSecondSession(t, p, vpnAddr)
	parent.hostMap.Lock()
	parent.hostMap.unlockedAddHostInfo(older, parent)
	parent.hostMap.unlockedAddHostInfo(p.hiA, parent)
	parent.hostMap.Relays[77] = p.hiA
	parent.hostMap.Unlock()

	flowBefore := firewall.Packet{LocalAddr: netip.MustParseAddr("10.0.0.1"), RemoteAddr: vpnAddr, LocalPort: 22, RemotePort: 50000, Protocol: iputil.IPProtocolTCP}
	flowAfter := firewall.Packet{LocalAddr: netip.MustParseAddr("10.0.0.1"), RemoteAddr: vpnAddr, LocalPort: 22, RemotePort: 50001, Protocol: iputil.IPProtocolTCP}
	parent.firewall.addConn(flowBefore, true)

	src := &handoffSource{f: parent, l: parent.l, sent: map[uint32]*HostInfo{}}
	child := handoffTestNode(t, p)
	sink := newHandoffSink(child)

	n, err := src.SnapshotTunnels(func(ts *handoff.Tunnels) error {
		// Round trip through the wire format like the real thing
		b, err := ts.Marshal()
		require.NoError(t, err)
		var got handoff.Tunnels
		require.NoError(t, got.Unmarshal(b))
		return sink.StageTunnels(&got)
	})
	require.NoError(t, err)
	assert.Equal(t, uint64(2), n)
	for _, ts := range []*HostInfo{p.hiA, older} {
		assert.Equal(t, ts, src.sent[ts.localIndexId])
	}

	_, err = src.SnapshotConntrack(func(c *handoff.Conntrack) error {
		return sink.StageConntrack(c)
	})
	require.NoError(t, err)

	// Traffic keeps flowing during the snapshot: a new tunnel, a deleted one, a new flow and more sends
	added := newSecondSession(t, p, netip.MustParseAddr("10.0.0.5"))
	added.localIndexId, added.remoteIndexId = 31337, 41337
	parent.hostMap.Lock()
	parent.hostMap.unlockedAddHostInfo(added, parent)
	parent.hostMap.unlockedDeleteHostInfo(older)
	parent.hostMap.Unlock()
	parent.firewall.addConn(flowAfter, false)
	for range 3 {
		_, _ = handoffTestSend(t, p.a, "during")
	}

	final, err := src.Final()
	require.NoError(t, err)
	wantTx := p.a.messageCounter.Load()
	assert.Equal(t, RejectAfterMessages, wantTx, "Final freezes every session")

	b, err := final.Marshal()
	require.NoError(t, err)
	var gotFinal handoff.Final
	require.NoError(t, gotFinal.Unmarshal(b))
	require.NoError(t, sink.StageFinal(&gotFinal))

	tunnels, dropped, err := sink.Install()
	require.NoError(t, err)
	assert.Equal(t, uint64(2), tunnels, "the deleted tunnel is gone, the added one is there")
	assert.Equal(t, uint64(0), dropped)

	hm := child.hostMap
	gotA := hm.Indexes[p.hiA.localIndexId]
	require.NotNil(t, gotA)
	assert.Nil(t, hm.Indexes[older.localIndexId])
	require.NotNil(t, hm.Indexes[added.localIndexId])
	assert.Equal(t, gotA, hm.Hosts[vpnAddr], "primary is preserved")
	assert.Equal(t, gotA, hm.RemoteIndexes[p.hiA.remoteIndexId])
	assert.Equal(t, gotA, hm.Relays[77])

	// The child picks up exactly where the frozen parent stopped
	var parentFinal uint64
	for _, c := range final.Counters {
		if c.LocalIndex == p.hiA.localIndexId {
			parentFinal = c.TxCounter
		}
	}
	require.NotZero(t, parentFinal)
	pkt, c := handoffTestSend(t, gotA.ConnectionState, "child")
	assert.Equal(t, parentFinal+1, c)
	msg, err := handoffTestRecv(t, p.b, pkt)
	require.NoError(t, err)
	assert.Equal(t, "child", msg)

	ct := child.firewall.Conntrack
	assert.Contains(t, ct.Conns, flowBefore)
	assert.Contains(t, ct.Conns, flowAfter, "flows added during the snapshot come with Final")
	assert.Nil(t, parent.firewall.Conntrack.dirty, "dirty tracking stops with Final")
}

func TestHandoff_ResumeAfterBurnedKeysDropsTunnels(t *testing.T) {
	p := newHandoffTestPeers(t)
	parent := handoffTestNode(t, p)
	parent.hostMap.Lock()
	parent.hostMap.unlockedAddHostInfo(p.hiA, parent)
	parent.hostMap.Unlock()

	src := &handoffSource{f: parent, l: parent.l, sent: map[uint32]*HostInfo{}}
	_, err := src.Final()
	require.NoError(t, err)

	// Pretend Quiesce ran, the readers themselves can't be restarted on this fake interface
	src.quiesced = true
	parent.connectionManager.pauseLock.Lock()
	src.Resume(true)

	assert.Empty(t, parent.hostMap.Indexes, "a session the child may have used must never send here again")
	_, ok := p.a.NextMessageCounter()
	assert.False(t, ok)
}

func TestHandoff_ResumeUnfreezes(t *testing.T) {
	p := newHandoffTestPeers(t)
	parent := handoffTestNode(t, p)
	parent.hostMap.Lock()
	parent.hostMap.unlockedAddHostInfo(p.hiA, parent)
	parent.hostMap.Unlock()
	before := p.a.messageCounter.Load()

	src := &handoffSource{f: parent, l: parent.l, sent: map[uint32]*HostInfo{}}
	_, err := src.Final()
	require.NoError(t, err)
	src.quiesced = true
	parent.connectionManager.pauseLock.Lock()
	src.Resume(false)

	assert.Contains(t, parent.hostMap.Indexes, p.hiA.localIndexId)
	c, ok := p.a.NextMessageCounter()
	assert.True(t, ok)
	assert.Equal(t, before+1, c)
}
