package nebula

import (
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gaissmai/bart"
	"github.com/rcrowley/go-metrics"
	"github.com/slackhq/nebula/cert"
	"github.com/slackhq/nebula/firewall"
	"github.com/slackhq/nebula/handoff"
	"github.com/slackhq/nebula/header"
	"github.com/slackhq/nebula/iputil"
	"github.com/slackhq/nebula/test"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// handoffTestPeers is a live session between a (the side being handed off) and b (the remote peer).
type handoffTestPeers struct {
	a, b   *ConnectionState
	hiA    *HostInfo
	caPool *cert.CAPool
	f      *Interface
}

func newHandoffTestInterface() *Interface {
	l := test.NewLogger()
	table := new(bart.Lite)
	table.Insert(netip.MustParsePrefix("10.0.0.0/24"))
	return &Interface{
		l:                  l,
		lightHouse:         newTestLighthouse(),
		myVpnNetworksTable: table,
		hostMap:            newHostMap(l),
	}
}

func newHandoffTestPeers(t *testing.T) *handoffTestPeers {
	initR, respR, caPool := runTestHandshakeWithPool(t)
	a, err := newConnectionStateFromResult(initR)
	require.NoError(t, err)
	b, err := newConnectionStateFromResult(respR)
	require.NoError(t, err)

	hiA := &HostInfo{
		ConnectionState: a,
		localIndexId:    initR.LocalIndex,
		remoteIndexId:   initR.RemoteIndex,
		vpnAddrs:        []netip.Addr{netip.MustParseAddr("10.0.0.2")},
		relayState: RelayState{
			relays:         []netip.Addr{netip.MustParseAddr("10.0.0.9")},
			relayForByAddr: map[netip.Addr]*Relay{},
			relayForByIdx:  map[uint32]*Relay{},
		},
	}
	rel := &Relay{Type: ForwardingType, State: Established, LocalIndex: 77, RemoteIndex: 88, PeerAddr: netip.MustParseAddr("10.0.0.3")}
	hiA.relayState.relayForByAddr[rel.PeerAddr] = rel
	hiA.relayState.relayForByIdx[rel.LocalIndex] = rel
	remote := netip.MustParseAddrPort("192.0.2.1:4242")
	hiA.remote.Store(&remote)

	return &handoffTestPeers{a: a, b: b, hiA: hiA, caPool: caPool, f: newHandoffTestInterface()}
}

// send encrypts one message from cs and returns the wire packet.
func handoffTestSend(t *testing.T, cs *ConnectionState, payload string) ([]byte, uint64) {
	t.Helper()
	c, ok := cs.NextMessageCounter()
	require.True(t, ok)
	out := header.Encode(make([]byte, header.Len), header.Version, header.Message, 0, 1, c)
	out, err := cs.eKey.EncryptDanger(out, out, []byte(payload), c, make([]byte, 12))
	require.NoError(t, err)
	return out, c
}

func handoffTestRecv(t *testing.T, cs *ConnectionState, pkt []byte) (string, error) {
	t.Helper()
	h := &header.H{}
	require.NoError(t, h.Parse(pkt))
	out, err := cs.Decrypt(test.NewLogger(), h.MessageCounter, append([]byte(nil), pkt...), make([]byte, 12))
	return string(out), err
}

func TestHandoff_SessionContinuesWithoutGap(t *testing.T) {
	p := newHandoffTestPeers(t)

	for range 5 {
		pkt, _ := handoffTestSend(t, p.a, "before")
		got, err := handoffTestRecv(t, p.b, pkt)
		require.NoError(t, err)
		assert.Equal(t, "before", got)
	}

	tun, err := exportTunnel(p.hiA)
	require.NoError(t, err)

	// The parent stops, nothing it does from here can reuse a nonce
	final := p.a.freezeTx()
	_, ok := p.a.NextMessageCounter()
	assert.False(t, ok, "a frozen session must refuse to send")
	tun.Counters = p.a.exportCounters(p.hiA.localIndexId, final)

	hi, err := p.f.importTunnel(tun, p.caPool, time.Now())
	require.NoError(t, err)
	a2 := hi.ConnectionState

	lost := metrics.GetOrRegisterCounter("network.packets.lost", nil).Count()
	pkt, c := handoffTestSend(t, a2, "after")
	assert.Equal(t, final+1, c, "the new process carries on at exactly the next counter")
	got, err := handoffTestRecv(t, p.b, pkt)
	require.NoError(t, err)
	assert.Equal(t, "after", got)
	assert.Equal(t, lost, metrics.GetOrRegisterCounter("network.packets.lost", nil).Count(), "the peer must not see a gap")

	// The other direction works too
	pkt, _ = handoffTestSend(t, p.b, "reply")
	got, err = handoffTestRecv(t, a2, pkt)
	require.NoError(t, err)
	assert.Equal(t, "reply", got)

	assert.Equal(t, p.hiA.localIndexId, hi.localIndexId)
	assert.Equal(t, p.hiA.remoteIndexId, hi.remoteIndexId)
	assert.Equal(t, p.hiA.vpnAddrs, hi.vpnAddrs)
	assert.Equal(t, p.hiA.GetRemote(), hi.GetRemote())
	assert.Equal(t, p.hiA.relayState.CopyRelayIps(), hi.relayState.CopyRelayIps())
	r, ok := hi.relayState.QueryRelayForByIdx(77)
	require.True(t, ok)
	assert.Equal(t, uint32(88), r.RemoteIndex)
	assert.Equal(t, p.a.peerCert.Fingerprint, a2.peerCert.Fingerprint)
}

func TestHandoff_ReplayWindowMoves(t *testing.T) {
	p := newHandoffTestPeers(t)

	var pkts [][]byte
	for range 10 {
		pkt, _ := handoffTestSend(t, p.a, "x")
		_, err := handoffTestRecv(t, p.b, pkt)
		require.NoError(t, err)
		pkts = append(pkts, pkt)
	}
	// Leave one hole that is still allowed to arrive late
	late, _ := handoffTestSend(t, p.a, "late")
	pkt, _ := handoffTestSend(t, p.a, "x")
	_, err := handoffTestRecv(t, p.b, pkt)
	require.NoError(t, err)

	cs := &ConnectionState{window: NewBits(ReplayWindow)}
	require.NoError(t, cs.applyCounters(p.b.exportCounters(1, 0)))
	cs.dKey = p.b.dKey

	for _, old := range pkts {
		_, err := handoffTestRecv(t, cs, old)
		assert.ErrorIs(t, err, ErrAlreadySeen, "anything the old process accepted must stay a replay")
	}
	got, err := handoffTestRecv(t, cs, late)
	require.NoError(t, err)
	assert.Equal(t, "late", got)
}

func TestHandoff_FreezeTxRace(t *testing.T) {
	cs := &ConnectionState{}
	var used sync.Map
	var count atomic.Uint64
	var wg sync.WaitGroup
	start := make(chan struct{})
	for range 8 {
		wg.Go(func() {
			<-start
			for {
				c, ok := cs.NextMessageCounter()
				if !ok {
					return
				}
				_, dup := used.LoadOrStore(c, struct{}{})
				assert.False(t, dup)
				count.Add(1)
			}
		})
	}
	close(start)
	time.Sleep(5 * time.Millisecond)
	final := cs.freezeTx()
	wg.Wait()

	assert.Equal(t, final, count.Load(), "every counter up to final was handed out and nothing past it")
	used.Range(func(k, _ any) bool {
		assert.LessOrEqual(t, k.(uint64), final)
		return true
	})

	cs.unfreezeTx(final)
	c, ok := cs.NextMessageCounter()
	assert.True(t, ok)
	assert.Equal(t, final+1, c)
}

func TestHandoff_ImportRefusesBlocklistedPeer(t *testing.T) {
	p := newHandoffTestPeers(t)
	tun, err := exportTunnel(p.hiA)
	require.NoError(t, err)

	p.caPool.BlocklistFingerprint(p.a.peerCert.Fingerprint)
	_, err = p.f.importTunnel(tun, p.caPool, time.Now())
	assert.ErrorIs(t, err, cert.ErrBlockListed)
}

func TestHandoff_ImportRejectsBadInput(t *testing.T) {
	p := newHandoffTestPeers(t)
	good := func() *handoff.Tunnel {
		tun, err := exportTunnel(p.hiA)
		require.NoError(t, err)
		return tun
	}

	tun := good()
	tun.EKey = tun.EKey[:16]
	_, err := p.f.importTunnel(tun, p.caPool, time.Now())
	assert.Error(t, err)

	tun = good()
	tun.Cipher = "rot13"
	_, err = p.f.importTunnel(tun, p.caPool, time.Now())
	assert.Error(t, err)

	tun = good()
	tun.Counters.RxBits = tun.Counters.RxBits[:3]
	_, err = p.f.importTunnel(tun, p.caPool, time.Now())
	assert.Error(t, err)

	tun = good()
	tun.Counters.TxCounter = RejectAfterMessages
	_, err = p.f.importTunnel(tun, p.caPool, time.Now())
	assert.Error(t, err)

	tun = good()
	tun.VpnAddrs = nil
	_, err = p.f.importTunnel(tun, p.caPool, time.Now())
	assert.Error(t, err)
}

func TestHandoff_ConntrackRoundTrip(t *testing.T) {
	l := test.NewLogger()
	c := &dummyCert{}
	src := NewFirewall(l, time.Minute, time.Minute, time.Minute, c)
	dst := NewFirewall(l, time.Minute, time.Minute, time.Minute, c)

	packets := []struct {
		fp       firewall.Packet
		incoming bool
	}{
		{firewall.Packet{LocalAddr: netip.MustParseAddr("10.0.0.1"), RemoteAddr: netip.MustParseAddr("10.0.0.2"), LocalPort: 22, RemotePort: 50000, Protocol: iputil.IPProtocolTCP}, true},
		{firewall.Packet{LocalAddr: netip.MustParseAddr("10.0.0.1"), RemoteAddr: netip.MustParseAddr("10.0.0.3"), LocalPort: 40000, RemotePort: 53, Protocol: iputil.IPProtocolUDP}, false},
		{firewall.Packet{LocalAddr: netip.MustParseAddr("fd00::1"), RemoteAddr: netip.MustParseAddr("fd00::2"), LocalPort: 0, RemotePort: 7, Protocol: iputil.IPProtocolICMPv6, Fragment: true}, true},
	}
	for _, p := range packets {
		src.addConn(p.fp, p.incoming)
	}

	now := time.Now()
	var buf []byte
	src.Conntrack.Lock()
	for k, v := range src.Conntrack.Conns {
		buf = appendConntrackRecord(buf, k, v, now)
	}
	src.Conntrack.Unlock()
	assert.Len(t, buf, len(packets)*conntrackRecordLen)

	n, err := dst.importConntrackRecords(buf, now)
	require.NoError(t, err)
	assert.Equal(t, len(packets), n)

	for _, p := range packets {
		got, ok := dst.Conntrack.Conns[p.fp]
		require.True(t, ok, "%v", p.fp)
		assert.Equal(t, p.incoming, got.incoming)
		assert.NotEqual(t, dst.rulesVersion, got.rulesVersion, "imported flows must be rechecked against our rules")
		assert.WithinDuration(t, src.Conntrack.Conns[p.fp].Expires, got.Expires, 5*time.Millisecond)
	}

	_, err = dst.importConntrackRecords(buf[:10], now)
	assert.Error(t, err)
}
