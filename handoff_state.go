package nebula

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"time"

	"github.com/slackhq/nebula/cert"
	"github.com/slackhq/nebula/firewall"
	"github.com/slackhq/nebula/handoff"
	"github.com/slackhq/nebula/noiseutil"
)

// This file converts live session and conntrack state to and from the handoff wire format. Nothing here touches
// a socket, see handoff_linux.go for the orchestration.

var errNoSession = errors.New("hostinfo has no established session")

// freezeTx stops every further send under cs and returns the last counter handed out. Any NextMessageCounter
// after this fails, and sendInsideEncrypt's counters are refused by EncryptDanger, so the counter can never go
// past the returned value in this process again. The next process resumes at exactly final+1.
func (cs *ConnectionState) freezeTx() uint64 {
	final := cs.messageCounter.Swap(RejectAfterMessages)
	if final > RejectAfterMessages {
		// Already exhausted, the racing senders pushed it past the ceiling
		final = RejectAfterMessages
	}
	return final
}

// unfreezeTx undoes freezeTx, only when the next process provably never used the keys.
func (cs *ConnectionState) unfreezeTx(final uint64) {
	cs.messageCounter.Store(final)
}

// exportCounters reads the replay window and tx counter. Only authoritative once readers are stopped and tx is
// frozen, tx is the value freezeTx returned in that case.
func (cs *ConnectionState) exportCounters(localIndex uint32, tx uint64) *handoff.Counters {
	cs.decryptLock.Lock()
	defer cs.decryptLock.Unlock()
	return &handoff.Counters{
		LocalIndex: localIndex,
		TxCounter:  tx,
		RxCurrent:  cs.window.current,
		RxBits:     append([]uint64(nil), cs.window.bits...),
	}
}

// applyCounters sets the session to carry on exactly where the previous process stopped. The whole replay bitmap
// moves too, starting it empty would let anything in the last window be replayed at us.
func (cs *ConnectionState) applyCounters(c *handoff.Counters) error {
	if c == nil {
		return errors.New("missing counters")
	}
	if uint64(len(c.RxBits)) != ReplayWindow/bitsPerWord {
		return fmt.Errorf("replay window is %d words, want %d", len(c.RxBits), ReplayWindow/bitsPerWord)
	}
	if c.TxCounter >= RejectAfterMessages {
		return errors.New("tx counter is exhausted")
	}
	cs.decryptLock.Lock()
	cs.window.current = c.RxCurrent
	copy(cs.window.bits, c.RxBits)
	cs.decryptLock.Unlock()
	cs.messageCounter.Store(c.TxCounter)
	return nil
}

// exportTunnel copies everything a new process needs to carry on hi's session. Counters are a hint here, Final
// carries the real ones.
func exportTunnel(hi *HostInfo) (*handoff.Tunnel, error) {
	cs := hi.ConnectionState
	if cs == nil || cs.peerCert == nil || cs.myCert == nil || cs.cipherName == "" {
		return nil, errNoSession
	}

	peerPEM, err := cs.peerCert.Certificate.MarshalPEM()
	if err != nil {
		return nil, fmt.Errorf("failed to marshal peer certificate: %w", err)
	}
	myPEM, err := cs.myCert.MarshalPEM()
	if err != nil {
		return nil, fmt.Errorf("failed to marshal our certificate: %w", err)
	}

	t := &handoff.Tunnel{
		LocalIndex:        hi.localIndexId,
		RemoteIndex:       hi.remoteIndexId,
		Cipher:            cs.cipherName,
		EKey:              append([]byte(nil), cs.eKeyRaw[:]...),
		DKey:              append([]byte(nil), cs.dKeyRaw[:]...),
		MyCert:            myPEM,
		PeerCert:          peerPEM,
		Initiator:         cs.initiator,
		LastHandshakeTime: hi.lastHandshakeTime,
		Counters:          cs.exportCounters(hi.localIndexId, cs.messageCounter.Load()),
	}
	for _, a := range hi.vpnAddrs {
		b, _ := a.MarshalBinary()
		t.VpnAddrs = append(t.VpnAddrs, b)
	}
	if r := hi.GetRemote(); r.IsValid() {
		t.Remote, _ = r.MarshalBinary()
	}
	for _, a := range hi.relayState.CopyRelayIps() {
		b, _ := a.MarshalBinary()
		t.Relays = append(t.Relays, b)
	}
	for _, r := range hi.relayState.CopyAllRelayFor() {
		b, _ := r.PeerAddr.MarshalBinary()
		t.RelayFor = append(t.RelayFor, &handoff.Relay{
			Type:        int32(r.Type),
			State:       int32(r.State),
			LocalIndex:  r.LocalIndex,
			RemoteIndex: r.RemoteIndex,
			PeerAddr:    b,
		})
	}
	return t, nil
}

func unmarshalAddr(b []byte) (netip.Addr, error) {
	var a netip.Addr
	err := a.UnmarshalBinary(b)
	if err == nil && !a.IsValid() {
		err = errors.New("invalid address")
	}
	return a, err
}

// importTunnel rebuilds a session from the handoff without inserting it anywhere. The peer certificate is checked
// against our CA pool and blocklist exactly as a fresh handshake would, a peer the new config no longer trusts is
// refused here.
func (f *Interface) importTunnel(t *handoff.Tunnel, caPool *cert.CAPool, now time.Time) (*HostInfo, error) {
	cf, err := noiseutil.CipherFuncByName(t.Cipher)
	if err != nil {
		return nil, err
	}
	if len(t.EKey) != 32 || len(t.DKey) != 32 {
		return nil, errors.New("session keys are not 32 bytes")
	}
	if len(t.VpnAddrs) == 0 {
		return nil, errors.New("tunnel has no vpn addresses")
	}

	peer, _, err := cert.UnmarshalCertificateFromPEM(t.PeerCert)
	if err != nil {
		return nil, fmt.Errorf("peer certificate did not parse: %w", err)
	}
	cached, err := caPool.VerifyCertificate(now, peer)
	if err != nil {
		return nil, fmt.Errorf("peer certificate is not valid under the current config: %w", err)
	}
	my, _, err := cert.UnmarshalCertificateFromPEM(t.MyCert)
	if err != nil {
		return nil, fmt.Errorf("our certificate did not parse: %w", err)
	}

	var ek, dk [32]byte
	copy(ek[:], t.EKey)
	copy(dk[:], t.DKey)
	cs := &ConnectionState{
		myCert:     my,
		peerCert:   cached,
		initiator:  t.Initiator,
		cipherName: cf.CipherName(),
		eKeyRaw:    ek,
		dKeyRaw:    dk,
		eKey:       noiseutil.NewCipherStateFromKey(cf, ek),
		dKey:       noiseutil.NewCipherStateFromKey(cf, dk),
		window:     NewBits(ReplayWindow),
		epoch:      sessionEpoch.Add(1),
	}
	clear(ek[:])
	clear(dk[:])
	if err := cs.applyCounters(t.Counters); err != nil {
		return nil, err
	}

	hi := &HostInfo{
		ConnectionState:   cs,
		localIndexId:      t.LocalIndex,
		remoteIndexId:     t.RemoteIndex,
		lastHandshakeTime: t.LastHandshakeTime,
		relayState: RelayState{
			relayForByAddr: map[netip.Addr]*Relay{},
			relayForByIdx:  map[uint32]*Relay{},
		},
	}
	for _, b := range t.VpnAddrs {
		a, err := unmarshalAddr(b)
		if err != nil {
			return nil, fmt.Errorf("bad vpn address: %w", err)
		}
		hi.vpnAddrs = append(hi.vpnAddrs, a)
	}
	for _, b := range t.Relays {
		a, err := unmarshalAddr(b)
		if err != nil {
			return nil, fmt.Errorf("bad relay address: %w", err)
		}
		hi.relayState.relays = append(hi.relayState.relays, a)
	}
	for _, r := range t.RelayFor {
		a, err := unmarshalAddr(r.PeerAddr)
		if err != nil {
			return nil, fmt.Errorf("bad relay peer address: %w", err)
		}
		rel := &Relay{Type: int(r.Type), State: int(r.State), LocalIndex: r.LocalIndex, RemoteIndex: r.RemoteIndex, PeerAddr: a}
		hi.relayState.relayForByAddr[a] = rel
		hi.relayState.relayForByIdx[r.LocalIndex] = rel
	}

	hi.remotes = f.lightHouse.QueryCache(hi.vpnAddrs)
	if len(t.Remote) > 0 {
		var r netip.AddrPort
		if err := r.UnmarshalBinary(t.Remote); err == nil && r.IsValid() {
			hi.SetRemote(r)
		}
	}
	hi.buildNetworks(f.myVpnNetworksTable, cached.Certificate)
	return hi, nil
}

// conntrackRecordLen is the packed size of one conntrack entry on the wire:
// local addr (16) remote addr (16) local port (2) remote port (2) protocol (1) flags (1) remaining ms (8)
const conntrackRecordLen = 46

const (
	ctFlagFragment = 1 << iota
	ctFlagIncoming
	ctFlagV4
)

// appendConntrackRecord encodes one entry. Expiry travels as time remaining, monotonic clocks don't cross processes.
func appendConntrackRecord(b []byte, fp firewall.Packet, c *conn, now time.Time) []byte {
	var rec [conntrackRecordLen]byte
	la := fp.LocalAddr.As16()
	ra := fp.RemoteAddr.As16()
	copy(rec[0:16], la[:])
	copy(rec[16:32], ra[:])
	binary.BigEndian.PutUint16(rec[32:34], fp.LocalPort)
	binary.BigEndian.PutUint16(rec[34:36], fp.RemotePort)
	rec[36] = fp.Protocol
	var flags byte
	if fp.Fragment {
		flags |= ctFlagFragment
	}
	if c.incoming {
		flags |= ctFlagIncoming
	}
	if fp.LocalAddr.Is4() {
		flags |= ctFlagV4
	}
	rec[37] = flags
	binary.BigEndian.PutUint64(rec[38:46], uint64(max(c.Expires.Sub(now).Milliseconds(), 0)))
	return append(b, rec[:]...)
}

// importConntrackRecords installs packed entries. They are marked with a rules version that never matches the
// current one, so inConns re-checks each against our ruleset on first use before trusting it.
func (f *Firewall) importConntrackRecords(b []byte, now time.Time) (int, error) {
	if len(b)%conntrackRecordLen != 0 {
		return 0, fmt.Errorf("conntrack records are %d bytes, not a multiple of %d", len(b), conntrackRecordLen)
	}
	ct := f.Conntrack
	ct.Lock()
	defer ct.Unlock()
	ct.TimerWheel.Advance(now)

	n := 0
	for off := 0; off < len(b); off += conntrackRecordLen {
		rec := b[off : off+conntrackRecordLen]
		flags := rec[37]
		la := netip.AddrFrom16([16]byte(rec[0:16]))
		ra := netip.AddrFrom16([16]byte(rec[16:32]))
		if flags&ctFlagV4 != 0 {
			la = la.Unmap()
			ra = ra.Unmap()
		}
		fp := firewall.Packet{
			LocalAddr:  la,
			RemoteAddr: ra,
			LocalPort:  binary.BigEndian.Uint16(rec[32:34]),
			RemotePort: binary.BigEndian.Uint16(rec[34:36]),
			Protocol:   rec[36],
			Fragment:   flags&ctFlagFragment != 0,
		}
		remaining := time.Duration(binary.BigEndian.Uint64(rec[38:46])) * time.Millisecond
		if remaining <= 0 {
			continue
		}

		if _, ok := ct.Conns[fp]; !ok {
			ct.TimerWheel.Add(fp, remaining)
		}
		ct.Conns[fp] = &conn{
			Expires:      now.Add(remaining),
			incoming:     flags&ctFlagIncoming != 0,
			rulesVersion: f.rulesVersion - 1,
		}
		n++
	}
	return n, nil
}
