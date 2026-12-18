package handoff

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"time"
)

// ProtocolVersion is bumped on any incompatible change to the frames or their meaning.
// Both sides refuse a peer that speaks a different version, the parent then keeps running.
const ProtocolVersion = 1

// maxFrameLen bounds a single frame, a peer announcing more is broken or hostile.
const maxFrameLen = 64 << 20

var ErrAborted = errors.New("handoff aborted by peer")

// conn frames protobuf messages over the inherited stream socket: a 4 byte big endian length, then the Frame.
type conn struct {
	c       net.Conn
	timeout time.Duration
	hdr     [4]byte
	buf     []byte
}

func newConn(c net.Conn, timeout time.Duration) *conn {
	return &conn{c: c, timeout: timeout}
}

func (c *conn) setDeadline(d time.Time) {
	_ = c.c.SetDeadline(d)
}

func (c *conn) write(f *Frame) error {
	n := f.Size()
	if n > maxFrameLen {
		return fmt.Errorf("handoff frame too large: %d", n)
	}
	if cap(c.buf) < 4+n {
		c.buf = make([]byte, 4+n)
	}
	b := c.buf[:4+n]
	binary.BigEndian.PutUint32(b, uint32(n))
	if _, err := f.MarshalToSizedBuffer(b[4:]); err != nil {
		return err
	}
	_, err := c.c.Write(b)
	// Frames carry session keys, don't leave them sitting in a reused buffer
	clear(b)
	return err
}

func (c *conn) read() (*Frame, error) {
	if _, err := io.ReadFull(c.c, c.hdr[:]); err != nil {
		return nil, err
	}
	n := binary.BigEndian.Uint32(c.hdr[:])
	if n > maxFrameLen {
		return nil, fmt.Errorf("handoff frame too large: %d", n)
	}
	if uint32(cap(c.buf)) < n {
		c.buf = make([]byte, n)
	}
	b := c.buf[:n]
	if _, err := io.ReadFull(c.c, b); err != nil {
		return nil, err
	}
	f := &Frame{}
	err := f.Unmarshal(b)
	clear(b)
	if err != nil {
		return nil, fmt.Errorf("handoff frame did not decode: %w", err)
	}
	if a := f.GetAbort(); a != nil {
		return nil, fmt.Errorf("%w: %s", ErrAborted, a.Reason)
	}
	return f, nil
}

func (c *conn) abort(reason string) {
	c.setDeadline(time.Now().Add(time.Second))
	_ = c.write(&Frame{Msg: &Frame_Abort{Abort: &Abort{Reason: reason}}})
}

func (c *conn) Close() error {
	return c.c.Close()
}
