// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0

package sensors

import (
	"encoding/binary"
	"io"
	"net"
	"time"
)

// smbTransport abstracts message framing: classic NetBIOS-framed sessions
// (port 139 style, and clients like impacket that always wrap) versus raw
// SMB streams (port 445 style — samba's smbclient sends SMB directly on
// non-139 ports).
type smbTransport struct {
	conn net.Conn
	raw  bool
}

func newSMBTransport(conn net.Conn) *smbTransport {
	return &smbTransport{conn: conn}
}

// readHead reads the first 4 bytes and decides the framing mode.
// Returns the first complete message.
func (t *smbTransport) readHead() ([]byte, error) {
	t.conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	head := make([]byte, 4)
	if _, err := io.ReadFull(t.conn, head); err != nil {
		return nil, err
	}
	switch {
	case head[0] == 0x00:
		// NetBIOS session message: 3-byte big-endian length follows.
		length := int(head[1])<<16 | int(head[2])<<8 | int(head[3])
		if length <= 0 || length > smbMaxFrame {
			return nil, errBadFrame
		}
		buf := make([]byte, length)
		if _, err := io.ReadFull(t.conn, buf); err != nil {
			return nil, err
		}
		return buf, nil
	case head[0] == 0xff || head[0] == 0xfe:
		// Raw SMB stream (445-style): no framing; accumulate until silence.
		t.raw = true
		return t.rawReadMessage(append([]byte{}, head...))
	default:
		return nil, errBadFrame
	}
}

// readMsg reads the next message using the detected framing, waiting at
// most idle for it to begin. Both framings are bounded the same way.
func (t *smbTransport) readMsg(idle time.Duration) ([]byte, error) {
	_ = t.conn.SetReadDeadline(time.Now().Add(idle))
	if t.raw {
		return t.rawReadMessage(nil)
	}
	head := make([]byte, 4)
	if _, err := io.ReadFull(t.conn, head); err != nil {
		return nil, err
	}
	length := int(head[1])<<16 | int(head[2])<<8 | int(head[3])
	if length <= 0 || length > smbMaxFrame {
		return nil, errBadFrame
	}
	buf := make([]byte, length)
	if _, err := io.ReadFull(t.conn, buf); err != nil {
		return nil, err
	}
	return buf, nil
}

// rawReadMessage accumulates bytes until a short silence or EOF, then
// truncates to the first complete SMB message in the buffer. Without a
// prefix it first waits, under the deadline readMsg set, for the message
// to begin: the silence that ends a message is not the idle time between
// two.
func (t *smbTransport) rawReadMessage(prefix []byte) ([]byte, error) {
	buf := prefix
	chunk := make([]byte, 4096)
	if len(buf) == 0 {
		n, err := t.conn.Read(chunk)
		if n == 0 && err != nil {
			return nil, err
		}
		buf = append(buf, chunk[:n]...)
	}
	t.conn.SetReadDeadline(time.Now().Add(150 * time.Millisecond))
	for len(buf) < smbMaxFrame {
		n, err := t.conn.Read(chunk)
		buf = append(buf, chunk[:n]...)
		if err != nil {
			break // timeout/EOF: work with what we have
		}
	}
	if len(buf) < 4 {
		return nil, errBadFrame
	}
	return truncateToFirstMessage(buf)
}

// smbFrameRoom is the room a frame built for writeFrame keeps before its
// message: the NetBIOS session header's, used when the framing has one.
const smbFrameRoom = 4

// writeFrame writes the message frame holds after smbFrameRoom bytes
// using the detected framing, with no copy of it.
func (t *smbTransport) writeFrame(frame []byte) error {
	t.conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
	if t.raw {
		_, err := t.conn.Write(frame[smbFrameRoom:])
		return err
	}
	n := len(frame) - smbFrameRoom
	frame[0], frame[1], frame[2], frame[3] = 0x00, byte(n>>16), byte(n>>8), byte(n)
	_, err := t.conn.Write(frame)
	return err
}

// writeMsg writes a message using the detected framing.
func (t *smbTransport) writeMsg(msg []byte) error {
	t.conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
	if t.raw {
		_, err := t.conn.Write(msg)
		return err
	}
	totalLen := len(msg)
	hdr := []byte{0x00, byte(totalLen >> 16), byte(totalLen >> 8), byte(totalLen)}
	_, err := t.conn.Write(append(hdr, msg...))
	return err
}

// truncateToFirstMessage computes the exact length of the first SMB message:
// SMB1: 32 + WordCount*2 + 2 + ByteCount; SMB2: per-command structure rules.
func truncateToFirstMessage(buf []byte) ([]byte, error) {
	if len(buf) < 36 {
		return buf, nil
	}
	switch {
	case buf[0] == 0xff && buf[1] == 'S' && buf[2] == 'M' && buf[3] == 'B':
		wc := int(buf[32])
		if len(buf) < 35+wc*2 {
			return buf, nil
		}
		bc := int(binary.LittleEndian.Uint16(buf[33+wc*2 : 35+wc*2]))
		end := 35 + wc*2 + bc
		if end > len(buf) {
			end = len(buf)
		}
		return buf[:end], nil
	default: // SMB2
		if len(buf) < 68 {
			return buf, nil
		}
		cmd := binary.LittleEndian.Uint16(buf[12:14])
		// The command's own StructureSize follows the 64-byte header.
		structSize := int(binary.LittleEndian.Uint16(buf[64:66]))
		switch {
		case cmd == 0 && structSize == 36: // NEGOTIATE
			dialectCount := int(binary.LittleEndian.Uint16(buf[66:68]))
			end := 64 + 36 + 2*dialectCount
			if end > len(buf) {
				end = len(buf)
			}
			return buf[:end], nil
		case cmd == 1: // SESSION_SETUP: the security buffer ends the message
			blob, ok := smb2SecurityBuffer(buf)
			if !ok {
				return buf, nil
			}
			end := int(binary.LittleEndian.Uint16(buf[smb2SecBufOffsetAt:])) + len(blob)
			return buf[:end], nil
		default:
			return buf, nil
		}
	}
}

var errBadFrame = conErr("bad SMB frame")

type conErr string

func (e conErr) Error() string { return string(e) }
