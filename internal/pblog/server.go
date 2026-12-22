package pblog

import (
	"bufio"
	"encoding/binary"
	"io"
	"log"
	"net"
	"sync/atomic"
	"time"
)

// Serve accepts TCP connections from dnsdist. Each message is preceded
// by a 2-byte length (big endian), as the dnsdist RemoteLogger does.
// handle is called for every decoded message.
func Serve(ln net.Listener, handle func(Message)) error {
	for {
		c, err := ln.Accept()
		if err != nil {
			return err
		}
		go serveConn(c, handle)
	}
}

// conns: connections open from dnsdist (for the health check).
var conns atomic.Int32

// last: time (unix) of the last message received.
var last atomic.Int64

// LastMessage: when the last message from dnsdist arrived.
func LastMessage() time.Time {
	if v := last.Load(); v > 0 {
		return time.Unix(v, 0)
	}
	return time.Time{}
}

// Connections: how many dnsdist are sending statistics right now.
func Connections() int { return int(conns.Load()) }

func serveConn(c net.Conn, handle func(Message)) {
	conns.Add(1)
	defer conns.Add(-1)
	defer c.Close()
	log.Printf("protobuf: connected %s", c.RemoteAddr())
	r := bufio.NewReader(c)
	var hdr [2]byte
	buf := make([]byte, 65535)
	for {
		if _, err := io.ReadFull(r, hdr[:]); err != nil {
			if err != io.EOF {
				log.Printf("protobuf: %s: %v", c.RemoteAddr(), err)
			}
			return
		}
		n := int(binary.BigEndian.Uint16(hdr[:]))
		if _, err := io.ReadFull(r, buf[:n]); err != nil {
			log.Printf("protobuf: %s: %v", c.RemoteAddr(), err)
			return
		}
		last.Store(time.Now().Unix())
		m, err := Decode(buf[:n])
		if err != nil {
			log.Printf("protobuf: message dropped: %v", err)
			continue
		}
		handle(m)
	}
}
