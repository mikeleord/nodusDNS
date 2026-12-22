package forwarder

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io/fs"
	"log"
	"net"
	"os"
	"reflect"
	"sync"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// FileName: the list of enabled DoQ forwarders, in <data_dir>/recursor/.
// It exists only if there is at least one: nodusdns-forwarder.path starts the service
// when it appears, and the service stops by itself when it disappears.
const FileName = "forwarder.json"

// BasePort and MaxServers: the local ports, one per forwarder.
const (
	BasePort   = 5310
	MaxServers = 20
)

const maxPending = 1000 // questions in progress per forwarder

// Run reads the file, opens the ports and follows the changes until the
// file disappears or the context ends.
func Run(ctx context.Context, file string) error { return run(ctx, file, nil, time.Second) }

func run(ctx context.Context, file string, roots *x509.CertPool, every time.Duration) error {
	active := map[string]*listener{}
	defer func() {
		for _, l := range active {
			l.stop()
		}
	}()
	var last os.FileInfo
	for {
		st, err := os.Stat(file)
		if errors.Is(err, fs.ErrNotExist) {
			log.Print("forwarder: no DoQ forwarder enabled, stopping")
			return nil
		}
		// files are replaced with rename: the inode changes too
		if err == nil && (last == nil || !os.SameFile(st, last) || !st.ModTime().Equal(last.ModTime())) {
			if err := apply(active, file, roots); err != nil {
				log.Printf("forwarder: %v", err)
			} else {
				last = st
			}
		}
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(every):
		}
	}
}

func apply(active map[string]*listener, file string, roots *x509.CertPool) error {
	b, err := os.ReadFile(file)
	if err != nil {
		return err
	}
	var list []Server
	if err := json.Unmarshal(b, &list); err != nil {
		return err
	}
	want := map[string]Server{}
	for _, s := range list {
		want[s.Listen] = s
	}
	for a, l := range active {
		if s, ok := want[a]; !ok || !reflect.DeepEqual(s, l.c.s) {
			l.stop()
			delete(active, a)
		}
	}
	var first error
	for a, s := range want {
		if active[a] != nil {
			continue
		}
		l, err := listen(s, roots)
		if err != nil {
			if first == nil {
				first = err
			}
			continue
		}
		active[a] = l
		log.Printf("forwarder: %s (%s, %s) on %s", s.Name, s.Proto, s.Host, a)
	}
	return first
}

type listener struct {
	c      *client
	pc     net.PacketConn
	ln     net.Listener
	ctx    context.Context
	cancel context.CancelFunc
	slots  chan struct{}

	mu     sync.Mutex
	failed time.Time // last error written to the log
}

func listen(s Server, roots *x509.CertPool) (*listener, error) {
	pc, err := net.ListenPacket("udp", s.Listen)
	if err != nil {
		return nil, err
	}
	ln, err := net.Listen("tcp", s.Listen)
	if err != nil {
		pc.Close()
		return nil, err
	}
	l := &listener{c: newClient(s, roots), pc: pc, ln: ln, slots: make(chan struct{}, maxPending)}
	l.ctx, l.cancel = context.WithCancel(context.Background())
	go l.udp()
	go l.tcp()
	return l, nil
}

func (l *listener) stop() {
	l.cancel()
	l.pc.Close()
	l.ln.Close()
	l.c.close()
}

// answer: the answer of the forwarder, or SERVFAIL (the Recursor moves at once to the
// next forwarder instead of waiting).
func (l *listener) answer(q []byte) []byte {
	a, err := l.c.ask(l.ctx, q)
	if err == nil {
		return a
	}
	if l.ctx.Err() == nil {
		l.mu.Lock()
		if time.Since(l.failed) > time.Minute {
			l.failed = time.Now()
			log.Printf("forwarder: %s: %v", l.c.s.Name, Reason(err))
		}
		l.mu.Unlock()
	}
	return short(q, dnsmessage.RCodeServerFailure, false)
}

func (l *listener) udp() {
	buf := make([]byte, maxMsg)
	for {
		n, from, err := l.pc.ReadFrom(buf)
		if err != nil {
			if l.ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}
			continue
		}
		if n < 12 {
			continue
		}
		q := append([]byte(nil), buf[:n]...)
		select {
		case l.slots <- struct{}{}:
		default:
			continue // too many questions in progress: the Recursor retries
		}
		go func() {
			defer func() { <-l.slots }()
			a := l.answer(q)
			if len(a) > udpSize(q) {
				a = short(q, dnsmessage.RCodeSuccess, true) // TC: the Recursor asks again over TCP
			}
			if a != nil {
				l.pc.WriteTo(a, from)
			}
		}()
	}
}

func (l *listener) tcp() {
	for {
		conn, err := l.ln.Accept()
		if err != nil {
			if l.ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}
			time.Sleep(50 * time.Millisecond)
			continue
		}
		go func() {
			defer conn.Close()
			for {
				conn.SetDeadline(time.Now().Add(15 * time.Second))
				q, err := readMsg(conn)
				if err != nil || len(q) < 12 {
					return
				}
				a := l.answer(q)
				if a == nil || writeMsg(conn, a) != nil {
					return
				}
			}
		}()
	}
}

// udpSize: how much whoever asked can receive over UDP (EDNS).
func udpSize(q []byte) int {
	var p dnsmessage.Parser
	if _, err := p.Start(q); err != nil || p.SkipAllQuestions() != nil || p.SkipAllAnswers() != nil || p.SkipAllAuthorities() != nil {
		return 512
	}
	for {
		h, err := p.AdditionalHeader()
		if err != nil {
			return 512
		}
		if h.Type == dnsmessage.TypeOPT {
			return max(512, int(h.Class))
		}
		if p.SkipAdditional() != nil {
			return 512
		}
	}
}

// short: an answer with only the question. nil if the question cannot be read.
func short(q []byte, rcode dnsmessage.RCode, tc bool) []byte {
	var p dnsmessage.Parser
	h, err := p.Start(q)
	if err != nil {
		return nil
	}
	qs, err := p.AllQuestions()
	if err != nil {
		return nil
	}
	m := dnsmessage.Message{Header: dnsmessage.Header{ID: h.ID, Response: true, OpCode: h.OpCode, Truncated: tc,
		RecursionDesired: h.RecursionDesired, RecursionAvailable: true, RCode: rcode}, Questions: qs}
	b, err := m.Pack()
	if err != nil {
		return nil
	}
	return b
}
