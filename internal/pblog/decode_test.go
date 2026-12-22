package pblog

import (
	"testing"

	"google.golang.org/protobuf/encoding/protowire"
)

// Build builds a minimal PBDNSMessage (also used by the server test).
func build(typ int, serverID, qname string, qtype uint32) []byte {
	var q []byte
	q = protowire.AppendTag(q, 1, protowire.BytesType)
	q = protowire.AppendString(q, qname)
	q = protowire.AppendTag(q, 2, protowire.VarintType)
	q = protowire.AppendVarint(q, uint64(qtype))

	var b []byte
	b = protowire.AppendTag(b, 1, protowire.VarintType)
	b = protowire.AppendVarint(b, uint64(typ))
	b = protowire.AppendTag(b, 2, protowire.BytesType) // messageId
	b = protowire.AppendBytes(b, []byte("0123456789abcdef"))
	b = protowire.AppendTag(b, 3, protowire.BytesType)
	b = protowire.AppendString(b, serverID)
	b = protowire.AppendTag(b, 6, protowire.BytesType) // from
	b = protowire.AppendBytes(b, []byte{10, 29, 22, 1})
	b = protowire.AppendTag(b, 12, protowire.BytesType)
	b = protowire.AppendBytes(b, q)
	return b
}

func TestDecode(t *testing.T) {
	m, err := Decode(build(TypeQuery, "blocked", "ads.doubleclick.net.", 1))
	if err != nil {
		t.Fatal(err)
	}
	if m.Type != TypeQuery || m.ServerIdentity != "blocked" || m.QName != "ads.doubleclick.net." || m.QType != 1 ||
		string(m.From) != string([]byte{10, 29, 22, 1}) {
		t.Fatalf("wrong decoding: %+v", m)
	}
}

func TestDecodeTruncated(t *testing.T) {
	b := build(TypeQuery, "x", "example.com.", 1)
	if _, err := Decode(b[:len(b)-3]); err == nil {
		t.Fatal("want an error on a truncated message")
	}
}

func TestDecodeProto(t *testing.T) {
	base := build(TypeQuery, "ok", "example.com.", 1)
	if m, _ := Decode(base); m.Proto != "" && m.Proto != "DNS" {
		t.Errorf("without protocol: %q", m.Proto)
	}
	for _, c := range []struct {
		socket, http uint64
		want         string
	}{{1, 0, "DNS"}, {2, 0, "DNS TCP"}, {3, 0, "DoT"}, {4, 2, "DoH"}, {4, 3, "DoH3"}, {7, 0, "DoQ"}} {
		b := protowire.AppendVarint(protowire.AppendTag(append([]byte{}, base...), 5, protowire.VarintType), c.socket)
		if c.http != 0 {
			b = protowire.AppendVarint(protowire.AppendTag(b, 24, protowire.VarintType), c.http)
		}
		if m, err := Decode(b); err != nil || m.Proto != c.want {
			t.Errorf("%d/%d: %q, want %q (%v)", c.socket, c.http, m.Proto, c.want, err)
		}
	}
}

func TestDecodeAnswer(t *testing.T) {
	num := func(b []byte, f protowire.Number, v uint64) []byte {
		return protowire.AppendVarint(protowire.AppendTag(b, f, protowire.VarintType), v)
	}
	raw := func(b []byte, f protowire.Number, v []byte) []byte {
		return protowire.AppendBytes(protowire.AppendTag(b, f, protowire.BytesType), v)
	}
	rr := func(typ uint64, data []byte) []byte { return raw(num(nil, 2, typ), 5, data) }
	resp := num(nil, 1, 3)
	resp = raw(resp, 2, rr(5, []byte("cdn.example.net.")))
	resp = raw(resp, 2, rr(1, []byte{192, 0, 2, 1}))
	resp = raw(resp, 2, rr(16, []byte("ignored")))
	resp = num(num(resp, 5, 1000), 6, 250000)
	b := num(num(build(TypeResponse, FromResolver, "www.example.com.", 1), 9, 1000), 10, 262000)
	m, err := Decode(raw(b, 13, resp))
	if err != nil {
		t.Fatal(err)
	}
	if m.ID != "0123456789abcdef" || m.RCode != 3 || len(m.Answer) != 2 || m.Answer[0] != "CNAME cdn.example.net" || m.Answer[1] != "A 192.0.2.1" {
		t.Errorf("wrong decoding: %+v", m)
	}
	if d := m.At.Sub(m.QueryAt); d.Milliseconds() != 12 {
		t.Errorf("answer time %v, want 12 ms", d)
	}
}

func TestBlocked(t *testing.T) {
	for id, want := range map[string]struct {
		why string
		ok  bool
	}{"blocked": {"", true}, "blocked:list": {"list", true}, "ok": {}, "blockedx": {}, FromLocal: {}} {
		m := Message{ServerIdentity: id}
		why, ok := m.Blocked("blocked")
		if ok != want.ok || why != want.why {
			t.Errorf("%q: %q %v", id, why, ok)
		}
	}
}
