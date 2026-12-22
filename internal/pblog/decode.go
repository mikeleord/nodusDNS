// Package pblog receives and decodes the protobuf messages (PBDNSMessage)
// that dnsdist sends with RemoteLogAction / RemoteLogResponseAction.
//
// We decode only the fields we need, without generated code.
// Reference: dnsmessage.proto of PowerDNS.
package pblog

import (
	"errors"
	"fmt"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"google.golang.org/protobuf/encoding/protowire"
)

// Message types (PBDNSMessage.Type).
const (
	TypeQuery    = 1 // DNSQueryType
	TypeResponse = 2 // DNSResponseType
)

// Message holds only the fields used by the app.
// The client IP (field "from") is used only to recognise the followed
// devices and count distinct clients: it is never written to disk. It is
// shown only among the detected clients, in the ranking and in the temporary
// query log, if they are on, and it stays in memory.
type Message struct {
	Type           int
	From           []byte // client address, 4 or 16 bytes
	ID             string // the same for a query and its answer
	ServerIdentity string // used as a tag: "blocked:reason" for blocked queries
	QName          string
	QType          uint32
	QClass         uint32
	At             time.Time // of the query or of the answer
	RCode          uint32    // only for responses
	QueryAt        time.Time // only for responses: when the query arrived
	Answer         []string  // only for responses: "A 192.0.2.1", "CNAME example.net"
	HasResponse    bool
	Proto          string // which protocol it came with: DNS, DoT, DoH...
	Device         int64  // device recognised by dnsdist (tag ndD), 0 = none
}

// Server identities of the answers sent for the query log plugin.
const (
	FromResolver = "resolver"
	FromLocal    = "local" // given by dnsdist: local names, safe search, blocks
)

// maxAnswer: records kept of an answer.
const maxAnswer = 20

// Blocked tells whether dnsdist blocked the query and why ("list", "cname"...;
// empty with the rules of an older version). tag is blocked_tag of the
// configuration.
func (m *Message) Blocked(tag string) (why string, blocked bool) {
	if m.ServerIdentity == tag {
		return "", true
	}
	if why, ok := strings.CutPrefix(m.ServerIdentity, tag+":"); ok {
		return why, true
	}
	return "", false
}

// protocols: PBDNSMessage.SocketProtocol.
var protocols = map[uint64]string{1: "DNS", 2: "DNS TCP", 3: "DoT", 4: "DoH", 5: "DNSCrypt", 6: "DNSCrypt", 7: "DoQ"}

var errTrunc = errors.New("truncated protobuf")

// Decode reads a PBDNSMessage.
func Decode(b []byte) (Message, error) {
	var m Message
	var sec, usec uint64
	for len(b) > 0 {
		num, typ, n := protowire.ConsumeTag(b)
		if n < 0 {
			return m, errTrunc
		}
		b = b[n:]
		switch {
		case num == 1 && typ == protowire.VarintType: // type
			v, n := protowire.ConsumeVarint(b)
			if n < 0 {
				return m, errTrunc
			}
			m.Type = int(v)
			b = b[n:]
		case num == 2 && typ == protowire.BytesType: // messageId
			v, n := protowire.ConsumeBytes(b)
			if n < 0 {
				return m, errTrunc
			}
			m.ID = string(v)
			b = b[n:]
		case (num == 9 || num == 10) && typ == protowire.VarintType: // timeSec, timeUsec
			v, n := protowire.ConsumeVarint(b)
			if n < 0 {
				return m, errTrunc
			}
			if num == 9 {
				sec = v
			} else {
				usec = v
			}
			b = b[n:]
		case num == 6 && typ == protowire.BytesType: // from
			v, n := protowire.ConsumeBytes(b)
			if n < 0 {
				return m, errTrunc
			}
			m.From = v
			b = b[n:]
		case num == 3 && typ == protowire.BytesType: // serverIdentity
			v, n := protowire.ConsumeBytes(b)
			if n < 0 {
				return m, errTrunc
			}
			m.ServerIdentity = string(v)
			b = b[n:]
		case (num == 5 || num == 24) && typ == protowire.VarintType: // socketProtocol, httpVersion
			v, n := protowire.ConsumeVarint(b)
			if n < 0 {
				return m, errTrunc
			}
			if num == 5 {
				m.Proto = protocols[v]
			} else if v == 3 {
				m.Proto = "DoH3"
			}
			b = b[n:]
		case num == 12 && typ == protowire.BytesType: // question
			v, n := protowire.ConsumeBytes(b)
			if n < 0 {
				return m, errTrunc
			}
			if err := decodeQuestion(v, &m); err != nil {
				return m, err
			}
			b = b[n:]
		case num == 13 && typ == protowire.BytesType: // response
			v, n := protowire.ConsumeBytes(b)
			if n < 0 {
				return m, errTrunc
			}
			if err := decodeResponse(v, &m); err != nil {
				return m, err
			}
			b = b[n:]
		default:
			n := protowire.ConsumeFieldValue(num, typ, b)
			if n < 0 {
				return m, fmt.Errorf("field %d: %w", num, errTrunc)
			}
			b = b[n:]
		}
	}
	m.At = when(sec, usec)
	return m, nil
}

// when: the zero time if the message has no time.
func when(sec, usec uint64) time.Time {
	if sec == 0 {
		return time.Time{}
	}
	return time.Unix(int64(sec), int64(usec)*1000)
}

func decodeQuestion(b []byte, m *Message) error {
	for len(b) > 0 {
		num, typ, n := protowire.ConsumeTag(b)
		if n < 0 {
			return errTrunc
		}
		b = b[n:]
		switch {
		case num == 1 && typ == protowire.BytesType: // qName
			v, n := protowire.ConsumeBytes(b)
			if n < 0 {
				return errTrunc
			}
			m.QName = string(v)
			b = b[n:]
		case (num == 2 || num == 3) && typ == protowire.VarintType: // qType, qClass
			v, n := protowire.ConsumeVarint(b)
			if n < 0 {
				return errTrunc
			}
			if num == 2 {
				m.QType = uint32(v)
			} else {
				m.QClass = uint32(v)
			}
			b = b[n:]
		default:
			n := protowire.ConsumeFieldValue(num, typ, b)
			if n < 0 {
				return errTrunc
			}
			b = b[n:]
		}
	}
	return nil
}

func decodeResponse(b []byte, m *Message) error {
	m.HasResponse = true
	var sec, usec uint64
	defer func() { m.QueryAt = when(sec, usec) }()
	for len(b) > 0 {
		num, typ, n := protowire.ConsumeTag(b)
		if n < 0 {
			return errTrunc
		}
		b = b[n:]
		if num == 1 && typ == protowire.VarintType { // rcode
			v, n := protowire.ConsumeVarint(b)
			if n < 0 {
				return errTrunc
			}
			m.RCode = uint32(v)
			b = b[n:]
			continue
		}
		if (num == 5 || num == 6) && typ == protowire.VarintType { // queryTimeSec, queryTimeUsec
			v, n := protowire.ConsumeVarint(b)
			if n < 0 {
				return errTrunc
			}
			if num == 5 {
				sec = v
			} else {
				usec = v
			}
			b = b[n:]
			continue
		}
		if num == 2 && typ == protowire.BytesType { // rrs
			v, n := protowire.ConsumeBytes(b)
			if n < 0 {
				return errTrunc
			}
			if len(m.Answer) < maxAnswer {
				if a := decodeRR(v); a != "" {
					m.Answer = append(m.Answer, a)
				}
			}
			b = b[n:]
			continue
		}
		if num == 4 && typ == protowire.BytesType { // tags ("name:value")
			v, n := protowire.ConsumeBytes(b)
			if n < 0 {
				return errTrunc
			}
			if id, ok := strings.CutPrefix(string(v), "ndD:"); ok {
				m.Device, _ = strconv.ParseInt(id, 10, 64)
			}
			b = b[n:]
			continue
		}
		n = protowire.ConsumeFieldValue(num, typ, b)
		if n < 0 {
			return errTrunc
		}
		b = b[n:]
	}
	return nil
}

// decodeRR: an A, AAAA or CNAME record as text; dnsdist sends only these.
func decodeRR(b []byte) string {
	var typ uint64
	var data []byte
	for len(b) > 0 {
		num, t, n := protowire.ConsumeTag(b)
		if n < 0 {
			return ""
		}
		b = b[n:]
		switch {
		case num == 2 && t == protowire.VarintType: // type
			typ, n = protowire.ConsumeVarint(b)
		case num == 5 && t == protowire.BytesType: // rdata
			data, n = protowire.ConsumeBytes(b)
		default:
			n = protowire.ConsumeFieldValue(num, t, b)
		}
		if n < 0 {
			return ""
		}
		b = b[n:]
	}
	switch typ {
	case 1, 28:
		if a, ok := netip.AddrFromSlice(data); ok {
			return map[uint64]string{1: "A ", 28: "AAAA "}[typ] + a.String()
		}
	case 5:
		return "CNAME " + strings.TrimSuffix(string(data), ".")
	}
	return ""
}
