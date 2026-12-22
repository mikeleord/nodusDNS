// Package totp: two-step verification with an authenticator app
// (RFC 6238: SHA-1, 6 digits, 30 seconds, the values every app understands)
// and recovery codes.
package totp

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base32"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"net/url"
	"strings"
	"time"
)

const (
	period = 30
	// the code before and the one after are accepted too: clocks are never
	// exactly the same
	window = 1
)

var b32 = base32.StdEncoding.WithPadding(base32.NoPadding)

// NewSecret: new 160-bit key, in base32 as the apps want it.
func NewSecret() (string, error) {
	b := make([]byte, 20)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return b32.EncodeToString(b), nil
}

func code(key []byte, step int64) string {
	var msg [8]byte
	binary.BigEndian.PutUint64(msg[:], uint64(step))
	h := hmac.New(sha1.New, key)
	h.Write(msg[:])
	s := h.Sum(nil)
	o := s[len(s)-1] & 15
	return fmt.Sprintf("%06d", binary.BigEndian.Uint32(s[o:])&0x7fffffff%1000000)
}

// Code: the code at time t (for tests).
func Code(secret string, t time.Time) string {
	key, err := b32.DecodeString(secret)
	if err != nil {
		return ""
	}
	return code(key, t.Unix()/period)
}

// Check verifies a code. last is the last interval already used: a code
// is valid only once. Returns the interval to remember.
func Check(secret, c string, t time.Time, last int64) (step int64, ok bool) {
	key, err := b32.DecodeString(secret)
	c = strings.ReplaceAll(strings.TrimSpace(c), " ", "")
	if err != nil || len(key) == 0 || len(c) != 6 {
		return 0, false
	}
	now := t.Unix() / period
	for s := now - window; s <= now+window; s++ {
		if subtle.ConstantTimeCompare([]byte(code(key, s)), []byte(c)) == 1 && s > last {
			step, ok = s, true
		}
	}
	return step, ok
}

// URI: the content of the QR code.
func URI(issuer, user, secret string) string {
	return "otpauth://totp/" + url.PathEscape(issuer+":"+user) + "?secret=" + secret + "&issuer=" + url.QueryEscape(issuer)
}

// RecoveryCount: how many recovery codes are created.
const RecoveryCount = 8

// without characters that are easily confused
const recChars = "abcdefghjkmnpqrstuvwxyz23456789"

// NewRecovery: recovery codes (to show only once) and their hashes.
// Each code has almost 50 random bits: a simple hash is enough.
func NewRecovery() (codes, hashes []string, err error) {
	for range RecoveryCount {
		var sb strings.Builder
		for sb.Len() < 11 {
			if sb.Len() == 5 {
				sb.WriteByte('-')
			}
			var b [1]byte
			if _, err := rand.Read(b[:]); err != nil {
				return nil, nil, err
			}
			if int(b[0]) < 256/len(recChars)*len(recChars) { // all letters with the same probability
				sb.WriteByte(recChars[int(b[0])%len(recChars)])
			}
		}
		codes = append(codes, sb.String())
		hashes = append(hashes, HashRecovery(sb.String()))
	}
	return codes, hashes, nil
}

// HashRecovery: spaces, dashes and capitals do not count.
func HashRecovery(c string) string {
	c = strings.NewReplacer(" ", "", "-", "").Replace(strings.ToLower(strings.TrimSpace(c)))
	h := sha256.Sum256([]byte("nodusdns-recovery:" + c))
	return hex.EncodeToString(h[:])
}
