// Package secret encrypts the credentials saved in the database (AES-256-GCM).
//
// The key is a file of 32 random bytes, readable only by the service
// user, in a folder that goes into backups only "with secrets". It protects
// backups without secrets, copies of the database and reading the file by
// mistake; it does not protect from whoever is already root or the service user on the server,
// because the key is on the same disk.
//
// An encrypted value is "enc1:" + base64(nonce || ciphertext). The field
// name is additional data: a value copied into another field does not open.
package secret

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

const (
	prefix  = "enc1:"
	keySize = 32
)

// ErrOpen: the value cannot be decrypted (different key, for example after
// restoring on another machine a backup without secrets).
var ErrOpen = errors.New("credential cannot be read with this server's key")

// Box encrypts and decrypts with the server key.
type Box struct {
	aead cipher.AEAD
}

// Load reads the key from path, or creates it (0600, folder 0700) if missing.
// A damaged key is an error: no new one is created in its place,
// otherwise the values encrypted with the old one would be lost.
func Load(path string) (*Box, error) {
	key, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		key, err = create(path)
	}
	if err != nil {
		return nil, err
	}
	if len(key) != keySize {
		return nil, fmt.Errorf("key %s: %d bytes instead of %d", path, len(key), keySize)
	}
	return New(key)
}

// New: a Box with this key (32 bytes).
func New(key []byte) (*Box, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return &Box{aead: aead}, nil
}

func create(path string) ([]byte, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	key := make([]byte, keySize)
	if _, err := rand.Read(key); err != nil {
		return nil, err
	}
	tmp := path + ".tmp"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return nil, err
	}
	_, err = f.Write(key)
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		// Link and not Rename: if in the meantime another process has created
		// the key, its key is kept.
		err = os.Link(tmp, path)
		if errors.Is(err, os.ErrExist) {
			os.Remove(tmp)
			return os.ReadFile(path)
		}
	}
	os.Remove(tmp)
	if err != nil {
		return nil, err
	}
	return key, nil
}

// Sealed: the value is already encrypted.
func Sealed(v string) bool { return strings.HasPrefix(v, prefix) }

// Seal encrypts v for field field. An empty value stays empty (it means
// "not there"); one already encrypted stays as it is.
func (b *Box) Seal(field, v string) (string, error) {
	if v == "" || Sealed(v) {
		return v, nil
	}
	nonce := make([]byte, b.aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	out := b.aead.Seal(nonce, nonce, []byte(v), []byte(field))
	return prefix + base64.StdEncoding.EncodeToString(out), nil
}

// Open decrypts v of field field. A value not encrypted (written by an
// earlier version) comes back as it is.
func (b *Box) Open(field, v string) (string, error) {
	if !Sealed(v) {
		return v, nil
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(v, prefix))
	n := b.aead.NonceSize()
	if err != nil || len(raw) < n {
		return "", ErrOpen
	}
	plain, err := b.aead.Open(nil, raw[:n], raw[n:], []byte(field))
	if err != nil {
		return "", ErrOpen
	}
	return string(plain), nil
}
