package web

import (
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"nodusdns/internal/auth"
	"nodusdns/internal/store"
)

// Sixty wrong passwords (or codes) at the same moment do not get around the block.
func TestLoginTogether(t *testing.T) {
	e := newEnv(t)
	hash, _ := auth.Hash("horse-battery-9")
	if _, err := e.app.Store.AddUser(store.User{Username: "mum", Pass: hash, Role: store.RoleAdmin}); err != nil {
		t.Fatal(err)
	}
	var checked atomic.Int32
	var wg sync.WaitGroup
	for range 60 {
		wg.Go(func() {
			b := e.form("/login", "", url.Values{"username": {"mum"}, "password": {"wrong-battery"}}).Body.String()
			if strings.Contains(b, "Nome utente o password") || strings.Contains(b, "Wrong username") {
				checked.Add(1)
			}
		})
	}
	wg.Wait()
	if n := checked.Load(); n < 1 || n > auth.DefaultTries {
		t.Errorf("%d passwords checked, want at most %d", n, auth.DefaultTries)
	}
}
