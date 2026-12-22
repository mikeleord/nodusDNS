package main

// Emergency tools from the terminal, on the nodusDNS machine:
//
//	./nodusdns -config config.yaml -users                  list of users and roles
//	./nodusdns -config config.yaml -reset-password admin   new password (printed) for admin
//	./nodusdns -config config.yaml -reset-2fa admin        admin logs in again with the password only
//
// They work even with the service running (same database). They must be run
// as the service user (whoever can write in data_dir).

import (
	"crypto/rand"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"nodusdns/internal/auth"
	"nodusdns/internal/config"
	"nodusdns/internal/filter"
	"nodusdns/internal/store"
)

// recovery: true if it ran an emergency command (the app does not start).
func recovery(cfg config.Config, listUsers bool, resetUser, reset2FA string) bool {
	if !listUsers && resetUser == "" && reset2FA == "" {
		return false
	}
	db, err := store.Open(filepath.Join(cfg.DataDir, "nodusdns.db"), filter.Catalog)
	if err != nil {
		fmt.Fprintln(os.Stderr, "database:", err)
		os.Exit(1)
	}
	defer db.Close()
	if listUsers {
		us, _ := db.Users()
		if len(us) == 0 {
			fmt.Println("No users: at startup nodusDNS prints the first setup code.")
		}
		for _, u := range us {
			two := ""
			if u.TOTP != "" {
				two = "  (2-step)"
			}
			fmt.Printf("%-20s %s%s\n", u.Username, u.Role, two)
		}
	}
	if resetUser != "" {
		u, ok := db.UserByName(resetUser)
		if !ok {
			fmt.Fprintf(os.Stderr, "user %q not found (list: -users)\n", resetUser)
			os.Exit(1)
		}
		pw := randomPassword()
		hash, err := auth.Hash(pw)
		if err == nil {
			err = db.SetPassword(u.ID, hash)
		}
		if err != nil {
			fmt.Fprintln(os.Stderr, "error:", err)
			os.Exit(1)
		}
		fmt.Printf("New password for %s: %s\nOpen sessions have been closed. Change it from the Account page.\n", u.Username, pw)
	}
	if reset2FA != "" {
		u, ok := db.UserByName(reset2FA)
		if !ok {
			fmt.Fprintf(os.Stderr, "user %q not found (list: -users)\n", reset2FA)
			os.Exit(1)
		}
		if err := db.SetTOTP(u.ID, "", 0, nil); err != nil {
			fmt.Fprintln(os.Stderr, "error:", err)
			os.Exit(1)
		}
		fmt.Printf("Two-step verification removed for %s: the password is now enough. Turn it back on from the Account page.\n", u.Username)
	}
	return true
}

// randomPassword: 4 groups of 5 characters without ambiguous symbols (~100 bits).
func randomPassword() string {
	const abc = "abcdefghjkmnpqrstuvwxyz23456789"
	b := make([]byte, 20)
	rand.Read(b)
	var sb strings.Builder
	for i, c := range b {
		if i > 0 && i%5 == 0 {
			sb.WriteByte('-')
		}
		sb.WriteByte(abc[int(c)%len(abc)])
	}
	return sb.String()
}
