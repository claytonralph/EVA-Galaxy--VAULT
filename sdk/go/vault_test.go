package vault

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"
)

func TestRoundtrip(t *testing.T) {
	bin := os.Getenv("VAULT_ENGINE")
	if bin == "" {
		t.Skip("VAULT_ENGINE not set")
	}
	ctx := context.Background()
	if _, e := New(bin, false); e == nil {
		t.Fatal("missing acknowledgement accepted")
	}
	c, e := New(bin, true)
	if e != nil {
		t.Fatal(e)
	}
	root := t.TempDir()
	secret := func() string {
		b := make([]byte, 24)
		if _, e := rand.Read(b); e != nil {
			t.Fatal(e)
		}
		return hex.EncodeToString(b)
	}
	run := func(op string, r Request, o Options) map[string]any {
		t.Helper()
		v, e := c.Run(ctx, op, r, o)
		if e != nil {
			t.Fatalf("%s: %v", op, e)
		}
		return v
	}
	identity := func(name string) (Request, map[string]any) {
		q := Request{IdentityFile: filepath.Join(root, name+".egvi"), Unlock: secret(), ContactFile: filepath.Join(root, name+".egvc")}
		create := q
		create.ContactFile = ""
		v := run("identity-create", create, Options{})
		run("identity-open", create, Options{})
		run("contact-export", q, Options{})
		run("contact-inspect", Request{ContactFile: q.ContactFile}, Options{})
		return q, v["identity"].(map[string]any)
	}
	a, ai := identity("alice")
	b, bi := identity("bob")
	sample := filepath.Join(root, "sample.txt")
	data := bytes.Repeat([]byte("Public SDK test\n"), 10000)
	if e := os.WriteFile(sample, data, 0600); e != nil {
		t.Fatal(e)
	}
	for _, mode := range []string{"PERSONAL", "QUANTUM", "FORTRESS"} {
		t.Run(mode, func(t *testing.T) {
			pw := ""
			if mode != "QUANTUM" {
				pw = secret()
			}
			o := Options{Mode: mode, SenderPin: ai["sender_pin"].(string), Workspace: root, Pad: true}
			q := a
			q.ContactFile = ""
			q.Password = pw
			q.Files = []string{sample}
			if mode != "PERSONAL" {
				q.ContactFile = b.ContactFile
				o.RecipientPin = bi["recipient_pin"].(string)
			}
			v := run("exchange-create", q, o)
			archive := filepath.Join(v["workspace"].(string), v["archive_file"].(string))
			r := Request{Password: pw, ContactFile: a.ContactFile, ArchiveFile: archive}
			if mode != "PERSONAL" {
				r.IdentityFile = b.IdentityFile
				r.Unlock = b.Unlock
			}
			o.RecipientPin = ""
			o.Workspace = ""
			run("exchange-verify", r, o)
			o.Workspace = root
			v = run("exchange-restore", r, o)
			got, e := os.ReadFile(filepath.Join(v["restored"].(string), filepath.Base(sample)))
			if e != nil || !bytes.Equal(got, data) {
				t.Fatal("restoration mismatch")
			}
			o.SenderPin = string(bytes.Repeat([]byte("0"), 64))
			if _, e := c.Run(ctx, "exchange-verify", r, o); e == nil {
				t.Fatal("wrong pin accepted")
			}
		})
	}
	if _, e := c.Run(ctx, "identities", Request{}, Options{}); e == nil {
		t.Fatal("fixture accepted")
	}
}
