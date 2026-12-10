//go:build go1.27 && nx2portable && finalis_lab

package main

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"

	nx "github.com/claytonralph/Eva-Galaxy-Vault/research/nexus2"
)

// Role-specific, explicitly enrolled public pins. No certificate, global
// revocation service, or protection against a hostile local store owner.
func trustPath(dir, role, pin string) (string, error) {
	if !filepath.IsAbs(dir) || filepath.Clean(dir) != dir || (role != "sender" && role != "recipient") {
		return "", errContact
	}
	b, e := hex.DecodeString(pin)
	if e != nil || len(b) != 32 || hex.EncodeToString(b) != pin {
		return "", errContact
	}
	st, e := os.Lstat(dir)
	if e != nil || !st.IsDir() || (runtime.GOOS != "windows" && st.Mode().Perm()&0077 != 0) {
		return "", errContact
	}
	return filepath.Join(dir, role+"-"+pin+".egvc"), nil
}
func rolePin(i identityInfo, role string) string {
	if role == "sender" {
		return i.SenderPin
	}
	return i.RecipientPin
}
func notRevoked(path string) bool {
	_, e := os.Lstat(path + ".revoked")
	return errors.Is(e, os.ErrNotExist)
}
func trustedContact(dir, role, pin string) (contact, identityInfo, error) {
	path, e := trustPath(dir, role, pin)
	if e != nil || !notRevoked(path) {
		return contact{}, identityInfo{}, errContact
	}
	c, i, e := readContact(path)
	if e != nil || rolePin(i, role) != pin || !notRevoked(path) {
		return contact{}, identityInfo{}, errContact
	}
	return c, i, nil
}
func manageTrust(op string, q *privateRequest) (identityInfo, error) {
	if q == nil || q.IdentityFile != "" || q.Unlock != "" || q.Password != "" || q.ArchiveFile != "" || len(q.Files) != 0 {
		return identityInfo{}, errContact
	}
	path, e := trustPath(q.TrustDir, q.TrustRole, q.TrustPin)
	if e != nil {
		return identityInfo{}, e
	}
	switch op {
	case "contact-trust":
		c, i, e := readContact(q.ContactFile)
		if e != nil || rolePin(i, q.TrustRole) != q.TrustPin || !notRevoked(path) {
			return identityInfo{}, errContact
		}
		raw, e := json.Marshal(c)
		if e != nil {
			return identityInfo{}, e
		}
		if e = nx.PublishFinalisLocal(path, raw); e != nil {
			return identityInfo{}, e
		}
		if !notRevoked(path) {
			return identityInfo{}, errContact
		}
		return i, nil
	case "contact-revoke":
		if q.ContactFile != "" {
			return identityInfo{}, errContact
		}
		_, i, e := trustedContact(q.TrustDir, q.TrustRole, q.TrustPin)
		if e != nil {
			return identityInfo{}, e
		}
		if e = nx.PublishFinalisLocal(path+".revoked", []byte("EVAF-LOCAL-REVOKED-1\n")); e != nil {
			return identityInfo{}, e
		}
		return i, nil
	case "contact-trusted":
		if q.ContactFile != "" {
			return identityInfo{}, errContact
		}
		_, i, e := trustedContact(q.TrustDir, q.TrustRole, q.TrustPin)
		return i, e
	}
	return identityInfo{}, errContact
}
func exchangeContact(q *privateRequest, role, pin string) (contact, identityInfo, error) {
	if q.TrustRole != "" || q.TrustPin != "" {
		return contact{}, identityInfo{}, errContact
	}
	if q.TrustDir != "" {
		if q.ContactFile != "" {
			return contact{}, identityInfo{}, errContact
		}
		return trustedContact(q.TrustDir, role, pin)
	}
	return readContact(q.ContactFile)
}
