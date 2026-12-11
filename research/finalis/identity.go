//go:build go1.27 && nx2portable && finalis_lab

package main

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hpke"
	"crypto/rand"
	"errors"
	"io"
	"path/filepath"
	"strings"

	"github.com/claytonralph/Eva-Galaxy-Vault/internal/credential"
	nx "github.com/claytonralph/Eva-Galaxy-Vault/research/nexus2"
	"golang.org/x/crypto/argon2"
)

// Local experimental custody record, not an archive wire format. Fixed-size
// header and fixed KDF prevent attacker-selected resource costs. Never write
// plaintext seeds. No overwrite; an interrupted write is refused on reopen.
const identityMagic = "EVAFID01"
const identitySize = 8 + 16 + 12 + 64 + 16

var errIdentity = errors.New("private laboratory identity refused")

type privateRequest struct {
	IdentityFile    string   `json:"identity_file"`
	Unlock          string   `json:"unlock"`
	Password        string   `json:"password"`
	Files           []string `json:"files"`
	ContactFile     string   `json:"contact_file"`
	ArchiveFile     string   `json:"archive_file"`
	TrustDir        string   `json:"trust_dir"`
	TrustRole       string   `json:"trust_role"`
	TrustPin        string   `json:"trust_pin"`
	NewIdentityFile string   `json:"new_identity_file"`
	NewUnlock       string   `json:"new_unlock"`
}
type identityInfo struct {
	RecipientPin string `json:"recipient_pin"`
	SenderPin    string `json:"sender_pin"`
}

func identityCipher(password []byte, salt []byte) (cipher.AEAD, error) {
	k := argon2.IDKey(password, salt, 3, 65536, 4, 32)
	defer clear(k)
	block, e := aes.NewCipher(k)
	if e != nil {
		return nil, e
	}
	return cipher.NewGCM(block)
}
func identityKeys(seed []byte) (identityInfo, hpke.PrivateKey, *nx.Signer, error) {
	var info identityInfo
	if len(seed) != 64 {
		return info, nil, nil, errIdentity
	}
	recipient, e := hpke.MLKEM768X25519().NewPrivateKey(seed[:32])
	if e != nil {
		return info, nil, nil, errIdentity
	}
	signer, e := nx.NewSigner(seed[32:])
	if e != nil {
		return info, nil, nil, errIdentity
	}
	info = identityInfo{fingerprint(recipient.PublicKey().Bytes()), fingerprint(signer.Public())}
	return info, recipient, signer, nil
}
func identityPassword(raw string) ([]byte, error) {
	p, e := credential.PreparePassword([]byte(raw))
	if e != nil || len([]rune(string(p))) < 16 || bytes.Equal(p, []byte(publicPassword)) {
		clear(p)
		return nil, errIdentity
	}
	return p, nil
}

// Creation-only policy. Existing 1.0 credentials keep their original decoding
// rules. A length/known-pattern screen is not an entropy estimator.
var errNewPassword = errors.New("new passphrase must contain at least 24 characters and must not be a known weak or repeated pattern; use a unique randomly generated secret")

func validateNewPassword(p []byte) error {
	runes := []rune(string(p))
	if len(runes) < 24 {
		return errNewPassword
	}
	lower := strings.ToLower(string(p))
	for _, weak := range []string{"passwordpassword", "1234567890123456", "qwertyuiopasdfgh", "correcthorsebatterystaple", "finalis public demonstration password"} {
		if strings.Contains(lower, weak) {
			return errNewPassword
		}
	}
	// Reject complete periodic strings, including partial final repetition.
	for period := 1; period <= len(runes)/2; period++ {
		repeated := true
		for i := period; i < len(runes); i++ {
			if runes[i] != runes[i%period] {
				repeated = false
				break
			}
		}
		if repeated {
			return errNewPassword
		}
	}
	return nil
}

func newIdentityPassword(raw string) ([]byte, error) {
	p, e := identityPassword(raw)
	if e != nil {
		return nil, e
	}
	if e = validateNewPassword(p); e != nil {
		clear(p)
		return nil, e
	}
	return p, nil
}

func validIdentityPath(path string) bool {
	return filepath.IsAbs(path) && filepath.Clean(path) == path && filepath.Ext(path) == ".egvi"
}
func createIdentity(req *privateRequest) (identityInfo, error) {
	var info identityInfo
	if req == nil || !validIdentityPath(req.IdentityFile) || req.Password != "" || len(req.Files) != 0 {
		return info, errIdentity
	}
	p, e := newIdentityPassword(req.Unlock)
	if e != nil {
		return info, e
	}
	defer clear(p)
	seed := make([]byte, 64)
	defer clear(seed)
	if _, e = rand.Read(seed); e != nil {
		return info, e
	}
	return sealIdentity(req.IdentityFile, p, seed)
}
func sealIdentity(path string, p, seed []byte) (identityInfo, error) {
	var info identityInfo
	head := make([]byte, 36)
	copy(head, identityMagic)
	if _, e := rand.Read(head[8:]); e != nil {
		return info, e
	}
	g, e := identityCipher(p, head[8:24])
	if e != nil {
		return info, e
	}
	raw := g.Seal(head, head[24:36], seed, head)
	info, _, _, e = identityKeys(seed)
	if e != nil {
		return identityInfo{}, e
	}
	if e = nx.PublishFinalisLocal(path, raw); e != nil {
		return identityInfo{}, e
	}
	return info, nil
}
func readIdentitySeed(path string, p []byte) ([]byte, error) {
	if !validIdentityPath(path) {
		return nil, errIdentity
	}
	f, e := nx.OpenFinalisStream(path, identitySize)
	if e != nil {
		return nil, errIdentity
	}
	raw, e := io.ReadAll(io.LimitReader(f, identitySize+1))
	e = errors.Join(e, f.Close())
	if e != nil || len(raw) != identitySize || !bytes.Equal(raw[:8], []byte(identityMagic)) {
		return nil, errIdentity
	}
	g, e := identityCipher(p, raw[8:24])
	if e != nil {
		return nil, errIdentity
	}
	seed, e := g.Open(nil, raw[24:36], raw[36:], raw[:36])
	if e != nil {
		return nil, errIdentity
	}
	return seed, nil
}
func loadIdentity(req *privateRequest) (identityInfo, hpke.PrivateKey, *nx.Signer, error) {
	if req == nil || !validIdentityPath(req.IdentityFile) {
		return identityInfo{}, nil, nil, errIdentity
	}
	p, e := identityPassword(req.Unlock)
	if e != nil {
		return identityInfo{}, nil, nil, e
	}
	defer clear(p)
	seed, e := readIdentitySeed(req.IdentityFile, p)
	if e != nil {
		return identityInfo{}, nil, nil, e
	}
	defer clear(seed)
	return identityKeys(seed)
}

// A rewrap produces a NEW encrypted custody file for the same key pair. It is
// not key rotation, revocation or secure deletion of the original copy.
func rewrapIdentity(q *privateRequest) (identityInfo, error) { return changeIdentity(q, false) }

// Rotation authenticates the old identity, then creates new independent keys.
// Old archives and trust pins are not silently migrated or revoked.
func rotateIdentity(q *privateRequest) (identityInfo, error) { return changeIdentity(q, true) }
func changeIdentity(q *privateRequest, rotate bool) (identityInfo, error) {
	if q == nil || !validIdentityPath(q.IdentityFile) || !validIdentityPath(q.NewIdentityFile) || q.IdentityFile == q.NewIdentityFile || q.Password != "" || q.ContactFile != "" || q.ArchiveFile != "" || q.TrustDir != "" || q.TrustRole != "" || q.TrustPin != "" || len(q.Files) != 0 {
		return identityInfo{}, errIdentity
	}
	p, e := identityPassword(q.Unlock)
	if e != nil {
		return identityInfo{}, e
	}
	defer clear(p)
	np, e := newIdentityPassword(q.NewUnlock)
	if e != nil {
		return identityInfo{}, e
	}
	defer clear(np)
	if bytes.Equal(p, np) {
		return identityInfo{}, errIdentity
	}
	seed, e := readIdentitySeed(q.IdentityFile, p)
	if e != nil {
		return identityInfo{}, e
	}
	defer clear(seed)
	if rotate {
		if _, e = rand.Read(seed); e != nil {
			return identityInfo{}, e
		}
	}
	return sealIdentity(q.NewIdentityFile, np, seed)
}
func (c config) privateKeys(mode credential.Mode) (credential.Mode, credential.Factors, credential.Factors, *nx.Signer, error) {
	var a, b credential.Factors
	fail := func() (credential.Mode, credential.Factors, credential.Factors, *nx.Signer, error) {
		clear(a.Password)
		clear(b.Password)
		return mode, credential.Factors{}, credential.Factors{}, nil, errIdentity
	}
	if c.private == nil || c.sender != "private-sender" || (mode != credential.Personal && c.recipient != "private-recipient") || (mode == credential.Personal && (c.recipient != "" || c.rpin != "")) {
		return fail()
	}
	info, k, s, e := loadIdentity(c.private)
	if e != nil || info.SenderPin != c.spin || (mode != credential.Personal && info.RecipientPin != c.rpin) {
		return fail()
	}
	if mode != credential.Quantum {
		p, e := identityPassword(c.private.Password)
		if e != nil {
			return fail()
		}
		a.Password = p
		b.Password = bytes.Clone(p)
		unlock, e := identityPassword(c.private.Unlock)
		if e != nil {
			return fail()
		}
		same := bytes.Equal(p, unlock)
		clear(unlock)
		if same {
			return fail()
		}
	} else if c.private.Password != "" {
		return fail()
	}
	if mode != credential.Personal {
		a.Recipient = k.PublicKey()
		b.Private = k
	}
	return mode, a, b, s, nil
}
