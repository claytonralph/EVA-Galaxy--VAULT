//go:build go1.27

package credential

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"errors"
	"sort"
	"sync"
	"unicode/utf8"

	"golang.org/x/text/secure/precis"
)

// ErrPasswordInput reports local input that the password policy refuses. It
// is raised before any archive is read and depends on no archive data.
var ErrPasswordInput = errors.New("password input refused by policy")

const (
	PasswordInputMaxBytes = 4096 // raw input bound, before any processing
	PasswordMaxBytes      = 1024 // prepared (normalised) bound

	// PasswordPolicyID is recorded in every PERSONAL and FORTRESS Core and
	// bound by the archive commitment. A Core naming another policy is refused.
	PasswordPolicyID = 1 // VAULT-PW-1
)

// VAULT-PW-1 (laboratory; AC-16 reviewer approval pending):
//
//  1. 1 <= len(raw) <= 4096 and raw is valid UTF-8 (encoded surrogates are
//     invalid; UTF-16 sources must be converted; an unpaired surrogate is
//     unrepresentable and therefore rejected).
//  2. Every code point must be in the FROZEN repertoire: assigned (General
//     Category not Cn, not Cs) in Unicode 15.1.0, shipped as
//     vault-pw-1-unicode-15.1.json and read identically by Go and Python.
//     This makes acceptance independent of each platform's own Unicode
//     version, provided it is 15.1 or later.
//  3. PRECIS OpaqueString (RFC 8265 section 4.2): non-ASCII spaces map to
//     U+0020, NFC, and disallowed code points are rejected. No case folding,
//     width mapping or trimming.
//  4. The result is 1..1024 bytes of UTF-8, used verbatim as Argon2id input.
//
// Step 2 is applied BEFORE step 3, so code points first assigned after 15.1
// are refused even where the local tables would accept them. Unicode's
// normalisation stability policy keeps NFC of 15.1-assigned text unchanged in
// later versions; equality of the PRECIS derived property for every
// 15.1-assigned code point between implementations is checked exhaustively
// by the interoperability evidence, not assumed.

//go:embed vault-pw-1-unicode-15.1.json
var repertoireJSON []byte

var repertoire struct {
	once   sync.Once
	ranges [][2]rune
	err    error
}

func loadRepertoire() ([][2]rune, error) {
	repertoire.once.Do(func() {
		var t struct {
			Policy         string    `json:"policy"`
			UnicodeVersion string    `json:"unicode_version"`
			CodePoints     int       `json:"code_points"`
			Ranges         [][2]rune `json:"ranges"`
		}
		if err := json.Unmarshal(repertoireJSON, &t); err != nil || t.Policy != "VAULT-PW-1" || t.UnicodeVersion != "15.1.0" {
			repertoire.err = errors.New("password repertoire table invalid")
			return
		}
		n, prev := 0, rune(-1)
		for _, r := range t.Ranges {
			if r[0] <= prev || r[1] < r[0] || r[1] > utf8.MaxRune {
				repertoire.err = errors.New("password repertoire table not canonical")
				return
			}
			n += int(r[1]-r[0]) + 1
			prev = r[1]
		}
		if n != t.CodePoints {
			repertoire.err = errors.New("password repertoire table count mismatch")
			return
		}
		repertoire.ranges = t.Ranges
	})
	return repertoire.ranges, repertoire.err
}

// InRepertoire reports whether r was assigned in Unicode 15.1.0.
func InRepertoire(r rune) bool {
	ranges, err := loadRepertoire()
	if err != nil {
		return false
	}
	i := sort.Search(len(ranges), func(i int) bool { return ranges[i][1] >= r })
	return i < len(ranges) && ranges[i][0] <= r
}

// PreparePassword applies VAULT-PW-1 and returns the exact Argon2id input.
func PreparePassword(raw []byte) ([]byte, error) {
	if len(raw) == 0 || len(raw) > PasswordInputMaxBytes || !utf8.Valid(raw) {
		return nil, ErrPasswordInput
	}
	if _, err := loadRepertoire(); err != nil {
		return nil, ErrPasswordInput
	}
	for _, r := range string(raw) {
		if !InRepertoire(r) {
			return nil, ErrPasswordInput
		}
	}
	out, err := precis.OpaqueString.Bytes(raw)
	if err != nil || len(out) == 0 || len(out) > PasswordMaxBytes {
		return nil, ErrPasswordInput
	}
	return out, nil
}

// isPreparedPassword enforces the VAULT-PW-1 API boundary without modifying
// caller-owned bytes. Preparation is not a strength policy.
func isPreparedPassword(p []byte) bool {
	input := bytes.Clone(p)
	defer clear(input)
	out, err := PreparePassword(input)
	if err != nil {
		return false
	}
	defer clear(out)
	return bytes.Equal(p, out)
}
