//go:build go1.27

package nexus2

import (
	"crypto/sha256"
	_ "embed"
	"encoding/json"
	"sort"
	"strings"
	"unicode/utf8"

	"golang.org/x/text/cases"
	"golang.org/x/text/unicode/norm"
)

// EGV-NAME-1 (specification §8): a deterministic, conservative, cross-platform
// filename policy. A path is a '/'-separated sequence of components; every
// rule below is a REJECTION, never a rewrite, so that all implementations agree
// exactly on the accepted set.

//go:embed egv-name-1-unicode-15.1.json
var nameTableJSON []byte

type nameTable struct {
	Policy         string     `json:"policy"`
	UnicodeVersion string     `json:"unicode_version"`
	CodePoints     int        `json:"code_points"`
	FoldDigest     string     `json:"fold_digest"`
	NFCDigest      string     `json:"nfc_digest"`
	Ranges         [][2]int32 `json:"ranges"`
}

var nameRanges = func() [][2]int32 {
	var t nameTable
	if err := json.Unmarshal(nameTableJSON, &t); err != nil || t.Policy != "EGV-NAME-1" || t.UnicodeVersion != "15.1.0" {
		panic("nexus2: EGV-NAME-1 table invalid")
	}
	return t.Ranges
}()

func allowedRune(r rune) bool {
	i := sort.Search(len(nameRanges), func(i int) bool { return nameRanges[i][1] >= r })
	return i < len(nameRanges) && nameRanges[i][0] <= r
}

var folder = cases.Fold()

// CollisionKey is the canonical caseless form NFD(toCasefold(NFD(s))) (Unicode
// §3.13 D145), where toCasefold is the C+F mapping of CaseFolding.txt. Two
// accepted paths collide iff their keys are equal.
//
// golang.org/x/text/cases.Fold deviates from CaseFolding.txt for Cherokee: it
// folds to the lowercase letters U+AB70..U+ABBF and U+13F8..U+13FD, whereas
// CaseFolding.txt (since Unicode 8.0, for stability) folds to the uppercase
// letters U+13A0..U+13EF and U+13F0..U+13F5. The equivalence classes are the
// same; the representative differs. cherokeeFold restores the standard
// representative so that every implementation yields byte-identical keys
// (checked exhaustively by TestNamePolicyTableExhaustiveAgreement).
func CollisionKey(s string) string {
	return norm.NFD.String(cherokeeFold(folder.String(norm.NFD.String(s))))
}

func cherokeeFold(s string) string {
	if !strings.ContainsFunc(s, func(r rune) bool { return (r >= 0xAB70 && r <= 0xABBF) || (r >= 0x13F8 && r <= 0x13FD) }) {
		return s
	}
	return strings.Map(func(r rune) rune {
		switch {
		case r >= 0xAB70 && r <= 0xABBF:
			return r - 0xAB70 + 0x13A0
		case r >= 0x13F8 && r <= 0x13FD:
			return r - 0x13F8 + 0x13F0
		}
		return r
	}, s)
}

var deviceNames = map[string]bool{"con": true, "prn": true, "aux": true, "nul": true, "conin$": true, "conout$": true, "clock$": true}

// ValidComponent applies the component rules of EGV-NAME-1.
func ValidComponent(c string) bool {
	if c == "" || c == "." || c == ".." || len(c) > MaxComponent || !utf8.ValidString(c) {
		return false
	}
	if c[0] == ' ' || c[len(c)-1] == ' ' || c[len(c)-1] == '.' {
		return false
	}
	for i, r := range c {
		if !allowedRune(r) {
			return false
		}
		// 8.3 short-name aliases: '~' followed by an ASCII digit.
		if r == '~' && i+1 < len(c) && c[i+1] >= '0' && c[i+1] <= '9' {
			return false
		}
	}
	// Windows device names, with or without extension, any case, trailing spaces ignored.
	base := strings.TrimRight(strings.SplitN(CollisionKey(c), ".", 2)[0], " ")
	if deviceNames[base] {
		return false
	}
	if len(base) >= 4 && (strings.HasPrefix(base, "com") || strings.HasPrefix(base, "lpt")) {
		switch base[3:] {
		case "0", "1", "2", "3", "4", "5", "6", "7", "8", "9", "¹", "²", "³":
			return false
		}
	}
	return true
}

// ValidPath applies EGV-NAME-1 to a complete relative path.
func ValidPath(p string) bool {
	if p == "" || len(p) > MaxPathBytes || !utf8.ValidString(p) || !norm.NFC.IsNormalString(p) {
		return false
	}
	parts := strings.Split(p, "/")
	if len(parts) > MaxDepth {
		return false
	}
	for _, c := range parts {
		if !ValidComponent(c) {
			return false
		}
	}
	return true
}

// policyDigests recomputes the two exhaustive single-code-point digests that
// the generator recorded (tests compare them with the table).
func policyDigests() (fold, nfc [32]byte) {
	f, n := sha256.New(), sha256.New()
	for _, rg := range nameRanges {
		for r := rg[0]; r <= rg[1]; r++ {
			s := string(r)
			f.Write([]byte(s + "\x00" + CollisionKey(s) + "\x01"))
			n.Write([]byte(s + "\x00" + norm.NFC.String(s) + "\x01"))
		}
	}
	f.Sum(fold[:0])
	n.Sum(nfc[:0])
	return
}
