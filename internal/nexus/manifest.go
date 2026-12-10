package nexus

import (
	"errors"
	"strings"
)

// ValidateManifest checks a conservative portable metadata profile only.
// It performs no filesystem operations. Unicode and OS-specific extraction
// remain separate acceptance gates. Explicit parent directories are required.
type Entry struct {
	Path      string
	Directory bool
}

const (
	MaxEntries  = 100000
	maxPath     = 1024
	maxDepth    = 32
	maxMetadata = 16 << 20
)

var errManifest = errors.New("manifest rejected")

func validComponent(s string) bool {
	if len(s) == 0 || len(s) > 255 || s == "." || s == ".." || strings.HasSuffix(s, ".") || strings.HasSuffix(s, " ") {
		return false
	}
	for _, c := range []byte(s) {
		if c < 32 || c > 126 || strings.ContainsRune(`<>:"\|?*`, rune(c)) {
			return false
		}
	}
	stem := strings.ToUpper(strings.TrimRight(strings.SplitN(s, ".", 2)[0], " "))
	switch stem {
	case "CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$":
		return false
	}
	if len(stem) == 4 && (strings.HasPrefix(stem, "COM") || strings.HasPrefix(stem, "LPT")) && stem[3] >= '0' && stem[3] <= '9' {
		return false
	}
	return true
}

func ValidateManifest(entries []Entry) error {
	if len(entries) > MaxEntries {
		return errManifest
	}
	paths := make(map[string]Entry, len(entries))
	total := 0
	for _, e := range entries {
		if len(e.Path) == 0 || len(e.Path) > maxPath || len(e.Path) > maxMetadata-total {
			return errManifest
		}
		total += len(e.Path)
		parts := strings.Split(e.Path, "/")
		if len(parts) > maxDepth {
			return errManifest
		}
		for _, p := range parts {
			if !validComponent(p) {
				return errManifest
			}
		}
		k := strings.ToLower(e.Path)
		if _, exists := paths[k]; exists {
			return errManifest
		}
		paths[k] = e
	}
	for _, e := range entries {
		if i := strings.LastIndexByte(e.Path, '/'); i >= 0 {
			parent := e.Path[:i]
			p, exists := paths[strings.ToLower(parent)]
			if !exists || !p.Directory || p.Path != parent {
				return errManifest
			}
		}
	}
	return nil
}
