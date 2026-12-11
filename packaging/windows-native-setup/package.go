package main

import (
	"archive/zip"
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

var manifestDigest string

func digest(b []byte) string { return fmt.Sprintf("%x", sha256.Sum256(b)) }
func validName(s string) bool {
	if s == "" || strings.ContainsAny(s, "\\:\x00<>\"|?*") || strings.HasPrefix(s, "/") {
		return false
	}
	for _, p := range strings.Split(s, "/") {
		if p == "" || p == "." || p == ".." || strings.HasSuffix(p, ".") || strings.HasSuffix(p, " ") {
			return false
		}
		for _, c := range p {
			if c < 32 {
				return false
			}
		}
		stem := strings.ToUpper(strings.SplitN(p, ".", 2)[0])
		if stem == "CON" || stem == "PRN" || stem == "AUX" || stem == "NUL" || stem == "CONIN$" || stem == "CONOUT$" || (len(stem) == 4 && (strings.HasPrefix(stem, "COM") || strings.HasPrefix(stem, "LPT")) && stem[3] >= '1' && stem[3] <= '9') {
			return false
		}
	}
	return true
}
func manifest(b []byte) (map[string]string, error) {
	m := map[string]string{}
	seen := map[string]bool{}
	s := bufio.NewScanner(bytes.NewReader(b))
	for s.Scan() {
		line := s.Text()
		h, n, ok := strings.Cut(line, "  ")
		_, e := hex.DecodeString(h)
		k := strings.ToLower(n)
		if !ok || len(h) != 64 || e != nil || !validName(n) || seen[k] || k == "sha256sums.txt" || k == "vault.exe" {
			return nil, fmt.Errorf("invalid manifest entry %q", n)
		}
		seen[k] = true
		m[n] = h
	}
	if s.Err() != nil {
		return nil, s.Err()
	}
	if len(m) == 0 {
		return nil, fmt.Errorf("empty manifest")
	}
	return m, nil
}
func verify(root string, progress func(string, int)) error {
	if e := safePath(root); e != nil {
		return e
	}
	b, e := os.ReadFile(filepath.Join(root, "SHA256SUMS.txt"))
	if e != nil {
		return e
	}
	if digest(b) != manifestDigest {
		return fmt.Errorf("manifest SHA-256 does not match the release")
	}
	m, e := manifest(b)
	if e != nil {
		return e
	}
	n := 0
	e = filepath.WalkDir(root, func(p string, d os.DirEntry, e error) error {
		if e != nil {
			return e
		}
		if e = safeEntry(p); e != nil {
			return e
		}
		if d.IsDir() {
			return nil
		}
		r, e := filepath.Rel(root, p)
		if e != nil {
			return e
		}
		r = filepath.ToSlash(r)
		if r == "SHA256SUMS.txt" || r == "VAULT.exe" {
			return nil
		}
		h, ok := m[r]
		if !ok {
			return fmt.Errorf("unexpected package file: %s", r)
		}
		f, e := os.Open(p)
		if e != nil {
			return e
		}
		v := sha256.New()
		_, e = io.Copy(v, f)
		ce := f.Close()
		if e != nil {
			return e
		}
		if ce != nil {
			return ce
		}
		if fmt.Sprintf("%x", v.Sum(nil)) != h {
			return fmt.Errorf("SHA-256 mismatch: %s", r)
		}
		delete(m, r)
		n++
		if n%100 == 0 {
			progress(fmt.Sprintf("Verifying application files (%d)", n), 0)
		}
		return nil
	})
	if e != nil {
		return e
	}
	if len(m) != 0 {
		return fmt.Errorf("missing %d package files", len(m))
	}
	return nil
}
func extract(b []byte, root string, progress func(string, int)) error {
	z, e := zip.NewReader(bytes.NewReader(b), int64(len(b)))
	if e != nil {
		return e
	}
	seen := map[string]bool{}
	for i, f := range z.File {
		n := f.Name
		k := strings.ToLower(n)
		if !validName(n) || seen[k] || !f.Mode().IsRegular() {
			return fmt.Errorf("unsafe payload entry %q", n)
		}
		seen[k] = true
		p := filepath.Join(root, filepath.FromSlash(n))
		if e = os.MkdirAll(filepath.Dir(p), 0700); e != nil {
			return e
		}
		if e = safePath(filepath.Dir(p)); e != nil {
			return e
		}
		r, e := f.Open()
		if e != nil {
			return e
		}
		w, e := os.OpenFile(p, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
		if e != nil {
			r.Close()
			return e
		}
		_, e = io.Copy(w, r)
		ce := w.Close()
		re := r.Close()
		if e != nil {
			return e
		}
		if ce != nil {
			return ce
		}
		if re != nil {
			return re
		}
		if i%80 == 0 {
			progress(fmt.Sprintf("Installing application files (%d / %d)", i+1, len(z.File)), (i+1)*75/len(z.File))
		}
	}
	return nil
}
