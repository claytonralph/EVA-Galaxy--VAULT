package nexus

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"hash"
	"io"

	"github.com/claytonralph/Eva-Galaxy-Vault/internal/bounded"
)

// ContentEntry binds a declared path and size to a digest of its logical bytes.
// This is an experimental metadata-only format, not a public archive format.
type ContentEntry struct {
	PlannedEntry
	Digest [32]byte
}

const MaxLabContentMetadata = (16 << 20) + 43*MaxEntries + 8

// DecodeLabContentManifest preserves signed entry order, which defines payload
// order. Directories consume no bytes and have an all-zero digest.
func DecodeLabContentManifest(ctx context.Context, source io.Reader, budget RestoreBudget) ([]ContentEntry, error) {
	return decodeLabContentManifest(ctx, source, budget, maxMetadata)
}

func decodeLabContentManifest(ctx context.Context, source io.Reader, budget RestoreBudget, pathLimit int) ([]ContentEntry, error) {
	if pathLimit < 0 || pathLimit > maxMetadata {
		return nil, errManifest
	}
	r := bounded.Reader{Context: ctx, Source: source}
	var h [8]byte
	if _, err := io.ReadFull(r, h[:]); err != nil || string(h[:4]) != "NMX2" {
		return nil, errManifest
	}
	count := binary.BigEndian.Uint32(h[4:])
	if count > MaxEntries || count > budget.Entries {
		return nil, errManifest
	}
	entries := make([]ContentEntry, 0, min(int(count), 256))
	total := 0
	var logical uint64
	empty := sha256.Sum256(nil)
	for i := uint32(0); i < count; i++ {
		var p [43]byte
		if _, err := io.ReadFull(r, p[:]); err != nil {
			return nil, errManifest
		}
		n := int(binary.BigEndian.Uint16(p[1:3]))
		if p[0] > 1 || n == 0 || n > maxPath || n > pathLimit-total {
			return nil, errManifest
		}
		size := binary.BigEndian.Uint64(p[3:11])
		var digest [32]byte
		copy(digest[:], p[11:])
		if size > budget.FileBytes || size > budget.TotalBytes-logical ||
			(p[0] == 1 && (size != 0 || digest != ([32]byte{}))) ||
			(p[0] == 0 && size == 0 && digest != empty) {
			return nil, errManifest
		}
		logical += size
		name := make([]byte, n)
		if _, err := io.ReadFull(r, name); err != nil {
			return nil, errManifest
		}
		total += n
		e := ContentEntry{PlannedEntry: PlannedEntry{Entry: Entry{Path: string(name), Directory: p[0] == 1}, Bytes: size}, Digest: digest}
		if !validSelectionPath(e.Path) {
			return nil, errManifest
		}
		entries = append(entries, e)
	}
	var tail [1]byte
	if n, err := r.Read(tail[:]); n != 0 || err != io.EOF {
		return nil, errManifest
	}
	if _, err := NewLabContentCheck(ctx, entries, budget); err != nil {
		return nil, errManifest
	}
	return entries, nil
}

// ContentCheck verifies a concatenation of file contents in manifest order.
// It retains only digest state, never payload bytes. Not safe for concurrent use.
type ContentCheck struct {
	files     []ContentEntry
	index     int
	remaining uint64
	h         hash.Hash
	failed    bool
}

func NewLabContentCheck(ctx context.Context, entries []ContentEntry, budget RestoreBudget) (*ContentCheck, error) {
	if ctx == nil || ctx.Err() != nil || len(entries) > MaxEntries || uint64(len(entries)) > uint64(budget.Entries) {
		return nil, errManifest
	}
	plan := make([]PlannedEntry, 0, len(entries))
	files := make([]ContentEntry, 0, len(entries))
	empty := sha256.Sum256(nil)
	for _, e := range entries {
		plan = append(plan, e.PlannedEntry)
		if e.Directory {
			if e.Digest != ([32]byte{}) {
				return nil, errManifest
			}
			continue
		}
		if e.Bytes == 0 {
			if e.Digest != empty {
				return nil, errManifest
			}
			continue
		}
		files = append(files, e)
	}
	if _, err := PlanLabRestore(ctx, plan, budget); err != nil {
		return nil, errManifest
	}
	c := &ContentCheck{files: files, h: sha256.New()}
	if len(files) > 0 {
		c.remaining = files[0].Bytes
	}
	return c, nil
}

func (c *ContentCheck) Consume(p []byte) error {
	if c == nil || c.failed {
		return errManifest
	}
	for len(p) > 0 {
		if c.index >= len(c.files) {
			c.failed = true
			return errManifest
		}
		n := min(uint64(len(p)), c.remaining)
		c.h.Write(p[:int(n)])
		p = p[int(n):]
		c.remaining -= n
		if c.remaining == 0 {
			var digest [32]byte
			copy(digest[:], c.h.Sum(nil))
			if digest != c.files[c.index].Digest {
				c.failed = true
				return errManifest
			}
			c.index++
			c.h.Reset()
			if c.index < len(c.files) {
				c.remaining = c.files[c.index].Bytes
			}
		}
	}
	return nil
}

func (c *ContentCheck) Finish() error {
	if c == nil || c.failed || c.index != len(c.files) {
		return errManifest
	}
	return nil
}
