package nexus

import (
	"context"
	"encoding/binary"
	"io"

	"github.com/claytonralph/Eva-Galaxy-Vault/internal/bounded"
)

// DecodeLabManifest parses metadata only. It accepts a provisional synthetic
// format (NMX1), not .eva archives. No filesystem access or output on failure.
func DecodeLabManifest(ctx context.Context, source io.Reader) ([]Entry, error) {
	r := bounded.Reader{Context: ctx, Source: source}
	var header [8]byte
	if _, err := io.ReadFull(r, header[:]); err != nil || string(header[:4]) != "NMX1" {
		return nil, errManifest
	}
	count := binary.BigEndian.Uint32(header[4:])
	if count > MaxEntries {
		return nil, errManifest
	}
	entries := make([]Entry, 0, min(int(count), 256))
	total := 0
	for i := uint32(0); i < count; i++ {
		var prefix [3]byte
		if _, err := io.ReadFull(r, prefix[:]); err != nil {
			return nil, errManifest
		}
		n := int(binary.BigEndian.Uint16(prefix[1:]))
		if prefix[0] > 1 || n == 0 || n > maxPath || n > maxMetadata-total {
			return nil, errManifest
		}
		name := make([]byte, n)
		if _, err := io.ReadFull(r, name); err != nil {
			return nil, errManifest
		}
		total += n
		entries = append(entries, Entry{Path: string(name), Directory: prefix[0] == 1})
	}
	var trailing [1]byte
	if n, err := r.Read(trailing[:]); n != 0 || err != io.EOF {
		return nil, errManifest
	}
	if err := ValidateManifest(entries); err != nil || ctx.Err() != nil {
		return nil, errManifest
	}
	return entries, nil
}
