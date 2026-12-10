package nexus

import (
	"context"
	"encoding/binary"
)

// EncodeLabContentManifest writes the existing NMX2 laboratory metadata format
// in payload order. Output contains private paths and plaintext digests and
// must remain within the trusted endpoint and authenticated encryption.
// maxBytes bounds the complete encoded metadata before allocation.
func EncodeLabContentManifest(ctx context.Context, entries []ContentEntry, budget RestoreBudget, maxBytes int) ([]byte, error) {
	if maxBytes < 8 || maxBytes > MaxLabContentMetadata {
		return nil, errManifest
	}
	if _, err := NewLabContentCheck(ctx, entries, budget); err != nil {
		return nil, errManifest
	}
	size := 8
	for _, entry := range entries {
		if ctx.Err() != nil || 43+len(entry.Path) > maxBytes-size {
			return nil, errManifest
		}
		size += 43 + len(entry.Path)
	}
	out := make([]byte, 0, size)
	out = binary.BigEndian.AppendUint32(append(out, "NMX2"...), uint32(len(entries)))
	for _, entry := range entries {
		if ctx.Err() != nil {
			clear(out)
			return nil, errManifest
		}
		kind := byte(0)
		if entry.Directory {
			kind = 1
		}
		out = append(out, kind)
		out = binary.BigEndian.AppendUint16(out, uint16(len(entry.Path)))
		out = binary.BigEndian.AppendUint64(out, entry.Bytes)
		out = append(out, entry.Digest[:]...)
		out = append(out, entry.Path...)
	}
	if ctx.Err() != nil {
		clear(out)
		return nil, errManifest
	}
	return out, nil
}
