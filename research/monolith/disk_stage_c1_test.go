//go:build c1lab && linux && cgo

package monolith

import (
	"bytes"
	"context"
	"testing"

	"github.com/claytonralph/Eva-Galaxy-Vault/internal/resource"
	"github.com/claytonralph/Eva-Galaxy-Vault/research/compression"
)

func TestDiskLabCompressed(t *testing.T) {
	ctx := context.Background()
	p := bytes.Repeat([]byte("synthetic disk compressed content"), 24000)
	encoded, e := compression.Encode(ctx, p, compression.Options{Compress: true, Pad: true})
	if e != nil {
		t.Fatal(e)
	}
	decode := func(ctx context.Context, b []byte, n uint32) ([]byte, error) {
		lim := compression.LaboratoryLimits()
		lim.EntryBytes = uint64(n)
		lim.LogicalBytes = uint64(n)
		out, e := compression.DecodeAuthenticatedBatch(ctx, [][]byte{b}, lim)
		if e != nil {
			return nil, e
		}
		return out[0], nil
	}
	for _, bad := range []bool{false, true} {
		name := "valid"
		if bad {
			name = "incorrect logical size"
		}
		t.Run(name, func(t *testing.T) {
			parent, j, lab := diskLabFixture(t)
			n := uint32(len(p))
			if bad {
				n--
			}
			rec := [][]byte{entry(KindFile, "資料.txt", uint64(len(p))), data(DataC1, encoded, n), endFile(p), endArchive(1, 1, uint64(len(p)))}
			b, w, o := logicalFixture(t, logicalHH, rec)
			res, e := lab.Validate(ctx, resource.JournalID{1}, labLimits.TotalBytes, parent, bytes.NewReader(b), logicalHH, w, labLimits, o, decode)
			if bad {
				if e == nil || res.Summary != (Summary{}) {
					t.Fatal(res, e)
				}
			} else {
				if e != nil || res.Summary != (Summary{1, 1, uint64(len(p))}) {
					t.Fatal(res, e)
				}
				t.Logf("%d logical bytes, %d compressed and padded envelope bytes", len(p), len(encoded))
			}
			if res.Retained {
				t.Fatal(res)
			}
			assertClean(t, parent, j)
		})
	}
}
