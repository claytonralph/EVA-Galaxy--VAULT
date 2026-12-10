//go:build c1lab && linux && cgo

package monolith

import (
	"bytes"
	"context"
	"github.com/claytonralph/Eva-Galaxy-Vault/research/compression"
	"testing"
)

func TestLogicalC1Adapter(t *testing.T) {
	ctx := context.Background()
	p := bytes.Repeat([]byte("synthetic payload"), 30000)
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
	r := [][]byte{entry(KindFile, "compressed", uint64(len(p))), data(DataC1, encoded, uint32(len(p))), endFile(p), endArchive(1, 1, uint64(len(p)))}
	s := &memoryStage{}
	sum, e := runRecords(t, r, s, labLimits, decode)
	if e != nil || sum.Bytes != uint64(len(p)) || !bytes.Equal(s.data, p) {
		t.Fatal(sum, e)
	}
	t.Logf("%d logical bytes, %d C1 envelope bytes", len(p), len(encoded))
	r[1] = data(DataC1, encoded, uint32(len(p)-1))
	s = &memoryStage{}
	if _, e = runRecords(t, r, s, labLimits, decode); e == nil || !s.aborted {
		t.Fatal("accepted false size")
	}
}
