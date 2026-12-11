//go:build go1.27 && nx2portable && finalis_lab && (linux || darwin || windows)

package nexus2

import (
	"github.com/claytonralph/Eva-Galaxy-Vault/internal/credential"
	"testing"
)

// Arithmetic bound only; does not establish full-size I/O qualification.
func TestFinalis128GiBFramingBoundary(t *testing.T) {
	logical := FinalisMaxLogical
	single := logical + blocksOf(logical)*BlockHeader
	worst := logical + (blocksOf(logical)+MaxEntries)*BlockHeader
	for _, data := range []uint64{single, worst} {
		for _, policy := range []byte{PadNone, PadPadme} {
			n, ok := chunkCount(MaxMetaChunks, data, policy)
			if !ok || n > credential.NX2LabMaxChunkCount || n <= 1<<21 {
				t.Fatalf("unexpected bound: %d", n)
			}
			t.Logf("logical=%d data=%d pad=%d records=%d", logical, data, policy, n)
		}
	}
}
