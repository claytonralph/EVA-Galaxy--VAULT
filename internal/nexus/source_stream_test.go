package nexus

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"
)

type labWriter func([]byte) (int, error)

func (f labWriter) Write(p []byte) (int, error) { return f(p) }

func TestStreamLabPayload(t *testing.T) {
	root := t.TempDir()
	data := bytes.Repeat([]byte("fixture"), 20000)
	for name, b := range map[string][]byte{"a": data, "b": []byte("last"), "empty": nil} {
		if err := os.WriteFile(filepath.Join(root, name), b, 0600); err != nil {
			t.Fatal(err)
		}
	}
	ctx := context.Background()
	budget := RestoreBudget{Entries: 3, TotalBytes: uint64(len(data) + 4), FileBytes: uint64(len(data))}
	plan, err := PlanLabSources(ctx, root, []Entry{{Path: "b"}, {Path: "empty"}, {Path: "a"}}, budget)
	if err != nil {
		t.Fatal(err)
	}
	entries, err := plan.LabContentManifest(ctx)
	if err != nil {
		t.Fatal(err)
	}
	expected := sha256.Sum256(append([]byte("last"), data...))
	for _, name := range []string{"complete", "wrong-digest", "reordered", "budget", "omitted", "cancelled", "late-cancel", "short-write", "write-error", "nil-sink"} {
		t.Run(name, func(t *testing.T) {
			c, cancel := context.WithCancel(ctx)
			defer cancel()
			es := append([]ContentEntry(nil), entries...)
			b := budget
			h := sha256.New()
			calls := 0
			count := 0
			var w io.Writer = labWriter(func(p []byte) (int, error) {
				calls++
				count += len(p)
				if len(p) > LabStreamBufferBytes {
					t.Fatal("oversized chunk")
				}
				switch name {
				case "late-cancel":
					cancel()
				case "short-write":
					return len(p) - 1, nil
				case "write-error":
					return 0, errors.New("fixture")
				}
				return h.Write(p)
			})
			switch name {
			case "wrong-digest":
				es[2].Digest[0] ^= 1
			case "reordered":
				es[0], es[2] = es[2], es[0]
			case "budget":
				b.TotalBytes--
			case "omitted":
				es = es[:2]
			case "cancelled":
				cancel()
			case "nil-sink":
				w = nil
			}
			err := plan.StreamLabPayload(c, es, b, w)
			if name == "complete" {
				if err != nil || count != len(data)+4 || calls < 3 || !bytes.Equal(h.Sum(nil), expected[:]) {
					t.Fatal(err, count, calls)
				}
			} else if err == nil {
				t.Fatal("invalid stream succeeded")
			}
			switch name {
			case "reordered", "budget", "omitted", "cancelled", "nil-sink":
				if calls != 0 {
					t.Fatal("premature write")
				}
			}
		})
	}
	if got, err := os.ReadFile(filepath.Join(root, "a")); err != nil || !bytes.Equal(got, data) {
		t.Fatal("source changed", err)
	}
}

func BenchmarkStreamLabPayload(b *testing.B) {
	for _, size := range []int64{1 << 20, 16 << 20, 64 << 20} {
		b.Run(map[int64]string{1 << 20: "1MiB", 16 << 20: "16MiB", 64 << 20: "64MiB"}[size], func(b *testing.B) {
			root := b.TempDir()
			f, err := os.Create(filepath.Join(root, "fixture"))
			if err != nil {
				b.Fatal(err)
			}
			if err = f.Truncate(size); err != nil {
				b.Fatal(err)
			}
			if err = f.Close(); err != nil {
				b.Fatal(err)
			}
			ctx := context.Background()
			budget := RestoreBudget{Entries: 1, TotalBytes: uint64(size), FileBytes: uint64(size)}
			plan, err := PlanLabSources(ctx, root, []Entry{{Path: "fixture"}}, budget)
			if err != nil {
				b.Fatal(err)
			}
			entries, err := plan.LabContentManifest(ctx)
			if err != nil {
				b.Fatal(err)
			}
			b.SetBytes(size)
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				if err := plan.StreamLabPayload(ctx, entries, budget, io.Discard); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
