package nexus

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"testing"
)

func TestReadLabPayload(t *testing.T) {
	root := t.TempDir()
	if err := os.Mkdir(filepath.Join(root, "dir"), 0700); err != nil {
		t.Fatal(err)
	}
	for name, data := range map[string]string{"dir/a": "first", "empty": "", "second": "last"} {
		if err := os.WriteFile(filepath.Join(root, filepath.FromSlash(name)), []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
	}
	ctx := context.Background()
	budget := RestoreBudget{Entries: 4, TotalBytes: 9, FileBytes: 5}
	plan, err := PlanLabSources(ctx, root, []Entry{{Path: "second"}, {Path: "dir", Directory: true}, {Path: "dir/a"}, {Path: "empty"}}, budget)
	if err != nil {
		t.Fatal(err)
	}
	manifest, err := plan.LabContentManifest(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"manifest-order", "wrong-digest", "reordered", "omitted", "budget", "cancelled"} {
		t.Run(name, func(t *testing.T) {
			entries := append([]ContentEntry(nil), manifest...)
			b := budget
			c, cancel := context.WithCancel(ctx)
			defer cancel()
			switch name {
			case "wrong-digest":
				entries[2].Digest[0] ^= 1
			case "reordered":
				entries[0], entries[2] = entries[2], entries[0]
			case "omitted":
				entries = entries[:3]
			case "budget":
				b.TotalBytes--
			case "cancelled":
				cancel()
			}
			out, err := plan.ReadLabPayload(c, entries, b)
			if name == "manifest-order" {
				if err != nil || !bytes.Equal(out, []byte("lastfirst")) {
					t.Fatal(err, out)
				}
				clear(out)
			} else if err == nil || out != nil {
				t.Fatal("partial or invalid payload returned", err)
			}
		})
	}
}
