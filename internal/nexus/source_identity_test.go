package nexus

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

func TestLabSourceIdentity(t *testing.T) {
	for _, name := range []string{"explicit-file", "expanded-file", "replaced-root"} {
		t.Run(name, func(t *testing.T) {
			parent := t.TempDir()
			root := filepath.Join(parent, "root")
			if err := os.Mkdir(root, 0700); err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(root, "file")
			data := []byte("public fixture")
			if err := os.WriteFile(path, data, 0600); err != nil {
				t.Fatal(err)
			}
			ctx := context.Background()
			budget := RestoreBudget{Entries: 1, TotalBytes: uint64(len(data)), FileBytes: uint64(len(data))}
			planner := PlanLabSources
			if name == "expanded-file" {
				planner = PlanLabSelection
			}
			p, err := planner(ctx, root, []Entry{{Path: "file"}}, budget)
			if err != nil {
				t.Fatal(err)
			}
			if err := p.Recheck(ctx); err != nil {
				t.Fatal(err)
			}
			if name == "replaced-root" {
				if err := os.Rename(root, filepath.Join(parent, "original")); err != nil {
					t.Fatal(err)
				}
				if err := os.Mkdir(root, 0700); err != nil {
					t.Fatal(err)
				}
			} else if err := os.Rename(path, filepath.Join(root, "original")); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(path, data, 0600); err != nil {
				t.Fatal(err)
			}
			if err := os.Chtimes(path, p.info[0].ModTime(), p.info[0].ModTime()); err != nil {
				t.Fatal(err)
			}
			if err := p.Recheck(ctx); err == nil {
				t.Fatal("replacement accepted")
			}
			if manifest, err := p.LabContentManifest(ctx); err == nil || manifest != nil {
				t.Fatal("replacement admitted to manifest")
			}
		})
	}
}
