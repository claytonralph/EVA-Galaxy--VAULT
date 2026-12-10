package nexus

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"
)

func TestLabRestorationStageBoundary(t *testing.T) {
	data := []byte("public fixture")
	digest := sha256.Sum256(data)
	meta := binary.BigEndian.AppendUint32([]byte("NMX2"), 1)
	meta = append(meta, 0)
	meta = binary.BigEndian.AppendUint16(meta, 4)
	meta = binary.BigEndian.AppendUint64(meta, uint64(len(data)))
	meta = append(meta, digest[:]...)
	meta = append(meta, "file"...)
	budget := RestoreBudget{Entries: 1, TotalBytes: uint64(len(data)), FileBytes: uint64(len(data))}
	for _, name := range []string{"complete", "incorrect-content", "occupied", "cancelled"} {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			parent := t.TempDir()
			dest := filepath.Join(parent, "restored")
			payload := bytes.Clone(data)
			switch name {
			case "incorrect-content":
				payload[0] ^= 1
			case "occupied":
				if err := os.WriteFile(dest, []byte("preserve"), 0600); err != nil {
					t.Fatal(err)
				}
			case "cancelled":
				cancel()
			}
			result, err := PublishLabTree(ctx, parent, "restored", bytes.NewReader(meta), bytes.NewReader(payload), budget)
			if result.Residue != "" {
				t.Fatal(result, err)
			}
			if name == "complete" {
				if err != nil || !result.Published {
					t.Fatal(result, err)
				}
				got, err := os.ReadFile(filepath.Join(dest, "file"))
				if err != nil || !bytes.Equal(got, data) {
					t.Fatal(err)
				}
			} else if err == nil || result.Published {
				t.Fatal(result, err)
			}
			if name == "occupied" {
				got, err := os.ReadFile(dest)
				if err != nil || string(got) != "preserve" {
					t.Fatal(err)
				}
			}
			list, err := os.ReadDir(parent)
			if err != nil {
				t.Fatal(err)
			}
			want := 0
			if name == "complete" || name == "occupied" {
				want = 1
			}
			if len(list) != want {
				t.Fatal(list)
			}
		})
	}
}
