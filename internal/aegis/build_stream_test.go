package aegis

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"io"
	"testing"

	"github.com/claytonralph/Eva-Galaxy-Vault/internal/nexus"
)

type streamFixtureWriter func([]byte) (int, error)

func (f streamFixtureWriter) Write(p []byte) (int, error) { return f(p) }

func TestWriteLabTranscript(t *testing.T) {
	data := bytes.Repeat([]byte("public fixture"), 90000)
	for _, name := range []string{"complete", "empty", "short-source", "extra-source", "digest", "budget", "cancel-before", "cancel-during", "header-failure", "record-failure", "terminal-failure", "nil-destination"} {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			key := make([]byte, 32)
			if _, err := rand.Read(key); err != nil {
				t.Fatal(err)
			}
			defer clear(key)
			payload := data
			if name == "empty" {
				payload = nil
			}
			entry := nexus.ContentEntry{PlannedEntry: nexus.PlannedEntry{Entry: nexus.Entry{Path: "fixture"}, Bytes: uint64(len(payload))}, Digest: sha256.Sum256(payload)}
			budget := nexus.RestoreBudget{Entries: 1, TotalBytes: entry.Bytes, FileBytes: entry.Bytes}
			input := payload
			switch name {
			case "short-source":
				input = payload[:len(payload)-1]
			case "extra-source":
				input = append(bytes.Clone(payload), 0)
			case "digest":
				entry.Digest[0] ^= 1
			case "budget":
				budget.TotalBytes--
			case "cancel-before":
				cancel()
			}
			var wire bytes.Buffer
			calls := 0
			var dst io.Writer = streamFixtureWriter(func(p []byte) (int, error) {
				calls++
				if len(p) > maxRecordBytes+recordOverhead {
					t.Fatal("oversized record write")
				}
				if name == "header-failure" || (name == "record-failure" && calls == 3) || (name == "terminal-failure" && calls == 7) {
					return 0, io.ErrClosedPipe
				}
				if name == "cancel-during" && calls == 3 {
					cancel()
				}
				return wire.Write(p)
			})
			if name == "nil-destination" {
				dst = nil
			}
			entries := []nexus.ContentEntry{entry}
			evidence, err := WriteLabTranscript(ctx, bytes.NewReader(input), dst, key, entries, budget)
			if name == "complete" || name == "empty" {
				if err != nil || evidence.CiphertextSHA256 != sha256.Sum256(wire.Bytes()) || evidence.PlaintextBytes != uint64(len(payload)) {
					t.Fatal(evidence, err)
				}
				checked, err := VerifyLabMappedTranscript(ctx, bytes.NewReader(wire.Bytes()), key, entries, budget)
				if err != nil || checked != evidence {
					t.Fatal(checked, err)
				}
				plain, checked, err := OpenLabMappedTranscript(ctx, bytes.NewReader(wire.Bytes()), key, entries, budget, evidence.CiphertextSHA256)
				defer clear(plain)
				if err != nil || checked != evidence || !bytes.Equal(plain, payload) {
					t.Fatal(checked, err)
				}
			} else {
				if err == nil || evidence != (TranscriptEvidence{}) {
					t.Fatal(evidence, err)
				}
				if _, err := VerifyLabMappedTranscript(context.Background(), bytes.NewReader(wire.Bytes()), key, entries, budget); err == nil {
					t.Fatal("partial output accepted")
				}
				if (name == "budget" || name == "cancel-before" || name == "nil-destination") && calls != 0 {
					t.Fatal("premature write", calls)
				}
			}
		})
	}
}
