package bounded

import (
	"bytes"
	"context"
	"crypto/sha256"
	"io"
	"testing"
)

func TestCopyExactDigest(t *testing.T) {
	data := bytes.Repeat([]byte("public fixture"), 5000)
	for _, name := range []string{"complete", "empty", "short", "extra", "digest", "negative-size", "nil-source", "nil-destination", "cancelled", "cancel-during", "short-write", "write-error"} {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			payload := data
			if name == "empty" {
				payload = nil
			}
			size, digest := int64(len(payload)), sha256.Sum256(payload)
			var source io.Reader = bytes.NewReader(payload)
			var out bytes.Buffer
			calls := 0
			var dst io.Writer = writeFixture(func(p []byte) (int, error) {
				calls++
				if len(p) > 32<<10 {
					t.Fatal("oversized replay chunk")
				}
				switch name {
				case "cancel-during":
					cancel()
				case "short-write":
					return len(p) - 1, nil
				case "write-error":
					return 0, io.ErrClosedPipe
				}
				return out.Write(p)
			})
			switch name {
			case "short":
				source = bytes.NewReader(data[:len(data)-1])
			case "extra":
				source = io.MultiReader(bytes.NewReader(data), bytes.NewReader([]byte{0}))
			case "digest":
				digest[0] ^= 1
			case "negative-size":
				size = -1
			case "nil-source":
				source = nil
			case "nil-destination":
				dst = nil
			case "cancelled":
				cancel()
			}
			err := CopyExactDigest(ctx, source, dst, size, digest)
			if name == "complete" || name == "empty" {
				if err != nil || !bytes.Equal(out.Bytes(), payload) {
					t.Fatal(err, out.Len())
				}
			} else if err == nil {
				t.Fatal("invalid replay accepted")
			}
			if (name == "negative-size" || name == "nil-source" || name == "nil-destination" || name == "cancelled") && calls != 0 {
				t.Fatal("premature write")
			}
		})
	}
}
