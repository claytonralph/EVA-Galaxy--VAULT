package bounded

import (
	"context"
	"errors"
	"io"
	"testing"
)

type writeFixture func([]byte) (int, error)

func (f writeFixture) Write(p []byte) (int, error) { return f(p) }

func TestWriter(t *testing.T) {
	for _, name := range []string{"complete", "short", "negative", "oversized", "destination-error", "cancel-before", "cancel-during", "nil-context", "nil-destination", "empty"} {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			calls := 0
			w := &Writer{Context: ctx, Destination: writeFixture(func(p []byte) (int, error) {
				calls++
				switch name {
				case "short":
					return len(p) - 1, nil
				case "negative":
					return -1, nil
				case "oversized":
					return len(p) + 1, nil
				case "destination-error":
					return 0, io.ErrClosedPipe
				case "cancel-during":
					cancel()
				}
				return len(p), nil
			})}
			if name == "cancel-before" {
				cancel()
			}
			if name == "nil-context" {
				w.Context = nil
			}
			if name == "nil-destination" {
				w.Destination = nil
			}
			p := []byte("public fixture")
			if name == "empty" {
				p = nil
			}
			n, err := w.Write(p)
			if name == "complete" || name == "empty" {
				if err != nil || n != len(p) {
					t.Fatal(n, err)
				}
				if name == "empty" && calls != 0 {
					t.Fatal(calls)
				}
				return
			}
			if err == nil {
				t.Fatal("invalid write accepted")
			}
			before := calls
			if n, e := w.Write([]byte("again")); n != 0 || !errors.Is(e, err) || calls != before {
				t.Fatal(n, e, calls)
			}
			if (name == "cancel-before" || name == "nil-context" || name == "nil-destination") && calls != 0 {
				t.Fatal(calls)
			}
		})
	}
}
