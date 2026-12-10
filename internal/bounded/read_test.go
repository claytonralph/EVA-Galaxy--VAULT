package bounded

import (
	"context"
	"errors"
	"io"
	"strings"
	"testing"
)

type readFunc func([]byte) (int, error)

func (f readFunc) Read(p []byte) (int, error) { return f(p) }

func TestReadPolicy(t *testing.T) {
	ctx := context.Background()
	broken := errors.New("synthetic read fault")
	calls := 0
	stalled := readFunc(func([]byte) (int, error) { calls++; return 0, nil })
	if n, e := (Reader{ctx, stalled}).Read(make([]byte, 1)); n != 0 || !errors.Is(e, io.ErrNoProgress) || calls != 16 {
		t.Fatal("stall budget")
	}
	for _, tc := range []struct {
		name   string
		source io.Reader
		want   error
	}{
		{"negative count", readFunc(func([]byte) (int, error) { return -1, nil }), io.ErrUnexpectedEOF},
		{"excess count", readFunc(func([]byte) (int, error) { return 9, nil }), io.ErrUnexpectedEOF},
		{"partial fault", readFunc(func(p []byte) (int, error) { p[0] = 1; return 1, broken }), broken},
		{"nil source", nil, io.ErrUnexpectedEOF},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if n, e := (Reader{ctx, tc.source}).Read(make([]byte, 1)); n != 0 || !errors.Is(e, tc.want) {
				t.Fatal(n, e)
			}
		})
	}
	c, cancel := context.WithCancel(ctx)
	cancel()
	if n, e := (Reader{c, stalled}).Read(make([]byte, 1)); n != 0 || !errors.Is(e, context.Canceled) || calls != 16 {
		t.Fatal("cancelled reader invoked")
	}
	c, cancel = context.WithCancel(ctx)
	if n, e := (Reader{c, readFunc(func(p []byte) (int, error) { cancel(); p[0] = 1; return 1, nil })}).Read(make([]byte, 1)); n != 0 || !errors.Is(e, context.Canceled) {
		t.Fatal("post-read cancellation")
	}
	calls = 0
	retry := readFunc(func(p []byte) (int, error) {
		calls++
		if calls < 3 {
			return 0, nil
		}
		p[0] = 'x'
		return 1, io.EOF
	})
	buf := make([]byte, 1)
	if n, e := io.ReadFull(Reader{ctx, retry}, buf); n != 1 || e != nil || buf[0] != 'x' {
		t.Fatal("short retry")
	}
	if n, e := (Reader{ctx, strings.NewReader("x")}).Read(nil); n != 0 || e != nil {
		t.Fatal("empty read")
	}
}
