package application

import (
	"context"
	"io"
	"strings"
	"testing"
	"time"
)

func TestLaboratoryControl(t *testing.T) {
	for _, input := range []string{"cancel\n", "", "unexpected\n", strings.Repeat("x", 4096)} {
		ctx, args, cancel := LaboratoryControl(context.Background(), []string{"--control-stdin", "demo"}, strings.NewReader(input))
		if len(args) != 1 || args[0] != "demo" {
			t.Fatal(args)
		}
		select {
		case <-ctx.Done():
		case <-time.After(time.Second):
			t.Fatal("control did not cancel")
		}
		cancel()
	}
	r, w := io.Pipe()
	defer r.Close()
	defer w.Close()
	ctx, args, cancel := LaboratoryControl(context.Background(), []string{"demo"}, r)
	defer cancel()
	if ctx.Err() != nil || len(args) != 1 || args[0] != "demo" {
		t.Fatal(args, ctx.Err())
	}
}
