package main

import (
	"bytes"
	"context"
	"errors"
	"io"
	"strings"
	"testing"
)

func TestPrototypeRoundTrip(t *testing.T) {
	var out, errOut bytes.Buffer
	if code := run(context.Background(), []string{"demo"}, &out, &errOut); code != 0 || errOut.Len() != 0 || !strings.Contains(out.String(), "DEMO PASSED") {
		t.Fatal(code, out.String(), errOut.String())
	}
	for _, s := range []string{"[1/6]", "[2/6]", "[3/6]", "[4/6]", "[5/6]", "[6/6]"} {
		if !strings.Contains(out.String(), s) {
			t.Fatal("missing stage", s)
		}
	}
}
func TestPrototypeRejectsArguments(t *testing.T) {
	var out, e bytes.Buffer
	if run(context.Background(), []string{"create", "user-files"}, &out, &e) != 2 || out.Len() != 0 {
		t.Fatal("unexpected operational route")
	}
}
func TestPrototypeCancelled(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	var out, e bytes.Buffer
	if run(ctx, nil, &out, &e) != 1 || strings.Contains(out.String(), "DEMO PASSED") {
		t.Fatal(out.String(), e.String())
	}
}
func TestPipeSource(t *testing.T) {
	for _, name := range []string{"complete", "early-consumer", "producer-error", "producer-panic"} {
		t.Run(name, func(t *testing.T) {
			err := pipeSource(func(w io.Writer) error {
				if name == "producer-panic" {
					panic("fixture")
				}
				if name == "producer-error" {
					return errors.New("fixture")
				}
				_, e := io.WriteString(w, "public fixture")
				return e
			}, func(r io.Reader) error {
				if name == "early-consumer" {
					return errors.New("fixture")
				}
				p, e := io.ReadAll(r)
				if name == "complete" && string(p) != "public fixture" {
					t.Fatal(string(p))
				}
				return e
			})
			if (err == nil) != (name == "complete") {
				t.Fatal(err)
			}
		})
	}
}
