package space

import (
	"context"
	"errors"
	"sync"
	"testing"
)

func TestGate(t *testing.T) {
	ctx := context.Background()
	ok := func(context.Context, string, Demand) (Report, error) { return Report{100, 10}, nil }
	for _, name := range []string{"exclusive", "observation-error", "cancelled", "panic", "concurrent-release", "concurrent-admission", "native"} {
		t.Run(name, func(t *testing.T) {
			g := new(Gate)
			switch name {
			case "exclusive":
				_, release, err := g.try(ctx, "one", Demand{}, ok)
				if err != nil {
					t.Fatal(err)
				}
				defer release()
				_, r, err := g.try(ctx, "two", Demand{}, func(context.Context, string, Demand) (Report, error) {
					t.Fatal("unexpected observation")
					return Report{}, nil
				})
				if !errors.Is(err, ErrBusy) || r != nil {
					t.Fatal(err)
				}
				release()
			case "observation-error":
				_, r, err := g.try(ctx, "one", Demand{}, func(context.Context, string, Demand) (Report, error) { return Report{}, ErrCapacity })
				if !errors.Is(err, ErrCapacity) || r != nil {
					t.Fatal(err)
				}
			case "cancelled":
				c, cancel := context.WithCancel(ctx)
				defer cancel()
				_, r, err := g.try(c, "one", Demand{}, func(context.Context, string, Demand) (Report, error) { cancel(); return Report{}, nil })
				if err == nil || r != nil {
					t.Fatal(err)
				}
			case "panic":
				func() {
					defer func() {
						if recover() != "fixture" {
							t.Error("panic not propagated")
						}
					}()
					g.try(ctx, "one", Demand{}, func(context.Context, string, Demand) (Report, error) { panic("fixture") })
				}()
			case "concurrent-release":
				_, r, e := g.try(ctx, "one", Demand{}, ok)
				if e != nil {
					t.Fatal(e)
				}
				var wg sync.WaitGroup
				for i := 0; i < 32; i++ {
					wg.Add(1)
					go func() { defer wg.Done(); r() }()
				}
				wg.Wait()
			case "concurrent-admission":
				// Hold the first observation open while independent callers contend.
				entered, proceed := make(chan struct{}), make(chan struct{})
				done := make(chan error, 1)
				go func() {
					_, release, err := g.try(ctx, "first", Demand{}, func(context.Context, string, Demand) (Report, error) {
						close(entered)
						<-proceed
						return Report{100, 10}, nil
					})
					if release != nil {
						release()
					}
					done <- err
				}()
				<-entered
				var wg sync.WaitGroup
				for i := 0; i < 32; i++ {
					wg.Add(1)
					go func() {
						defer wg.Done()
						_, r, e := g.try(ctx, "other", Demand{}, ok)
						if !errors.Is(e, ErrBusy) || r != nil {
							t.Error("competing admission", e)
							if r != nil {
								r()
							}
						}
					}()
				}
				wg.Wait()
				close(proceed)
				if e := <-done; e != nil {
					t.Fatal(e)
				}
			case "native":
				_, r, e := g.Try(ctx, t.TempDir(), Demand{StagingBytes: 1})
				if e != nil {
					t.Fatal(e)
				}
				r()
			}
			_, r, e := g.try(ctx, "again", Demand{}, ok)
			if e != nil {
				t.Fatal(e)
			}
			r()
		})
	}
}
