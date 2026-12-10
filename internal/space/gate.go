package space

import (
	"context"
	"errors"
	"sync"
)

var ErrBusy = errors.New("staging capacity gate busy")

// Gate serializes participating staging operations across all destinations.
// This conservative process-local policy deliberately does not infer volume
// identity. Hold the returned lease through operation cleanup. External writers
// and callers bypassing this gate remain outside its accounting. Do not copy.
type Gate struct {
	mu     sync.Mutex
	active bool
}

func (g *Gate) Try(ctx context.Context, parent string, d Demand) (Report, func(), error) {
	return g.try(ctx, parent, d, Check)
}

func (g *Gate) try(ctx context.Context, parent string, d Demand, check func(context.Context, string, Demand) (Report, error)) (Report, func(), error) {
	if g == nil || ctx == nil || ctx.Err() != nil || check == nil {
		return Report{}, nil, ErrObservation
	}
	g.mu.Lock()
	if g.active {
		g.mu.Unlock()
		return Report{}, nil, ErrBusy
	}
	g.active = true
	g.mu.Unlock()
	var once sync.Once
	release := func() { once.Do(func() { g.mu.Lock(); g.active = false; g.mu.Unlock() }) }
	admitted := false
	defer func() {
		if !admitted {
			release()
		}
	}()
	report, err := check(ctx, parent, d)
	if err != nil {
		return report, nil, err
	}
	if ctx.Err() != nil {
		return Report{}, nil, ErrObservation
	}
	admitted = true
	return report, release, nil
}
