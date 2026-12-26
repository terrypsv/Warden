// Copyright (c) 2026 Terry PASSAVE. Tous droits réservés.

// Package pool runs a bounded number of workers over a known amount of work,
// and holds the ceilings that keep an oversized input from exhausting the
// machine Warden runs on.
package pool

import (
	"context"
	"sync"
	"sync/atomic"
)

const (
	// MaxChecks caps the probes of a single run. It leaves room for the full
	// port range against one zone, and refuses the same range crossed with
	// every zone, which is nearly always a typo.
	MaxChecks = 100_000
	// MaxWorkers caps concurrent probes. Beyond it the machine runs out of
	// file descriptors and probes fail for a reason unrelated to filtering.
	MaxWorkers = 1024
)

// Run calls fn once for every index in [0, n) from at most workers
// goroutines. It stops handing out work once ctx is done, waits for the calls
// already started, then returns the context error: the caller must then treat
// its results as incomplete.
func Run(ctx context.Context, n, workers int, fn func(int)) error {
	workers = max(1, min(workers, MaxWorkers, n))

	var next atomic.Int64
	var wg sync.WaitGroup
	for range workers {
		wg.Go(func() {
			for ctx.Err() == nil {
				i := int(next.Add(1)) - 1
				if i >= n {
					return
				}
				fn(i)
			}
		})
	}
	wg.Wait()
	return ctx.Err()
}
