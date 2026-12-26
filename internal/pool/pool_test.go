// Copyright (c) 2026 Terry PASSAVE. Tous droits réservés.

package pool

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
)

func TestRunCoversEveryIndexWithinTheBound(t *testing.T) {
	const n, workers = 500, 7
	seen := make([]atomic.Int32, n)
	var running, peak atomic.Int32

	err := Run(context.Background(), n, workers, func(i int) {
		now := running.Add(1)
		for {
			old := peak.Load()
			if now <= old || peak.CompareAndSwap(old, now) {
				break
			}
		}
		seen[i].Add(1)
		running.Add(-1)
	})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	for i := range seen {
		if got := seen[i].Load(); got != 1 {
			t.Fatalf("indice %d traité %d fois", i, got)
		}
	}
	if peak.Load() > workers {
		t.Errorf("%d appels simultanés, plafond %d", peak.Load(), workers)
	}
}

func TestRunStopsOnCancel(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	var calls atomic.Int32
	err := Run(ctx, 1000, 2, func(int) {
		if calls.Add(1) == 3 {
			cancel()
		}
	})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v, attendu context.Canceled", err)
	}
	if calls.Load() > 10 {
		t.Errorf("%d appels après une annulation au troisième", calls.Load())
	}
}

func TestRunWithNothingToDo(t *testing.T) {
	if err := Run(context.Background(), 0, 0, func(int) { t.Error("appel inattendu") }); err != nil {
		t.Fatal(err)
	}
}
