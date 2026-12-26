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

// Le premier appel attend l'annulation que le second déclenche: les deux
// travailleurs sont donc occupés, et aucun troisième appel n'est possible.
func TestRunStopsOnCancel(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var calls atomic.Int32
	err := Run(ctx, 1000, 2, func(i int) {
		calls.Add(1)
		if i == 0 {
			<-ctx.Done()
			return
		}
		cancel()
	})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v, attendu context.Canceled", err)
	}
	if got := calls.Load(); got != 2 {
		t.Errorf("%d appels, attendu 2: du travail a été distribué après l'annulation", got)
	}
}

func TestRunWithNothingToDo(t *testing.T) {
	if err := Run(context.Background(), 0, 0, func(int) { t.Error("appel inattendu") }); err != nil {
		t.Fatal(err)
	}
}
