// Copyright (c) 2026 Terry PASSAVE. Tous droits réservés.

package console

import (
	"fmt"
	"io"
	"os"
	"sync/atomic"
	"time"
)

// Progress shows how far a run got, on a terminal only.
type Progress struct {
	done atomic.Int64
	stop chan struct{}
	idle chan struct{}
}

// quiet is the delay under which a run shows nothing: a line that appears and
// vanishes at once only distracts.
const quiet = time.Second

// StartProgress begins the count towards total. Outside a terminal it counts
// without writing anything.
func StartProgress(w io.Writer, total int, noun string) *Progress {
	p := &Progress{stop: make(chan struct{}), idle: make(chan struct{})}
	terminal := false
	restore := func() {}
	if f, ok := w.(*os.File); ok {
		terminal, _, restore = openTerminal(f)
	}
	go func() {
		defer close(p.idle)
		defer restore()
		if !terminal {
			return
		}
		start := time.Now()
		tick := time.NewTicker(quiet / 4)
		defer tick.Stop()
		last := 0
		for {
			select {
			case <-p.stop:
				if last > 0 {
					fmt.Fprintf(w, "\r%*s\r", last, "")
				}
				return
			case <-tick.C:
				if elapsed := time.Since(start); elapsed >= quiet {
					line := fmt.Sprintf("%d sur %d %s, %d s", min(p.done.Load(), int64(total)), total, noun, int(elapsed.Seconds()))
					fmt.Fprintf(w, "\r%-*s", last, line)
					last = Width(line)
				}
			}
		}
	}()
	return p
}

// Step records one finished probe.
func (p *Progress) Step() { p.done.Add(1) }

// End erases the line and waits until it is gone.
func (p *Progress) End() {
	close(p.stop)
	<-p.idle
}
