package main

import (
	"sync"
	"time"
)

// batcher collects items and passes them on together, in order, no more often
// than once per gap. Telling the UI about each of a thousand requests by itself
// would keep it busy with nothing else.
type batcher[T any] struct {
	gap time.Duration
	out func([]T)

	outMu sync.Mutex // held while passing on, which keeps batches in order

	mu    sync.Mutex
	items []T
	timed bool // a flush is due
}

func (b *batcher[T]) add(items ...T) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.items = append(b.items, items...)
	if !b.timed {
		b.timed = true
		time.AfterFunc(b.gap, b.flush)
	}
}

// flush passes on what is there now. Everything added before has been passed on
// when it returns.
func (b *batcher[T]) flush() {
	b.outMu.Lock()
	defer b.outMu.Unlock()
	b.mu.Lock()
	items := b.items
	b.items, b.timed = nil, false
	b.mu.Unlock()
	if len(items) > 0 {
		b.out(items)
	}
}
