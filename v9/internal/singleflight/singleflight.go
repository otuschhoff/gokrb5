// Package singleflight suppresses duplicate concurrent calls for the same key
// while respecting each caller's context cancellation independently.
package singleflight

import (
	"context"
	"fmt"
	"sync"
)

type call[V any] struct {
	done     chan struct{}
	val      V
	err      error
	panicked bool
	panicVal any
	waiters  int
	cancel   context.CancelFunc
}

// Group coalesces concurrent executions of fn keyed by K.
type Group[K comparable, V any] struct {
	mu    sync.Mutex
	calls map[K]*call[V]
}

// Do executes fn once for all concurrent callers sharing key and returns the
// shared result. Cancelling one caller's ctx unblocks that caller without
// cancelling the shared execution unless all active callers have cancelled.
//
//nolint:ireturn // Generic singleflight returns the caller's value type V.
func (g *Group[K, V]) Do(ctx context.Context, key K, fn func(context.Context) (V, error)) (V, error) {
	var zero V
	if err := ctx.Err(); err != nil {
		return zero, fmt.Errorf("singleflight cancelled before start: %w", err)
	}

	c := g.joinOrStart(ctx, key, fn)
	select {
	case <-c.done:
		if c.panicked {
			panic(c.panicVal)
		}
		return c.val, c.err
	case <-ctx.Done():
		g.leave(key, c)
		return zero, fmt.Errorf("singleflight wait cancelled: %w", ctx.Err())
	}
}

func (g *Group[K, V]) joinOrStart(
	ctx context.Context,
	key K,
	fn func(context.Context) (V, error),
) *call[V] {
	g.mu.Lock()
	if g.calls == nil {
		g.calls = make(map[K]*call[V])
	}
	if c, ok := g.calls[key]; ok {
		c.waiters++
		g.mu.Unlock()
		return c
	}

	// #nosec G118 -- cancel is stored on call and invoked unconditionally in run() or leave().
	flightCtx, cancel := context.WithCancel(context.WithoutCancel(ctx))
	c := &call[V]{
		done:    make(chan struct{}),
		waiters: 1,
		cancel:  cancel,
	}
	g.calls[key] = c
	g.mu.Unlock()

	go g.run(flightCtx, key, c, fn)
	return c
}

func (g *Group[K, V]) run(
	flightCtx context.Context,
	key K,
	c *call[V],
	fn func(context.Context) (V, error),
) {
	defer func() {
		if r := recover(); r != nil {
			c.panicked = true
			c.panicVal = r
		}
		g.mu.Lock()
		if g.calls[key] == c {
			delete(g.calls, key)
		}
		g.mu.Unlock()
		c.cancel()
		close(c.done)
	}()
	c.val, c.err = fn(flightCtx)
}

func (g *Group[K, V]) leave(key K, c *call[V]) {
	g.mu.Lock()
	c.waiters--
	shouldCancel := c.waiters == 0
	if shouldCancel && g.calls[key] == c {
		delete(g.calls, key)
	}
	g.mu.Unlock()
	if shouldCancel {
		c.cancel()
	}
}
