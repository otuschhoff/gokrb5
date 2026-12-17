package singleflight

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestGroupCoalescesConcurrentCallers(t *testing.T) {
	t.Parallel()

	var group Group[string, int]
	var runs atomic.Int32
	started := make(chan struct{})
	release := make(chan struct{})

	const callers = 8
	var wg sync.WaitGroup
	wg.Add(callers)
	results := make([]int, callers)
	errs := make([]error, callers)

	for i := range callers {
		go func(idx int) {
			defer wg.Done()
			results[idx], errs[idx] = group.Do(context.Background(), "k", func(context.Context) (int, error) {
				if runs.Add(1) == 1 {
					close(started)
				}
				<-release
				return 42, nil
			})
		}(i)
	}

	<-started
	time.Sleep(15 * time.Millisecond)
	close(release)
	wg.Wait()

	if got := runs.Load(); got != 1 {
		t.Fatalf("fn executed %d times, want 1", got)
	}
	for i := range callers {
		if errs[i] != nil || results[i] != 42 {
			t.Fatalf("caller %d = (%d, %v), want (42, nil)", i, results[i], errs[i])
		}
	}
}

func TestGroupIndependentCancellation(t *testing.T) {
	t.Parallel()

	var group Group[string, string]
	started := make(chan struct{})
	release := make(chan struct{})

	ctx1, cancel1 := context.WithCancel(context.Background())
	defer cancel1()

	errCh1 := make(chan error, 1)
	go func() {
		_, err := group.Do(ctx1, "k", func(flightCtx context.Context) (string, error) {
			close(started)
			select {
			case <-release:
				return "ok", nil
			case <-flightCtx.Done():
				return "", flightCtx.Err()
			}
		})
		errCh1 <- err
	}()

	<-started
	resCh2 := make(chan string, 1)
	errCh2 := make(chan error, 1)
	go func() {
		val, err := group.Do(context.Background(), "k", func(context.Context) (string, error) {
			return "unexpected", nil
		})
		resCh2 <- val
		errCh2 <- err
	}()

	time.Sleep(15 * time.Millisecond)
	cancel1()
	if err := <-errCh1; !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled caller err = %v, want context.Canceled", err)
	}

	close(release)
	if err := <-errCh2; err != nil {
		t.Fatalf("surviving caller err = %v, want nil", err)
	}
	if got := <-resCh2; got != "ok" {
		t.Fatalf("surviving caller result = %q, want %q", got, "ok")
	}
}

func TestGroupCancelsFlightWhenAllCallersCancel(t *testing.T) {
	t.Parallel()

	var group Group[string, string]
	started := make(chan struct{})
	flightCancelled := make(chan struct{})

	ctx, cancel := context.WithCancel(context.Background())
	errCh := make(chan error, 1)
	go func() {
		_, err := group.Do(ctx, "k", func(flightCtx context.Context) (string, error) {
			close(started)
			<-flightCtx.Done()
			close(flightCancelled)
			return "", flightCtx.Err()
		})
		errCh <- err
	}()

	<-started
	cancel()

	select {
	case <-flightCancelled:
	case <-time.After(time.Second):
		t.Fatal("shared flight was not cancelled after sole caller cancelled")
	}
	if err := <-errCh; !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v, want context.Canceled", err)
	}
}

func TestGroupPropagatesPanicAndCleansUp(t *testing.T) {
	t.Parallel()

	var group Group[string, int]
	var recovered any
	func() {
		defer func() { recovered = recover() }()
		_, _ = group.Do(context.Background(), "boom", func(context.Context) (int, error) {
			panic("flight exploded")
		})
	}()
	if recovered != "flight exploded" {
		t.Fatalf("recovered = %v, want %q", recovered, "flight exploded")
	}

	got, err := group.Do(context.Background(), "boom", func(context.Context) (int, error) {
		return 7, nil
	})
	if err != nil || got != 7 {
		t.Fatalf("subsequent call after panic = (%d, %v), want (7, nil)", got, err)
	}
}
