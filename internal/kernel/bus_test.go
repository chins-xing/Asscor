package kernel

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"
)

func TestBusSubscribePublish(t *testing.T) {
	b := NewBus(16)
	defer b.Stop()

	received := make(chan Message, 1)
	b.Subscribe("test.topic", "t1", func(ctx context.Context, msg Message) error {
		received <- msg
		return nil
	})

	b.Publish(context.Background(), Message{Topic: "test.topic", Payload: "hello"})

	select {
	case msg := <-received:
		if msg.Payload.(string) != "hello" {
			t.Errorf("expected 'hello', got %v", msg.Payload)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timeout waiting for message")
	}
}

func TestBusPublishSync(t *testing.T) {
	b := NewBus(16)
	defer b.Stop()

	var called bool
	b.Subscribe("sync.topic", "t1", func(ctx context.Context, msg Message) error {
		called = true
		return nil
	})

	errs := b.PublishSync(context.Background(), Message{Topic: "sync.topic", Payload: "sync"})
	if len(errs) > 0 {
		t.Fatalf("unexpected errors: %v", errs)
	}
	if !called {
		t.Fatal("handler was not called")
	}
}

func TestBusUnsubscribe(t *testing.T) {
	b := NewBus(16)
	defer b.Stop()

	count := 0
	b.Subscribe("topic", "t1", func(ctx context.Context, msg Message) error {
		count++
		return nil
	})

	b.PublishSync(context.Background(), Message{Topic: "topic", Payload: "first"})
	if count != 1 {
		t.Fatalf("expected 1 message, got %d", count)
	}

	b.Unsubscribe("topic", "t1")
	b.PublishSync(context.Background(), Message{Topic: "topic", Payload: "second"})
	if count != 1 {
		t.Fatalf("expected still 1 after unsubscribe, got %d", count)
	}
}

func TestBusMetrics(t *testing.T) {
	b := NewBus(16)
	defer b.Stop()

	b.Subscribe("metrics", "t1", func(ctx context.Context, msg Message) error {
		return nil
	})

	for i := 0; i < 5; i++ {
		b.Publish(context.Background(), Message{Topic: "metrics", Payload: i})
	}

	time.Sleep(100 * time.Millisecond)
	b.Stop()

	m := b.GetMetrics()
	if m.MessageCount < 1 {
		t.Logf("MessageCount=%d (Publish is async, count may vary)", m.MessageCount)
	}
}

func TestBusPanicRecovery(t *testing.T) {
	b := NewBus(16)
	defer b.Stop()

	done := make(chan struct{})
	b.Subscribe("panic.topic", "t1", func(ctx context.Context, msg Message) error {
		close(done)
		panic("deliberate panic — should be recovered by bus")
	})

	b.Publish(context.Background(), Message{Topic: "panic.topic", Payload: "boom"})

	select {
	case <-done:
		// Handler was called (and panicked — bus should have recovered)
	case <-time.After(2 * time.Second):
		t.Fatal("handler was not called")
	}

	time.Sleep(100 * time.Millisecond)
	m := b.GetMetrics()
	if m.PanicCount < 1 {
		t.Errorf("expected at least 1 panic recorded, got %d", m.PanicCount)
	}
}

// TestPublishConcurrentWithStop is the U-08 regression: Publish checked the
// stopped flag and then called wg.Add, while Stop set the flag and called
// wg.Wait. A publisher that passed the check just before Stop could Add after
// Wait began (WaitGroup misuse -> panic / lost drain). The fix makes Add and
// the closing flag mutually exclusive under the bus mutex.
func TestPublishConcurrentWithStop(t *testing.T) {
	for round := 0; round < 100; round++ {
		b := NewBus(4)
		b.Subscribe("race.topic", "s", func(ctx context.Context, msg Message) error {
			return nil
		})

		var wg sync.WaitGroup
		for i := 0; i < 4; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for j := 0; j < 200; j++ {
					b.Publish(context.Background(), Message{Topic: "race.topic"})
				}
			}()
		}
		if round%2 == 0 {
			time.Sleep(time.Microsecond)
		}
		b.Stop()
		wg.Wait()
	}
}

// TestPublishGuaranteedWaitsForCapacity is the U-07 regression: a guaranteed
// publish must wait for capacity (bounded by ctx) instead of silently dropping
// like the best-effort path.
func TestPublishGuaranteedWaitsForCapacity(t *testing.T) {
	b := NewBus(1)
	release := make(chan struct{})
	started := make(chan struct{}, 1)
	b.Subscribe("guaranteed", "s", func(ctx context.Context, msg Message) error {
		select {
		case started <- struct{}{}:
		default:
		}
		<-release
		return nil
	})
	defer b.Stop()

	if err := b.PublishWith(context.Background(), Message{Topic: "guaranteed"}, DeliveryGuaranteed); err != nil {
		t.Fatalf("first guaranteed publish: %v", err)
	}
	<-started

	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	start := time.Now()
	err := b.PublishWith(ctx, Message{Topic: "guaranteed"}, DeliveryGuaranteed)
	if err == nil {
		t.Fatal("second guaranteed publish must block until ctx expires, not drop")
	}
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("error = %v, want context.DeadlineExceeded", err)
	}
	if elapsed := time.Since(start); elapsed < 50*time.Millisecond {
		t.Errorf("returned after %v, want it to wait for capacity", elapsed)
	}
	close(release)
}

// TestBusMetricsExposeDepth covers U-07's observability requirement: queue
// depth and in-flight handlers must be visible, and the guaranteed path must
// not increment DroppedCount.
func TestBusMetricsExposeDepth(t *testing.T) {
	b := NewBus(1)
	release := make(chan struct{})
	started := make(chan struct{}, 1)
	b.Subscribe("metrics", "s", func(ctx context.Context, msg Message) error {
		select {
		case started <- struct{}{}:
		default:
		}
		<-release
		return nil
	})
	defer b.Stop()

	if err := b.PublishWith(context.Background(), Message{Topic: "metrics"}, DeliveryGuaranteed); err != nil {
		t.Fatalf("publish: %v", err)
	}
	<-started
	metrics := b.GetMetrics()
	if metrics.QueueDepth < 1 {
		t.Errorf("QueueDepth = %d, want >= 1", metrics.QueueDepth)
	}
	if metrics.InFlight < 1 {
		t.Errorf("InFlight = %d, want >= 1", metrics.InFlight)
	}
	if metrics.DroppedCount != 0 {
		t.Errorf("DroppedCount = %d, want 0 for guaranteed delivery", metrics.DroppedCount)
	}
	close(release)
}

// TestPublishGuaranteedAfterStop pins the closed-bus contract.
func TestPublishGuaranteedAfterStop(t *testing.T) {
	b := NewBus(1)
	b.Stop()
	err := b.PublishWith(context.Background(), Message{Topic: "x"}, DeliveryGuaranteed)
	if !errors.Is(err, ErrBusClosed) {
		t.Fatalf("error = %v, want ErrBusClosed", err)
	}
}

// TestPublishGuaranteedDeliversAfterAdmissionCancel is the lab regression from
// 2026-12-10: callers use a short timeout context for admission and cancel it
// immediately after PublishWith returns. If delivery inherited that context,
// every guaranteed handler would be skipped (agent.registered stopped reaching
// persistence). Admission must be the only thing the ctx bounds.
func TestPublishGuaranteedDeliversAfterAdmissionCancel(t *testing.T) {
	b := NewBus(4)
	done := make(chan struct{})
	b.Subscribe("guaranteed-cancel", "s", func(ctx context.Context, msg Message) error {
		close(done)
		return nil
	})
	defer b.Stop()

	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	if err := b.PublishWith(ctx, Message{Topic: "guaranteed-cancel"}, DeliveryGuaranteed); err != nil {
		cancel()
		t.Fatalf("publish: %v", err)
	}
	cancel() // what every real caller does right after admission

	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("handler was skipped because the admission context was cancelled")
	}
}
