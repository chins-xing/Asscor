package kernel

import (
	"context"
	"fmt"
	"sync"
	"sync/atomic"
	"time"

	"github.com/chins-xing/asscor/internal/logger"
)

type Message struct {
	ID        string
	Topic     string
	Payload   interface{}
	Timestamp time.Time
	Source    string
}

type MessageHandler func(ctx context.Context, msg Message) error

type subscriber struct {
	id      string
	handler MessageHandler
}

type BusMetrics struct {
	PanicCount   int64
	ErrorCount   int64
	MessageCount int64
	DroppedCount int64
	// QueueDepth / InFlight expose how close the bus is to dropping: the
	// dispatch semaphore depth and the number of handlers holding a
	// concurrency slot (audit U-07).
	QueueDepth int
	InFlight   int
}

// DeliveryLevel defines what PublishWith does when the bus is saturated.
type DeliveryLevel int

const (
	// DeliveryBestEffort drops the message when the concurrency or dispatch
	// slots are full, and counts it in DroppedCount (historical behavior).
	DeliveryBestEffort DeliveryLevel = iota
	// DeliveryGuaranteed waits for capacity (bounded by the caller's context)
	// instead of dropping. Use it for events whose loss is data loss.
	DeliveryGuaranteed
)

// ErrBusClosed is returned by DeliveryGuaranteed publishes issued after Stop.
var ErrBusClosed = fmt.Errorf("bus: closed")

type Bus struct {
	mu            sync.RWMutex
	subscribers   map[string][]subscriber
	queueSize     int
	dispatchSem   chan struct{}
	maxGoroutines chan struct{}
	metrics       BusMetrics
	// closing is guarded by mu and is set before Stop drains the WaitGroup.
	// Publish takes the read lock, so wg.Add can never race with Stop's
	// wg.Wait (audit U-08).
	closing bool
	wg      sync.WaitGroup
}

func NewBus(queueSize int) *Bus {
	if queueSize <= 0 {
		queueSize = 256
	}
	maxG := 1024
	return &Bus{
		subscribers:   make(map[string][]subscriber),
		queueSize:     queueSize,
		dispatchSem:   make(chan struct{}, queueSize),
		maxGoroutines: make(chan struct{}, maxG),
	}
}

func (b *Bus) Subscribe(topic string, id string, handler MessageHandler) {
	b.mu.Lock()
	defer b.mu.Unlock()

	for _, sub := range b.subscribers[topic] {
		if sub.id == id {
			return
		}
	}

	b.subscribers[topic] = append(b.subscribers[topic], subscriber{
		id:      id,
		handler: handler,
	})
}

func (b *Bus) Unsubscribe(topic string, id string) {
	b.mu.Lock()
	defer b.mu.Unlock()

	subs := b.subscribers[topic]
	for i, sub := range subs {
		if sub.id == id {
			b.subscribers[topic] = append(subs[:i], subs[i+1:]...)
			return
		}
	}
}

func (b *Bus) UnsubscribeAll(id string) {
	b.mu.Lock()
	defer b.mu.Unlock()

	for topic, subs := range b.subscribers {
		filtered := subs[:0]
		for _, sub := range subs {
			if sub.id != id {
				filtered = append(filtered, sub)
			}
		}
		if len(filtered) == 0 {
			delete(b.subscribers, topic)
		} else {
			b.subscribers[topic] = filtered
		}
	}
}

func (b *Bus) Publish(ctx context.Context, msg Message) {
	_ = b.PublishWith(ctx, msg, DeliveryBestEffort)
}

// PublishWith publishes msg at the requested delivery level. BestEffort keeps
// the historical drop-and-count behavior; Guaranteed blocks until the bus has
// capacity for every subscriber and returns an error instead of silently
// dropping (audit U-07).
func (b *Bus) PublishWith(ctx context.Context, msg Message, level DeliveryLevel) error {
	if level == DeliveryGuaranteed {
		return b.publishGuaranteed(ctx, msg)
	}
	b.publishBestEffort(ctx, msg)
	return nil
}

func (b *Bus) publishBestEffort(ctx context.Context, msg Message) {
	b.mu.RLock()
	defer b.mu.RUnlock()
	if b.closing {
		return
	}
	subs := make([]subscriber, len(b.subscribers[msg.Topic]))
	copy(subs, b.subscribers[msg.Topic])

	atomic.AddInt64(&b.metrics.MessageCount, 1)

	for _, sub := range subs {
		select {
		case b.maxGoroutines <- struct{}{}:
		default:
			atomic.AddInt64(&b.metrics.DroppedCount, 1)
			logger.WithComponent("bus").Warn("max goroutines reached, dropping message",
				"subscriber", sub.id, "topic", msg.Topic)
			continue
		}
		b.wg.Add(1)
		go func(s subscriber) {
			acquired := false
			defer func() {
				<-b.maxGoroutines
				if acquired {
					<-b.dispatchSem
				}
				if r := recover(); r != nil {
					atomic.AddInt64(&b.metrics.PanicCount, 1)
					logger.WithComponent("bus").Error("subscriber panic", "subscriber", s.id, "topic", msg.Topic, "panic", r, "total_panics", atomic.LoadInt64(&b.metrics.PanicCount))
				}
				b.wg.Done()
			}()
			select {
			case b.dispatchSem <- struct{}{}:
				acquired = true
			default:
				atomic.AddInt64(&b.metrics.DroppedCount, 1)
				logger.WithComponent("bus").Warn("dispatch semaphore full, dropping message",
					"subscriber", s.id, "topic", msg.Topic,
					"queue_size", b.queueSize)
				return
			}
			select {
			case <-ctx.Done():
				return
			default:
				if err := s.handler(ctx, msg); err != nil {
					atomic.AddInt64(&b.metrics.ErrorCount, 1)
					logger.WithComponent("bus").Error("subscriber error", "subscriber", s.id, "topic", msg.Topic, "error", err)
				}
			}
		}(sub)
	}
}

// publishGuaranteed admits the message for every subscriber before returning:
// it waits for a concurrency slot and a dispatch slot per subscriber, bounded
// by ctx. Admission is all-or-nothing: if ctx expires (or the bus stops) no
// handler is started for this message, so the caller can persist/retry it
// without risking duplicate delivery (audit U-07).
func (b *Bus) publishGuaranteed(ctx context.Context, msg Message) error {
	if ctx == nil {
		ctx = context.Background()
	}
	b.mu.RLock()
	if b.closing {
		b.mu.RUnlock()
		return ErrBusClosed
	}
	subs := make([]subscriber, len(b.subscribers[msg.Topic]))
	copy(subs, b.subscribers[msg.Topic])
	b.mu.RUnlock()

	atomic.AddInt64(&b.metrics.MessageCount, 1)
	if len(subs) == 0 {
		return nil
	}

	acquiredGoroutines := 0
	acquiredDispatch := 0
	release := func() {
		for i := 0; i < acquiredDispatch; i++ {
			<-b.dispatchSem
		}
		for i := 0; i < acquiredGoroutines; i++ {
			<-b.maxGoroutines
		}
	}
	for range subs {
		select {
		case b.maxGoroutines <- struct{}{}:
			acquiredGoroutines++
		case <-ctx.Done():
			release()
			return ctx.Err()
		}
	}
	for range subs {
		select {
		case b.dispatchSem <- struct{}{}:
			acquiredDispatch++
		case <-ctx.Done():
			release()
			return ctx.Err()
		}
	}

	b.mu.RLock()
	if b.closing {
		b.mu.RUnlock()
		release()
		return ErrBusClosed
	}
	b.wg.Add(len(subs))
	b.mu.RUnlock()

	// ctx bounds admission only: the caller cancels it as soon as PublishWith
	// returns, so delivery must not inherit its cancellation (otherwise every
	// guaranteed handler would be skipped — observed in the lab 2026-12-10).
	deliverCtx := context.WithoutCancel(ctx)

	for _, sub := range subs {
		go func(s subscriber) {
			defer func() {
				<-b.maxGoroutines
				<-b.dispatchSem
				if r := recover(); r != nil {
					atomic.AddInt64(&b.metrics.PanicCount, 1)
					logger.WithComponent("bus").Error("subscriber panic", "subscriber", s.id, "topic", msg.Topic, "panic", r, "total_panics", atomic.LoadInt64(&b.metrics.PanicCount))
				}
				b.wg.Done()
			}()
			if err := s.handler(deliverCtx, msg); err != nil {
				atomic.AddInt64(&b.metrics.ErrorCount, 1)
				logger.WithComponent("bus").Error("subscriber error", "subscriber", s.id, "topic", msg.Topic, "error", err)
			}
		}(sub)
	}
	return nil
}

func (b *Bus) PublishSync(ctx context.Context, msg Message) []error {
	b.mu.RLock()
	subs := make([]subscriber, len(b.subscribers[msg.Topic]))
	copy(subs, b.subscribers[msg.Topic])
	b.mu.RUnlock()

	errs := make([]error, 0)
	for _, sub := range subs {
		if err := b.invokeHandler(sub, ctx, msg); err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", sub.id, err))
		}
	}
	return errs
}

// invokeHandler calls a subscriber handler with panic recovery, returning the
// handler error or a wrapped panic error so a panicking subscriber cannot
// propagate into the publisher's goroutine.
func (b *Bus) invokeHandler(sub subscriber, ctx context.Context, msg Message) (err error) {
	defer func() {
		if r := recover(); r != nil {
			atomic.AddInt64(&b.metrics.PanicCount, 1)
			logger.WithComponent("bus").Error("subscriber panic (sync)", "subscriber", sub.id, "topic", msg.Topic, "panic", r)
			err = fmt.Errorf("subscriber %s panicked: %v", sub.id, r)
		}
	}()
	return sub.handler(ctx, msg)
}

func (b *Bus) SubscriberCount(topic string) int {
	b.mu.RLock()
	defer b.mu.RUnlock()
	return len(b.subscribers[topic])
}

func (b *Bus) GetMetrics() BusMetrics {
	return BusMetrics{
		PanicCount:   atomic.LoadInt64(&b.metrics.PanicCount),
		ErrorCount:   atomic.LoadInt64(&b.metrics.ErrorCount),
		MessageCount: atomic.LoadInt64(&b.metrics.MessageCount),
		DroppedCount: atomic.LoadInt64(&b.metrics.DroppedCount),
		QueueDepth:   len(b.dispatchSem),
		InFlight:     len(b.maxGoroutines),
	}
}

func (b *Bus) Topics() []string {
	b.mu.RLock()
	defer b.mu.RUnlock()

	topics := make([]string, 0, len(b.subscribers))
	for t := range b.subscribers {
		topics = append(topics, t)
	}
	return topics
}

func (b *Bus) Stop() {
	b.mu.Lock()
	b.closing = true
	b.subscribers = make(map[string][]subscriber)
	b.mu.Unlock()

	done := make(chan struct{})
	go func() {
		b.wg.Wait()
		close(done)
	}()

	select {
	case <-done:
	case <-time.After(10 * time.Second):
		logger.WithComponent("bus").Warn("bus stop drain timed out, some handlers may still be running")
	}
}
