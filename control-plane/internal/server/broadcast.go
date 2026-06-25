package server

import "sync"

// alertBroadcaster maintains a set of SSE listeners.
type alertBroadcaster struct {
	mu        sync.RWMutex
	listeners map[chan []byte]struct{}
}

func newAlertBroadcaster() *alertBroadcaster {
	return &alertBroadcaster{listeners: make(map[chan []byte]struct{})}
}

func (b *alertBroadcaster) subscribe() chan []byte {
	ch := make(chan []byte, 10)
	b.mu.Lock()
	b.listeners[ch] = struct{}{}
	b.mu.Unlock()
	return ch
}

func (b *alertBroadcaster) unsubscribe(ch chan []byte) {
	b.mu.Lock()
	delete(b.listeners, ch)
	close(ch)
	b.mu.Unlock()
}

func (b *alertBroadcaster) broadcast(msg []byte) {
	b.mu.RLock()
	defer b.mu.RUnlock()
	for ch := range b.listeners {
		select {
		case ch <- msg:
		default:
			// Channel full — drop to avoid blocking.
		}
	}
}

var globalBroadcaster = newAlertBroadcaster()
