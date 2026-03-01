package clock

import "time"

// MockClock implements Clock with a fixed, controllable time.
//
// WHY: Deterministic replay (Invariant 3) requires that tests produce identical
// results across runs. A clock that advances on its own introduces
// non-determinism. MockClock returns the exact time you set, every time,
// until you explicitly change it with Set().
type MockClock struct {
	fixedTime time.Time
}

// NewMockClock creates a MockClock pinned to the given time.
// The clock will not advance unless Set() is called.
func NewMockClock(t time.Time) *MockClock {
	return &MockClock{fixedTime: t}
}

// Now returns the fixed time. It never advances on its own.
func (m *MockClock) Now() time.Time {
	return m.fixedTime
}

// Set updates the fixed time. Use this in tests to simulate time progression
// without introducing non-determinism.
func (m *MockClock) Set(t time.Time) {
	m.fixedTime = t
}
