// Package clock provides an injectable time source for all DCL business logic.
//
// WHY THIS EXISTS:
// DCL requires temporal integrity (Invariant 2). Every event hash includes a
// timestamp from an external time source. In Weeks 1-2, SystemClock wraps
// time.Now() as a placeholder. In Week 3, the implementation switches to
// Roughtime — but because all business logic depends on the Clock interface
// (never time.Now() directly), that swap requires zero changes to callers.
//
// RULE: time.Now() is called ONLY inside SystemClock.Now(). Nowhere else.
// Any direct call to time.Now() in business logic is a bug (Critical Constraint 5).
package clock

import "time"

// Clock abstracts the time source. All business logic receives a Clock
// and calls Now() instead of time.Now(). When Roughtime replaces system
// time in Week 3, only the Clock implementation changes — callers are untouched.
type Clock interface {
	Now() time.Time
}

// SystemClock implements Clock using the system clock.
// This is the ONLY location in the entire codebase where time.Now() is called.
type SystemClock struct{}

// Now returns the current system time. This is a Week 1-2 placeholder;
// Roughtime replaces it in Week 3 without changing any caller code.
func (SystemClock) Now() time.Time {
	return time.Now()
}
