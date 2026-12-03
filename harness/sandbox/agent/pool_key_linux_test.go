//go:build linux

package main

import (
	"strings"
	"testing"
)

// Two sessions must never share a sandbox, and with it a /workspace, because
// their ids look alike once reduced to a file-system friendly name.
func TestPoolKeepsDistinctSessionsApart(t *testing.T) {
	t.Parallel()
	long := strings.Repeat("s", 96)
	for _, pair := range [][2]string{
		{"a/b", "a_b"},
		{"tenant:1", "tenant.1"},
		{"세션", "__"},
		{long + "-first", long + "-second"},
	} {
		sessions := &pool{limit: 8, sessions: map[string]*sessionSandbox{}}
		first, err := sessions.acquire(pair[0])
		if err != nil {
			t.Fatalf("acquire(%q) error = %v", pair[0], err)
		}
		second, err := sessions.acquire(pair[1])
		if err != nil {
			t.Fatalf("acquire(%q) error = %v", pair[1], err)
		}
		if first == second || first.sandboxID == second.sandboxID {
			t.Fatalf("sessions %q and %q share sandbox %s", pair[0], pair[1], first.sandboxID)
		}
		again, err := sessions.acquire(pair[0])
		if err != nil || again != first {
			t.Fatalf("acquire(%q) again = (%p, %v), want its own sandbox %p", pair[0], again, err, first)
		}
		// Deleting one session leaves the other alone.
		if !sessions.closeSession(pair[0]) {
			t.Fatalf("closeSession(%q) found no sandbox", pair[0])
		}
		if sessions.closeSession(pair[0]) {
			t.Fatalf("closeSession(%q) found a sandbox twice", pair[0])
		}
		if remaining := sessions.sessions[pair[1]]; remaining != second {
			t.Fatalf("closing %q removed the sandbox of %q", pair[0], pair[1])
		}
	}
}
