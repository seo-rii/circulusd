package blob

import (
	"errors"
	"strings"
	"testing"
	"time"
)

// A root export that marks an object without a usable guard is that tenant's
// inconsistency. It must stop that tenant's sweep, not every tenant's.
func TestSweepWithDanglingMarkStillSweepsOtherTenants(t *testing.T) {
	const firstTenant = "tenant_AAAAAAAAAAAAAAAAAAAAAAAAAA"
	const secondTenant = "tenant_BBBBBBBBBBBBBBBBBBBBBBBBBA"
	digest := func(character string) string { return "sha256:" + strings.Repeat(character, 64) }
	start := time.Date(2026, time.January, 1, 0, 0, 0, 0, time.UTC)
	table := NewGuardTable(time.Hour)

	dangling := Key{TenantID: firstTenant, Digest: digest("a")}
	bystander := Key{TenantID: firstTenant, Digest: digest("b")}
	unreferenced := Key{TenantID: secondTenant, Digest: digest("c")}
	referenced := Key{TenantID: secondTenant, Digest: digest("d")}
	for _, key := range []Key{bystander, unreferenced, referenced} {
		if err := table.Register(key, start); err != nil {
			t.Fatalf("Register(%s) error = %v", key.Digest, err)
		}
	}
	marked := map[Key]struct{}{dangling: {}, referenced: {}}

	deletions, err := table.Sweep(1, true, marked, start)
	var failure *DanglingMarksError
	if !errors.As(err, &failure) || !errors.Is(err, ErrMarkedObjectMissing) ||
		len(failure.Keys) != 1 || failure.Keys[0] != dangling {
		t.Fatalf("Sweep(epoch 1) error = %v, want a DanglingMarksError naming %v", err, dangling)
	}
	if len(deletions) != 0 {
		t.Fatalf("Sweep(epoch 1) deletions = %v, want none", deletions)
	}
	if state := table.Snapshot(unreferenced).State; state != Candidate {
		t.Fatalf("other tenant's unmarked object is %q after epoch 1, want candidate", state)
	}
	if state := table.Snapshot(bystander).State; state != Live {
		t.Fatalf("object of the tenant with the dangling mark is %q, want live (not swept)", state)
	}

	deletions, err = table.Sweep(2, true, marked, start.Add(2*time.Hour))
	if !errors.As(err, &failure) {
		t.Fatalf("Sweep(epoch 2) error = %v, want a DanglingMarksError", err)
	}
	if len(deletions) != 1 || deletions[0].Key != unreferenced || deletions[0].Epoch != 2 {
		t.Fatalf("Sweep(epoch 2) deletions = %v, want the other tenant's unmarked object", deletions)
	}
	if state := table.Snapshot(referenced).State; state != Live {
		t.Fatalf("other tenant's marked object is %q, want live", state)
	}
	if state := table.Snapshot(bystander).State; state != Live {
		t.Fatalf("object of the tenant with the dangling mark is %q after epoch 2, want live", state)
	}

	// The epochs were consumed, and a clean export sweeps the tenant again.
	if _, err := table.Sweep(2, true, nil, start.Add(3*time.Hour)); !errors.Is(err, ErrEpochOrder) {
		t.Fatalf("Sweep(reused epoch) error = %v, want ErrEpochOrder", err)
	}
	if _, err := table.Sweep(3, true, map[Key]struct{}{referenced: {}}, start.Add(3*time.Hour)); err != nil {
		t.Fatalf("Sweep(epoch 3, clean export) error = %v", err)
	}
	if state := table.Snapshot(bystander).State; state != Candidate {
		t.Fatalf("unmarked object is %q after a clean export, want candidate", state)
	}
}

// A mark with a malformed key is a caller error and changes nothing.
func TestSweepWithInvalidMarkChangesNothing(t *testing.T) {
	start := time.Date(2026, time.January, 1, 0, 0, 0, 0, time.UTC)
	table := NewGuardTable(time.Hour)
	key := Key{TenantID: "tenant_AAAAAAAAAAAAAAAAAAAAAAAAAA", Digest: "sha256:" + strings.Repeat("a", 64)}
	if err := table.Register(key, start); err != nil {
		t.Fatalf("Register() error = %v", err)
	}
	if _, err := table.Sweep(1, true, map[Key]struct{}{{TenantID: key.TenantID, Digest: "sha256:short"}: {}}, start); err == nil {
		t.Fatal("Sweep(malformed mark) error = nil")
	}
	if state := table.Snapshot(key).State; state != Live {
		t.Fatalf("object is %q after a rejected sweep, want live", state)
	}
	if _, err := table.Sweep(1, true, map[Key]struct{}{key: {}}, start); err != nil {
		t.Fatalf("Sweep(epoch 1 after the rejected call) error = %v", err)
	}
}
