package auth

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"
)

func TestPATServiceUsesCurrentRecordAndAtomicAuditOutbox(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 8, 26, 11, 0, 0, 0, time.UTC)
	store := newTestPATStore()
	service, err := NewPATService(PATServiceConfig{
		Store:             store,
		Entropy:           bytes.NewReader(bytes.Repeat([]byte{0x42}, TokenEntropyBytes)),
		Now:               func() time.Time { return now },
		MaximumCASRetries: 16,
	})
	if err != nil {
		t.Fatalf("NewPATService() error = %v", err)
	}
	plaintext, issued, err := service.Issue(
		context.Background(),
		"tenant-a",
		"user-a",
		[]string{"session:write"},
		time.Hour,
	)
	if err != nil {
		t.Fatalf("Issue() error = %v", err)
	}
	issuedAt := now
	now = issuedAt.Add(10 * time.Minute)
	principal, err := service.Authenticate(
		context.Background(),
		plaintext,
		"session:write",
	)
	if err != nil || principal.TenantID != "tenant-a" || principal.UserID != "user-a" {
		t.Fatalf("Authenticate() = (%+v, %v)", principal, err)
	}
	used, err := store.LoadPATByID(context.Background(), issued.ID)
	if err != nil {
		t.Fatalf("LoadPATByID() error = %v", err)
	}
	if used.UseCount != 1 || used.Version != 2 || !used.LastUsedAt.Equal(now) {
		t.Fatalf("used PAT = %+v", used)
	}
	// The clock steps back behind the last recorded use. The token is still
	// valid; the use is judged at the record's high-water mark, which falls in
	// the window of the last recorded use, so nothing is written.
	now = issuedAt.Add(5 * time.Minute)
	if _, err := service.Authenticate(context.Background(), plaintext, "session:write"); err != nil {
		t.Fatalf("Authenticate(clock regression) error = %v", err)
	}
	afterRegression, err := store.LoadPATByID(context.Background(), issued.ID)
	if err != nil || afterRegression.Version != used.Version || afterRegression.UseCount != used.UseCount {
		t.Fatalf("PAT after clock regression = (%+v, %v)", afterRegression, err)
	}
	now = issuedAt.Add(5 * time.Minute)
	revoked, err := service.Revoke(context.Background(), used.ID)
	if err != nil || revoked.Version != 3 || revoked.RevokedAt == nil {
		t.Fatalf("Revoke() = (%+v, %v)", revoked, err)
	}
	if !revoked.RevokedAt.Equal(used.LastUsedAt) {
		t.Errorf("RevokedAt = %s, want high-water %s", revoked.RevokedAt, used.LastUsedAt)
	}
	if _, err := service.Authenticate(context.Background(), plaintext, "session:write"); !errors.Is(err, ErrCredentialRevoked) {
		t.Fatalf("Authenticate(after revoke) error = %v", err)
	}
	replayed, err := service.Revoke(context.Background(), used.ID)
	if err != nil || replayed.Version != revoked.Version || replayed.RevokedAt == nil {
		t.Fatalf("Revoke(lost-response replay) = (%+v, %v)", replayed, err)
	}
	if got := store.auditKinds(); fmt.Sprint(got) != "[issued used revoked]" {
		t.Fatalf("audit kinds = %v", got)
	}
	store.mu.Lock()
	audits := append([]PATAuditEvent(nil), store.audits...)
	store.mu.Unlock()
	if got := audits[len(audits)-1].At; !got.Equal(used.LastUsedAt) {
		t.Fatalf("revocation audit time = %s, want high-water %s", got, used.LastUsedAt)
	}
}

func TestPATServiceCASPreventsConcurrentUseLoss(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 8, 26, 11, 0, 0, 0, time.UTC)
	plaintext, record, err := issuePAT(
		bytes.NewReader(bytes.Repeat([]byte{0x24}, TokenEntropyBytes)),
		"tenant-a",
		"user-a",
		[]string{"workspace:read"},
		now,
		now.Add(time.Hour),
	)
	if err != nil {
		t.Fatalf("issuePAT() error = %v", err)
	}
	store := newTestPATStore(record)
	service, err := NewPATService(PATServiceConfig{
		Store:             store,
		Entropy:           bytes.NewReader(make([]byte, TokenEntropyBytes)),
		Now:               func() time.Time { return now },
		MaximumCASRetries: 64,
	})
	if err != nil {
		t.Fatalf("NewPATService() error = %v", err)
	}

	const uses = 16
	var wait sync.WaitGroup
	failures := make(chan error, uses)
	for range uses {
		wait.Add(1)
		go func() {
			defer wait.Done()
			_, err := service.Authenticate(context.Background(), plaintext, "workspace:read")
			failures <- err
		}()
	}
	wait.Wait()
	close(failures)
	for err := range failures {
		if err != nil {
			t.Fatalf("Authenticate() error = %v", err)
		}
	}
	current, err := store.LoadPATByID(context.Background(), record.ID)
	if err != nil {
		t.Fatalf("LoadPATByID() error = %v", err)
	}
	// Concurrent first uses at one instant record exactly one use window: the
	// CAS loser re-reads the committed use and needs no second write.
	if current.UseCount != 1 || current.Version != record.Version+1 || len(store.auditKinds()) != 1 {
		t.Fatalf("current PAT = %+v audits = %v", current, store.auditKinds())
	}
}

func TestPATServiceRecordsUseOnlyOncePerAuditInterval(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 8, 26, 12, 0, 0, 0, time.UTC)
	plaintext, record, err := issuePAT(
		bytes.NewReader(bytes.Repeat([]byte{0x31}, TokenEntropyBytes)),
		"tenant-a",
		"user-a",
		[]string{"events:read", "session:write"},
		now,
		now.Add(time.Hour),
	)
	if err != nil {
		t.Fatalf("issuePAT() error = %v", err)
	}
	store := newTestPATStore(record)
	var mu sync.Mutex
	clock := func() time.Time { mu.Lock(); defer mu.Unlock(); return now }
	advance := func(d time.Duration) { mu.Lock(); now = now.Add(d); mu.Unlock() }
	service, err := NewPATService(PATServiceConfig{Store: store, Now: clock, MaximumCASRetries: 4, UseAuditInterval: time.Minute})
	if err != nil {
		t.Fatalf("NewPATService() error = %v", err)
	}
	for range 100 {
		advance(time.Second)
		if _, err := service.Authenticate(context.Background(), plaintext, "events:read"); err != nil {
			t.Fatalf("Authenticate() error = %v", err)
		}
	}
	current, err := store.LoadPATByID(context.Background(), record.ID)
	if err != nil {
		t.Fatal(err)
	}
	// 100 one-second uses: the first, then one at least a minute later.
	if got := store.auditKinds(); len(got) != 2 || current.UseCount != 2 || !current.LastUsedAt.Equal(record.IssuedAt.Add(61*time.Second)) {
		t.Fatalf("recorded uses = %v, PAT = %+v", got, current)
	}
	if _, err := service.Authenticate(context.Background(), plaintext, "admin"); !errors.Is(err, ErrInsufficientScope) {
		t.Fatalf("Authenticate(scope) error = %v", err)
	}
	// A throttled use still checks the current durable record.
	if _, err := service.Revoke(context.Background(), record.ID); err != nil {
		t.Fatal(err)
	}
	advance(time.Second)
	if _, err := service.Authenticate(context.Background(), plaintext, "events:read"); !errors.Is(err, ErrCredentialRevoked) {
		t.Fatalf("Authenticate(after revoke) error = %v", err)
	}
	for _, interval := range []time.Duration{-time.Second, 25 * time.Hour} {
		if _, err := NewPATService(PATServiceConfig{Store: store, Now: clock, MaximumCASRetries: 4, UseAuditInterval: interval}); err == nil {
			t.Fatalf("interval %s accepted", interval)
		}
	}
}

func TestPATServiceRevokeNeedsNoVersionWhileInUse(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 8, 26, 12, 0, 0, 0, time.UTC)
	_, record, err := issuePAT(
		bytes.NewReader(bytes.Repeat([]byte{0x32}, TokenEntropyBytes)),
		"tenant-a",
		"user-a",
		[]string{"events:read"},
		now,
		now.Add(time.Hour),
	)
	if err != nil {
		t.Fatalf("issuePAT() error = %v", err)
	}
	used := clonePATRecord(record)
	used.UseCount, used.Version, used.LastUsedAt = 7, 8, now.Add(time.Minute)
	store := newTestPATStore(used)
	service, err := NewPATService(PATServiceConfig{Store: store, Now: func() time.Time { return now.Add(2 * time.Minute) }, MaximumCASRetries: 1})
	if err != nil {
		t.Fatal(err)
	}
	revoked, err := service.Revoke(context.Background(), record.ID)
	if err != nil || revoked.RevokedAt == nil || revoked.Version != 9 {
		t.Fatalf("Revoke() = (%+v, %v)", revoked, err)
	}
}

func TestPATServiceRevokeBindsLoadedRecordToRequestedID(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 8, 26, 13, 0, 0, 0, time.UTC)
	_, record, err := issuePAT(
		bytes.NewReader(bytes.Repeat([]byte{0x63}, TokenEntropyBytes)),
		"tenant-a",
		"user-a",
		[]string{"session:write"},
		now,
		now.Add(time.Hour),
	)
	if err != nil {
		t.Fatalf("issuePAT() error = %v", err)
	}
	store := newTestPATStore(record)
	const requestedID = "patid_requested"
	store.mu.Lock()
	store.byID[requestedID] = clonePATRecord(record)
	store.mu.Unlock()
	service, err := NewPATService(PATServiceConfig{
		Store:             store,
		Now:               func() time.Time { return now.Add(time.Minute) },
		MaximumCASRetries: 1,
	})
	if err != nil {
		t.Fatalf("NewPATService() error = %v", err)
	}

	// The store revokes in its own transaction; the service still refuses to
	// return a record bound to another ID.
	if revoked, err := service.Revoke(context.Background(), requestedID); !errors.Is(err, ErrInvalidCredential) || revoked.ID != "" {
		t.Fatalf("Revoke(mismatched stored ID) = (%+v, %v), want ErrInvalidCredential", revoked, err)
	}
	current, err := store.LoadPATByID(context.Background(), record.ID)
	if err != nil || current.Version != record.Version {
		t.Fatalf("stored PAT after rejected revoke = (%+v, %v)", current, err)
	}
}

type testPATStore struct {
	mu       sync.Mutex
	byID     map[string]PATRecord
	byDigest map[string]string
	audits   []PATAuditEvent
}

func newTestPATStore(records ...PATRecord) *testPATStore {
	store := &testPATStore{byID: map[string]PATRecord{}, byDigest: map[string]string{}}
	for _, record := range records {
		store.byID[record.ID] = clonePATRecord(record)
		store.byDigest[record.Digest] = record.ID
	}
	return store
}

func (store *testPATStore) CreatePAT(_ context.Context, record PATRecord, event PATAuditEvent) error {
	store.mu.Lock()
	defer store.mu.Unlock()
	if _, found := store.byID[record.ID]; found {
		return ErrPATConflict
	}
	if _, found := store.byDigest[record.Digest]; found {
		return ErrPATConflict
	}
	store.byID[record.ID] = clonePATRecord(record)
	store.byDigest[record.Digest] = record.ID
	store.audits = append(store.audits, event)
	return nil
}

func (store *testPATStore) LoadPATByDigest(_ context.Context, digest string) (PATRecord, error) {
	store.mu.Lock()
	defer store.mu.Unlock()
	id, found := store.byDigest[digest]
	if !found {
		return PATRecord{}, ErrPATNotFound
	}
	return clonePATRecord(store.byID[id]), nil
}

func (store *testPATStore) LoadPATByID(_ context.Context, id string) (PATRecord, error) {
	store.mu.Lock()
	defer store.mu.Unlock()
	record, found := store.byID[id]
	if !found {
		return PATRecord{}, ErrPATNotFound
	}
	return clonePATRecord(record), nil
}

func (store *testPATStore) CommitPAT(
	_ context.Context,
	id string,
	expectedVersion uint64,
	next PATRecord,
	event PATAuditEvent,
) error {
	store.mu.Lock()
	defer store.mu.Unlock()
	current, found := store.byID[id]
	if !found {
		return ErrPATNotFound
	}
	if current.Version != expectedVersion {
		return ErrPATVersionConflict
	}
	store.byID[id] = clonePATRecord(next)
	store.audits = append(store.audits, event)
	return nil
}

func (store *testPATStore) RevokePAT(_ context.Context, id string, at time.Time) (PATRecord, error) {
	store.mu.Lock()
	defer store.mu.Unlock()
	current, found := store.byID[id]
	if !found {
		return PATRecord{}, ErrPATNotFound
	}
	if current.RevokedAt != nil {
		return clonePATRecord(current), nil
	}
	next, err := ApplyPATRevocation(current, at)
	if err != nil {
		return PATRecord{}, err
	}
	store.byID[id] = clonePATRecord(next)
	store.audits = append(store.audits, PATAuditEvent{At: *next.RevokedAt, Kind: PATAuditRevoked, PATID: next.ID, TenantID: next.TenantID, UserID: next.UserID})
	return clonePATRecord(next), nil
}

func (store *testPATStore) ListPATsForUser(_ context.Context, userID string) ([]PATRecord, error) {
	store.mu.Lock()
	defer store.mu.Unlock()
	var result []PATRecord
	for _, record := range store.byID {
		if record.UserID == userID {
			result = append(result, clonePATRecord(record))
		}
	}
	return result, nil
}

func (store *testPATStore) auditKinds() []PATAuditKind {
	store.mu.Lock()
	defer store.mu.Unlock()
	result := make([]PATAuditKind, len(store.audits))
	for index, event := range store.audits {
		result[index] = event.Kind
	}
	return result
}

// Review 2026-11-27 B-6 / 2026-12-02: a clock that stepped back rejected every
// PAT whose last use (or issue time) was ahead of it.
func TestPATAuthenticationSurvivesClockRegression(t *testing.T) {
	t.Parallel()

	issuedAt := time.Date(2026, 8, 26, 12, 0, 0, 0, time.UTC)
	plaintext, record, err := issuePAT(
		bytes.NewReader(bytes.Repeat([]byte{0x33}, TokenEntropyBytes)),
		"tenant-a", "user-a", []string{"events:read"}, issuedAt, issuedAt.Add(time.Hour),
	)
	if err != nil {
		t.Fatalf("issuePAT() error = %v", err)
	}
	store := newTestPATStore(record)
	now := issuedAt.Add(-30 * time.Minute) // behind the issue time
	service, err := NewPATService(PATServiceConfig{Store: store, Now: func() time.Time { return now }, MaximumCASRetries: 4, UseAuditInterval: time.Minute})
	if err != nil {
		t.Fatalf("NewPATService() error = %v", err)
	}
	if _, err := service.Authenticate(context.Background(), plaintext, "events:read"); err != nil {
		t.Fatalf("Authenticate(before issue time) error = %v", err)
	}
	first, err := store.LoadPATByID(context.Background(), record.ID)
	if err != nil || first.UseCount != 1 || !first.LastUsedAt.Equal(issuedAt) {
		t.Fatalf("first use = (%+v, %v), want it recorded at the issue time", first, err)
	}
	now = issuedAt.Add(10 * time.Minute)
	if _, err := service.Authenticate(context.Background(), plaintext, "events:read"); err != nil {
		t.Fatalf("Authenticate() error = %v", err)
	}
	now = issuedAt.Add(2 * time.Minute) // behind the last recorded use
	for range 3 {
		if _, err := service.Authenticate(context.Background(), plaintext, "events:read"); err != nil {
			t.Fatalf("Authenticate(behind last use) error = %v", err)
		}
	}
	current, err := store.LoadPATByID(context.Background(), record.ID)
	if err != nil || current.UseCount != 2 || !current.LastUsedAt.Equal(issuedAt.Add(10*time.Minute)) {
		t.Fatalf("PAT after regression = (%+v, %v): LastUsedAt must not move back", current, err)
	}
	// Expiry is still enforced, and a zero clock is still rejected.
	now = record.ExpiresAt
	if _, err := service.Authenticate(context.Background(), plaintext, "events:read"); !errors.Is(err, ErrCredentialExpired) {
		t.Fatalf("Authenticate(expired) error = %v", err)
	}
	now = time.Time{}
	if _, err := service.Authenticate(context.Background(), plaintext, "events:read"); !errors.Is(err, ErrInvalidCredential) {
		t.Fatalf("Authenticate(zero clock) error = %v", err)
	}
}

// Review 2026-12-02 P-3: the use-audit window ignored the scope, so one
// recorded read hid every later write made with the same token.
func TestPATUseAuditWindowIsPerScope(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 8, 26, 12, 0, 0, 0, time.UTC)
	plaintext, record, err := issuePAT(
		bytes.NewReader(bytes.Repeat([]byte{0x34}, TokenEntropyBytes)),
		"tenant-a", "user-a", []string{"events:read", "turns:create"}, now, now.Add(time.Hour),
	)
	if err != nil {
		t.Fatalf("issuePAT() error = %v", err)
	}
	store := newTestPATStore(record)
	var mu sync.Mutex
	clock := func() time.Time { mu.Lock(); defer mu.Unlock(); return now }
	advance := func(d time.Duration) { mu.Lock(); now = now.Add(d); mu.Unlock() }
	newService := func() *PATService {
		service, err := NewPATService(PATServiceConfig{Store: store, Now: clock, MaximumCASRetries: 4, UseAuditInterval: 5 * time.Minute})
		if err != nil {
			t.Fatalf("NewPATService() error = %v", err)
		}
		return service
	}
	usedScopes := func() []string {
		store.mu.Lock()
		defer store.mu.Unlock()
		var scopes []string
		for _, event := range store.audits {
			if event.Kind == PATAuditUsed {
				scopes = append(scopes, event.Scope)
			}
		}
		return scopes
	}
	service := newService()
	authenticate := func(scope string) {
		t.Helper()
		advance(time.Second)
		if _, err := service.Authenticate(context.Background(), plaintext, scope); err != nil {
			t.Fatalf("Authenticate(%s) error = %v", scope, err)
		}
	}
	authenticate("events:read")
	for range 100 {
		authenticate("turns:create")
		authenticate("events:read")
	}
	// 201 seconds, all inside one interval: one row per scope, not one row.
	if got := fmt.Sprint(usedScopes()); got != "[events:read turns:create]" {
		t.Fatalf("recorded scopes = %s", got)
	}
	current, err := store.LoadPATByID(context.Background(), record.ID)
	if err != nil || current.UseCount != 2 {
		t.Fatalf("PAT = (%+v, %v)", current, err)
	}
	// Each scope is recorded again once its own last row is an interval old.
	advance(5 * time.Minute)
	authenticate("turns:create")
	authenticate("events:read")
	authenticate("turns:create")
	if got := fmt.Sprint(usedScopes()); got != "[events:read turns:create turns:create events:read]" {
		t.Fatalf("recorded scopes after the interval = %s", got)
	}
	// The memory is per process: a restarted service records each scope once.
	service = newService()
	authenticate("events:read")
	authenticate("events:read")
	if got := fmt.Sprint(usedScopes()); got != "[events:read turns:create turns:create events:read events:read]" {
		t.Fatalf("recorded scopes after a restart = %s", got)
	}
}

func TestPATRecordedScopeMemoryIsBounded(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 8, 26, 12, 0, 0, 0, time.UTC)
	service, err := NewPATService(PATServiceConfig{Store: newTestPATStore(), Now: func() time.Time { return now }, MaximumCASRetries: 1, UseAuditInterval: time.Minute})
	if err != nil {
		t.Fatalf("NewPATService() error = %v", err)
	}
	for index := range maximumRecordedScopes {
		service.markScopeRecorded(fmt.Sprintf("patid_%d", index), "events:read", now)
	}
	// Expired entries are dropped first.
	service.markScopeRecorded("patid_late", "events:read", now.Add(time.Minute))
	if len(service.recorded) != 1 || !service.scopeRecorded("patid_late", "events:read", now.Add(time.Minute)) {
		t.Fatalf("expired entries kept: %d", len(service.recorded))
	}
	// With nothing expired the memory is dropped, which only causes re-recording.
	for index := range maximumRecordedScopes {
		service.markScopeRecorded(fmt.Sprintf("patid_%d", index), "events:read", now.Add(time.Minute))
	}
	if len(service.recorded) > maximumRecordedScopes {
		t.Fatalf("memory grew to %d", len(service.recorded))
	}
}
