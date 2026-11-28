package authstate

import (
	"context"
	"time"
)

// AuditSnapshot names one durable audit head. A checkpoint over it attests the
// chain prefix through HeadSequence, which stays valid while the head advances.
// It contains no credential record or event body.
type AuditSnapshot struct {
	TenantID, ObjectID string
	HeadSequence       uint64
	HeadDigest         string
	Retained           AuditAnchor
}

func (chain auditChain) snapshot(tenantID, objectID string) AuditSnapshot {
	return AuditSnapshot{TenantID: tenantID, ObjectID: objectID, HeadSequence: chain.headSequence, HeadDigest: chain.headDigest,
		Retained: AuditAnchor{Sequence: chain.retainedSequence, Digest: chain.retainedDigest}}
}

func (store *PATStore) ReadAuditSnapshot(ctx context.Context) (AuditSnapshot, error) {
	if err := store.ready(ctx); err != nil {
		return AuditSnapshot{}, err
	}
	var result AuditSnapshot
	err := store.transact(ctx, false, func(state *durableState, _ time.Time) (bool, error) {
		result = state.chain.snapshot(store.tenantID, store.objectID)
		return false, nil
	})
	if err != nil {
		return AuditSnapshot{}, err
	}
	return result, nil
}

func (store *AccountStore) ReadAuditSnapshot(ctx context.Context) (AuditSnapshot, error) {
	if err := store.ready(ctx); err != nil {
		return AuditSnapshot{}, err
	}
	var result AuditSnapshot
	err := store.transact(ctx, false, func(state *accountState, _ time.Time) (bool, error) {
		result = state.chain.snapshot(store.tenantID, store.objectID)
		return false, nil
	})
	if err != nil {
		return AuditSnapshot{}, err
	}
	return result, nil
}
