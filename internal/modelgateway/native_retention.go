package modelgateway

import (
	"time"

	"github.com/hancomac/circulusd/internal/identity"
)

// nativeMaximumGrantLifetime is the longest admission TTL ProvisionGrant
// accepts. A grant issued before a fence write therefore expires at most this
// long after that write.
const nativeMaximumGrantLifetime = 24 * time.Hour

// defaultNativeSettledRetention keeps a settled reservation available to
// Admit replay, InspectReservation and Reconcile replay after its last grant
// expired.
const defaultNativeSettledRetention = time.Hour

const maximumNativeSettledRetention = 7 * 24 * time.Hour

// compactState removes records that no current authority can reach.
//
// An invocation's grants, reservation and projection are pruned together only
// when every grant naming it expired at least the retention window ago, so
// admission and settlement validation already fail closed, and when its
// reservation, if any, has a final released or consumed projection. A held or
// unprojected reservation keeps its grants and remains outstanding.
//
// A fence is pruned only when no grant names it and every grant that could
// have been issued before its last write has expired. A stale provisioning
// replay is therefore still rejected by the fence it predates.
func (factory *NativeFactory) compactState(state *nativeModelState) {
	now := factory.now().UnixNano()
	retention := int64(factory.retention)
	for key := range state.Fences {
		if _, found := state.FenceWrittenAt[key]; !found {
			state.FenceWrittenAt[key] = now
		}
	}
	latestExpiry := make(map[identity.ID]int64)
	for _, grant := range state.Grants {
		invocation := grant.Scope.InvocationID
		if expires, found := latestExpiry[invocation]; !found || grant.ExpiresAtUnixNano > expires {
			latestExpiry[invocation] = grant.ExpiresAtUnixNano
		}
	}
	prune := make(map[identity.ID]bool)
	for invocation, expires := range latestExpiry {
		if now-expires < retention {
			continue
		}
		key := invocation.String()
		if _, reserved := state.Reservations[key]; reserved {
			projection, found := state.Projections[key]
			if !found || (projection.Receipt.Disposition != QuotaDispositionRelease && projection.Receipt.Disposition != QuotaDispositionConsume) {
				continue
			}
		}
		prune[invocation] = true
	}
	for invocation := range prune {
		delete(state.Reservations, invocation.String())
		delete(state.Projections, invocation.String())
	}
	referenced := make(map[string]bool, len(state.Grants))
	for key, grant := range state.Grants {
		if prune[grant.Scope.InvocationID] {
			delete(state.Grants, key)
			continue
		}
		referenced[nativeFenceKey(grant.Scope)] = true
	}
	fenceRetention := int64(nativeMaximumGrantLifetime) + retention
	for key, written := range state.FenceWrittenAt {
		if _, found := state.Fences[key]; !found {
			delete(state.FenceWrittenAt, key)
			continue
		}
		if !referenced[key] && now-written >= fenceRetention {
			delete(state.Fences, key)
			delete(state.FenceWrittenAt, key)
		}
	}
}
