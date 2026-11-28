package mcpgateway

import (
	"slices"
	"time"

	"github.com/hancomac/circulusd/internal/identity"
)

// nativeMaximumGrantLifetime is the longest admission TTL ProvisionGrant
// accepts. A grant issued before a fence write therefore expires at most this
// long after that write.
const nativeMaximumGrantLifetime = 24 * time.Hour

// defaultNativeSettledRetention keeps a settled invocation readable through
// Load, Recover and Admit replay after its last grant expired.
const defaultNativeSettledRetention = time.Hour

const maximumNativeSettledRetention = 7 * 24 * time.Hour

// nativeDeliveredAuditRetention bounds the acknowledged audit rows kept in the
// shared aggregate. Unacknowledged rows are never dropped.
func nativeDeliveredAuditRetention(records int) int { return min(256, records/2) }

// compactNativeState removes records that no current authority can reach.
//
// An invocation is pruned only when every grant naming it expired at least
// the retention window ago, so admission and every exact current operation
// already fail closed. In addition its outcome must be settled: an admitted
// effect is terminal and released its turn slot, and a session-claimed wire
// row is either definitely not sent or committed. Unknown, uncertain and
// in-flight outcomes keep all records, including their grants.
//
// A turn fence is pruned only when no remaining record names it and every
// grant that could have been issued before its last write has expired.
func (repository *NativeRepository) compactNativeState(state *nativeRepositoryState) {
	now := repository.now().UnixNano()
	retention := int64(repository.retention)
	working := state.Repository
	for key := range working.scopes {
		if _, found := state.ScopeWrittenAt[key]; !found {
			state.ScopeWrittenAt[key] = now
		}
	}
	latestExpiry := make(map[identity.ID]int64)
	for _, grant := range state.AuthorityGrants {
		invocation := grant.Scope.InvocationID
		if expires, found := latestExpiry[invocation]; !found || grant.ExpiresAtUnixNano > expires {
			latestExpiry[invocation] = grant.ExpiresAtUnixNano
		}
	}
	activeSlots := make(map[string]bool, len(working.active))
	for _, invocation := range working.active {
		activeSlots[invocation] = true
	}
	unresolvedWire := make(map[identity.ID]bool)
	for _, row := range state.WireInvocations {
		if row.StartClaimed && row.TerminalStatus != LedgerCommitted {
			unresolvedWire[row.Scope.InvocationID] = true
		}
	}
	prune := make(map[identity.ID]bool)
	for invocation, expires := range latestExpiry {
		if now-expires < retention {
			continue
		}
		key := invocation.String()
		if effect, found := working.effects[key]; found {
			if !effect.Terminal() || retainsLateProviderOwner(effect) {
				continue
			}
		} else if unresolvedWire[invocation] {
			continue
		}
		_, reconciling := working.serverRequestReconciliations[key]
		_, parentCancel := working.parentCancellationRequired[key]
		_, serverRequest := working.activeServerRequests[key]
		if activeSlots[key] || reconciling || parentCancel || serverRequest {
			continue
		}
		prune[invocation] = true
	}
	if len(prune) != 0 {
		pruneNativeInvocations(state, prune)
	}
	referenced := make(map[scopeKey]bool)
	for _, effect := range working.effects {
		referenced[keyForScope(effect.Scope)] = true
	}
	for key := range working.active {
		referenced[key] = true
	}
	for _, grant := range state.AuthorityGrants {
		referenced[keyForScope(grant.Scope)] = true
	}
	for _, permit := range state.ToolPermits {
		referenced[keyForScope(permit.Scope)] = true
	}
	for _, row := range state.WireInvocations {
		referenced[keyForScope(row.Scope)] = true
	}
	fenceRetention := int64(nativeMaximumGrantLifetime) + retention
	for key, written := range state.ScopeWrittenAt {
		if _, found := working.scopes[key]; !found {
			delete(state.ScopeWrittenAt, key)
			continue
		}
		if !referenced[key] && now-written >= fenceRetention {
			delete(working.scopes, key)
			delete(state.ScopeWrittenAt, key)
		}
	}
	keep := nativeDeliveredAuditRetention(repository.maximumRecords)
	if len(state.DeliveredAudits) > keep {
		acknowledged := make([]uint64, 0, len(state.DeliveredAudits))
		for sequence := range state.DeliveredAudits {
			if _, pending := working.pendingAudits[sequence]; !pending {
				acknowledged = append(acknowledged, sequence)
			}
		}
		slices.Sort(acknowledged)
		for _, sequence := range acknowledged {
			if len(state.DeliveredAudits) <= keep {
				break
			}
			delete(state.DeliveredAudits, sequence)
		}
	}
}

func pruneNativeInvocations(state *nativeRepositoryState, prune map[identity.ID]bool) {
	working := state.Repository
	attemptKey := func(key string) bool {
		if len(key) < 4 {
			return false
		}
		var invocation identity.ID
		return invocation.UnmarshalText([]byte(key[:len(key)-4])) == nil && prune[invocation]
	}
	for invocation := range prune {
		key := invocation.String()
		delete(working.effects, key)
		delete(working.serverRequestCounts, key)
		delete(working.serverRequestLimits, key)
	}
	for key := range working.claims {
		if attemptKey(key) {
			delete(working.claims, key)
		}
	}
	for key := range working.providerStarts {
		if attemptKey(key) {
			delete(working.providerStarts, key)
		}
	}
	for key := range working.cancellationClaims {
		if attemptKey(key) {
			delete(working.cancellationClaims, key)
		}
	}
	for key := range working.serverRequests {
		if prune[key.invocation] {
			delete(working.serverRequests, key)
		}
	}
	for key := range working.serverRequestCancellationPermits {
		if prune[key.invocation] {
			delete(working.serverRequestCancellationPermits, key)
		}
	}
	for key, grant := range state.AuthorityGrants {
		if prune[grant.Scope.InvocationID] {
			delete(state.AuthorityGrants, key)
		}
	}
	for key, permit := range state.ToolPermits {
		if prune[permit.Scope.InvocationID] {
			delete(state.ToolPermits, key)
		}
	}
	for key, row := range state.WireInvocations {
		if prune[row.Scope.InvocationID] {
			delete(state.WireInvocations, key)
		}
	}
}
