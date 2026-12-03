package mcpgateway

import (
	"cmp"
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

// defaultNativeUnsettledRetention is how long an invocation without a settled
// outcome keeps its records after its last grant expired. Nothing in the
// gateway can settle such an invocation later, so it is retired at this
// deadline instead of occupying the shared aggregate forever.
const defaultNativeUnsettledRetention = 24 * time.Hour

const maximumNativeUnsettledRetention = 30 * 24 * time.Hour

// nativeRetiredRetention bounds the retired invocation records kept in the
// shared aggregate. Past it the oldest are evicted first, so the records that
// refuse a replay can never themselves fill the aggregate.
func nativeRetiredRetention(records int) int { return records / 2 }

// nativeDeliveredAuditRetention bounds the acknowledged audit rows kept in the
// shared aggregate. Unacknowledged rows are never dropped.
func nativeDeliveredAuditRetention(records int) int { return min(256, records/2) }

// compactNativeState removes records that no current authority can reach.
//
// An invocation is pruned as settled only when every grant naming it expired
// at least the retention window ago, so admission and every exact current
// operation already fail closed. In addition its outcome must be settled: an
// admitted effect is terminal and released its turn slot, and a
// session-claimed wire row is either definitely not sent or committed.
//
// Unknown, uncertain, abandoned and in-flight outcomes keep all records,
// including their grants, until the unsettled retention has passed after the
// latest grant expired and no provider-start, cancellation or server-request
// lease is still running. They are then pruned as unsettled.
//
// Either way an invocation that had an effect or a wire row leaves a retired
// record. It refuses a later provisioning of the same invocation, so a replay
// cannot dispatch it again, and is itself removed once the maximum grant
// lifetime plus the retention window has passed.
//
// A turn fence is pruned only when no remaining record names it and every
// grant that could have been issued before its last write has expired.
func (repository *NativeRepository) compactNativeState(state *nativeRepositoryState) {
	now := repository.now().UnixNano()
	retention := int64(repository.retention)
	unsettledRetention := int64(repository.unsettledRetention)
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
	recorded := make(map[identity.ID]bool)
	for _, row := range state.WireInvocations {
		recorded[row.Scope.InvocationID] = true
		if row.StartClaimed && row.TerminalStatus != LedgerCommitted {
			unresolvedWire[row.Scope.InvocationID] = true
		}
	}
	leased := make(map[identity.ID]bool)
	for _, start := range working.providerStarts {
		if start.Status == providerStartActive && now < start.Permit.LeaseExpiresAtUnixNano {
			leased[start.Permit.InvocationID] = true
		}
	}
	for _, claim := range working.cancellationClaims {
		if now < claim.LeaseExpiresAtUnixNano {
			leased[claim.InvocationID] = true
		}
	}
	for _, record := range working.serverRequests {
		if record.State == ServerRequestClaimed && now < record.Permit.LeaseExpiresAtUnixNano {
			leased[record.ParentInvocationID] = true
		}
	}
	prune := make(map[identity.ID]bool)
	for invocation, expires := range latestExpiry {
		key := invocation.String()
		settled := true
		effect, admitted := working.effects[key]
		if admitted {
			settled = effect.Terminal() && !retainsLateProviderOwner(effect)
		} else if unresolvedWire[invocation] {
			settled = false
		}
		_, reconciling := working.serverRequestReconciliations[key]
		_, parentCancel := working.parentCancellationRequired[key]
		_, serverRequest := working.activeServerRequests[key]
		if activeSlots[key] || reconciling || parentCancel || serverRequest {
			settled = false
		}
		if settled {
			if now-expires < retention {
				continue
			}
		} else if now-expires < unsettledRetention || leased[invocation] {
			continue
		}
		prune[invocation] = true
		if admitted || recorded[invocation] {
			state.Retired[key] = nativeRetiredInvocation{RetiredAtUnixNano: now, Unsettled: !settled}
		}
	}
	if len(prune) != 0 {
		pruneNativeInvocations(state, prune)
	}
	retiredRetention := int64(nativeMaximumGrantLifetime) + retention
	for key, retired := range state.Retired {
		if now-retired.RetiredAtUnixNano >= retiredRetention {
			delete(state.Retired, key)
		}
	}
	if keep := nativeRetiredRetention(repository.maximumRecords); len(state.Retired) > keep {
		oldest := make([]string, 0, len(state.Retired))
		for key := range state.Retired {
			oldest = append(oldest, key)
		}
		slices.SortFunc(oldest, func(left, right string) int {
			if order := cmp.Compare(state.Retired[left].RetiredAtUnixNano, state.Retired[right].RetiredAtUnixNano); order != 0 {
				return order
			}
			return cmp.Compare(left, right)
		})
		for _, key := range oldest[:len(oldest)-keep] {
			delete(state.Retired, key)
		}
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
		// Only an unsettled invocation still holds any of these.
		delete(working.activeServerRequests, key)
		delete(working.serverRequestReconciliations, key)
		delete(working.parentCancellationRequired, key)
	}
	for scope, key := range working.active {
		var invocation identity.ID
		if invocation.UnmarshalText([]byte(key)) == nil && prune[invocation] {
			delete(working.active, scope)
		}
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
