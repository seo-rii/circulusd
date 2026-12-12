package agent

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"reflect"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/hancomac/circulusd/internal/canonical"
	"github.com/hancomac/circulusd/internal/identity"
)

type requestIdentity struct {
	tenantID             identity.ID
	workerID             string
	profile              PlacementProfile
	estimatedMemoryBytes uint64
}

type shard struct {
	spec                    ShardSpec
	process                 ShardProcess
	sessions                map[identity.ID]Placement
	estimatedResidentBytes  uint64
	rssBytes                uint64
	lastObservationSequence uint64
	draining                bool
	// drainDeadline is when Sweep force-recycles a draining shard that still
	// has resident sessions. It is zero until a Sweep first sees it draining.
	drainDeadline time.Time
	// exited is the process's exit notification; retired is closed once the
	// shard leaves the live map so its exit watcher can return.
	exited  <-chan struct{}
	retired chan struct{}
}

type launchPending struct {
	ctx       context.Context
	cancel    context.CancelFunc
	done      chan struct{}
	spec      ShardSpec
	sessions  map[identity.ID]struct{}
	waiters   int
	abandoned bool
	finished  bool
	adopted   bool
	result    launchResult
	cleanup   *stopPending
}

type launchResult struct {
	process ShardProcess
	exited  <-chan struct{}
	err     error
}

type launchClaim struct {
	request     PlacementRequest
	workerID    string
	fingerprint requestIdentity
	placement   Placement
	adopted     bool
}

type shardProcessKey struct {
	shardID         string
	shardGeneration ShardGeneration
}

type stopPending struct {
	spec      ShardSpec
	process   ShardProcess
	done      chan struct{}
	startOnce sync.Once
	err       error
	terminal  bool
}

type trackedStop struct {
	key     shardProcessKey
	pending *stopPending
	reason  string
}

// defaultManagerStopTimeout bounds one ShardProcess.Stop call. A workerd stop
// is at most a 30 s grace period plus a 30 s cgroup drain; a call that has not
// returned by then fails as retryable, so one hung stop cannot hold Sweep,
// Observe, a launch or an admission barrier forever. Sweep retries it.
const defaultManagerStopTimeout = 2 * time.Minute

type releaseCleanup struct {
	placementGeneration uint64
	key                 shardProcessKey
}

// Manager serializes placement metadata while performing process launches
// outside its mutex. A per-scope pending barrier coalesces concurrent cold
// starts without making a launcher callback part of the critical section.
type Manager struct {
	mu                  sync.Mutex
	shutdownGate        chan struct{}
	launcher            Launcher
	limits              Limits
	agentInstanceID     identity.ID
	shards              map[string]*shard
	placements          map[identity.ID]Placement
	latestGenerations   map[identity.ID]uint64
	releasedGenerations map[identity.ID]uint64
	requestIdentities   map[identity.ID]requestIdentity
	releaseCleanups     map[identity.ID]releaseCleanup
	lostGenerations     map[identity.ID]uint64
	pendingSessions     map[identity.ID]*launchPending
	pendingScopes       map[string]*launchPending
	pendingStops        map[shardProcessKey]*stopPending
	stopTimeout         time.Duration
	retryShardIDs       map[string]string
	nextShardSequence   uint64
	nextShardGeneration ShardGeneration
	closed              bool
	// now is the clock for shard creation and lifetime decisions. A request's
	// own Now is only its admission time: one request with a skewed clock
	// must not expire, and so irreversibly drain, every shard on the node.
	now func() time.Time
}

func NewManager(launcher Launcher, limits Limits) (*Manager, error) {
	if launcher == nil || limits.MaximumSessions <= 0 || limits.MemoryLimitBytes == 0 || limits.AdmissionMemoryWatermarkBytes == 0 || limits.AdmissionMemoryWatermarkBytes > limits.MemoryLimitBytes || limits.MaximumLifetime <= 0 || limits.DrainGracePeriod <= 0 {
		return nil, ErrInvalidConfig
	}
	agentInstanceID, err := identity.New(identity.Process)
	if err != nil {
		return nil, fmt.Errorf("generate agent instance identity: %w", err)
	}
	shutdownGate := make(chan struct{}, 1)
	shutdownGate <- struct{}{}
	return &Manager{
		shutdownGate:        shutdownGate,
		launcher:            launcher,
		limits:              limits,
		agentInstanceID:     agentInstanceID,
		shards:              make(map[string]*shard),
		placements:          make(map[identity.ID]Placement),
		latestGenerations:   make(map[identity.ID]uint64),
		releasedGenerations: make(map[identity.ID]uint64),
		requestIdentities:   make(map[identity.ID]requestIdentity),
		releaseCleanups:     make(map[identity.ID]releaseCleanup),
		lostGenerations:     make(map[identity.ID]uint64),
		pendingSessions:     make(map[identity.ID]*launchPending),
		pendingScopes:       make(map[string]*launchPending),
		pendingStops:        make(map[shardProcessKey]*stopPending),
		stopTimeout:         defaultManagerStopTimeout,
		retryShardIDs:       make(map[string]string),
		nextShardSequence:   1,
		nextShardGeneration: 1,
		now:                 time.Now,
	}, nil
}

func ValidateProfile(trust TrustClass, profile PlacementProfile) error {
	scopeStrength := -1
	switch profile.ProcessScope {
	case ScopeShared:
		scopeStrength = 0
	case ScopeTenant:
		scopeStrength = 1
	case ScopeSession:
		scopeStrength = 2
	default:
		return ErrInvalidRequest
	}
	isolationStrength := -1
	switch profile.OuterIsolation {
	case IsolationNone:
		isolationStrength = 0
	case IsolationNSJail, IsolationDocker:
		isolationStrength = 1
	case IsolationFirecracker:
		isolationStrength = 2
	default:
		return ErrInvalidRequest
	}
	minimumScope, minimumIsolation := 0, 0
	switch trust {
	case TrustPlatformReviewed:
	case TrustTenantReviewed:
		minimumScope = 1
	case TrustSignedThirdParty:
		minimumScope, minimumIsolation = 1, 1
	case TrustUnreviewed:
		minimumScope, minimumIsolation = 2, 2
	default:
		return ErrInvalidRequest
	}
	if scopeStrength < minimumScope || isolationStrength < minimumIsolation {
		return ErrIsolationDowngrade
	}
	return nil
}

func WorkerIdentity(sessionID identity.ID, runtime RuntimeIdentity) (string, error) {
	if sessionID.Kind() != identity.Session || !validDigest(runtime.RuntimeRevisionDigest) || runtime.PiAdapterABI == 0 {
		return "", ErrInvalidRequest
	}
	if _, err := time.Parse("2006-01-02", runtime.CompatibilityDate); err != nil {
		return "", fmt.Errorf("%w: compatibility date: %v", ErrInvalidRequest, err)
	}
	flags, err := canonical.NormalizeStringSet(runtime.CompatibilityFlags)
	if err != nil {
		return "", fmt.Errorf("%w: compatibility flags: %v", ErrInvalidRequest, err)
	}
	flagPayload := make(canonical.Array, len(flags))
	for index, flag := range flags {
		if flag == "" {
			return "", fmt.Errorf("%w: compatibility flag is empty", ErrInvalidRequest)
		}
		flagPayload[index] = flag
	}
	digest, err := canonical.StructuredDigest(
		"agent.worker-identity",
		1,
		canonical.Array{sessionID.String(), runtime.RuntimeRevisionDigest, runtime.PiAdapterABI, runtime.CompatibilityDate, flagPayload},
	)
	if err != nil {
		return "", fmt.Errorf("compute worker identity: %w", err)
	}
	return "pi/" + sessionID.String() + "/" + strings.Replace(digest, "sha256:", "sha256-", 1), nil
}

func (manager *Manager) Acquire(ctx context.Context, request PlacementRequest) (Placement, error) {
	if err := ctx.Err(); err != nil {
		return Placement{}, err
	}
	if manager == nil || manager.launcher == nil || request.TenantID.Kind() != identity.Tenant || request.SessionID.Kind() != identity.Session || request.PlacementGeneration == 0 || request.EstimatedMemoryBytes == 0 || request.Now.IsZero() || !validDigest(request.Runtime.RuntimeRevisionDigest) {
		return Placement{}, ErrInvalidRequest
	}
	if err := ValidateProfile(request.TrustClass, request.Profile); err != nil {
		return Placement{}, err
	}
	if request.EstimatedMemoryBytes > manager.limits.AdmissionMemoryWatermarkBytes || request.EstimatedMemoryBytes > manager.limits.MemoryLimitBytes {
		return Placement{}, ErrCapacity
	}
	workerID, err := WorkerIdentity(request.SessionID, request.Runtime)
	if err != nil {
		return Placement{}, err
	}
	fingerprint := requestIdentity{tenantID: request.TenantID, workerID: workerID, profile: request.Profile, estimatedMemoryBytes: request.EstimatedMemoryBytes}
	scopeKey := string(request.Profile.ProcessScope) + "/" + string(request.Profile.OuterIsolation)
	switch request.Profile.ProcessScope {
	case ScopeTenant:
		scopeKey += "/" + request.TenantID.String()
	case ScopeSession:
		scopeKey += "/" + request.SessionID.String()
	}

	for {
		if err := ctx.Err(); err != nil {
			return Placement{}, err
		}
		var stopBeforePlacement *trackedStop
		manager.mu.Lock()
		if manager.closed {
			manager.mu.Unlock()
			return Placement{}, ErrManagerClosed
		}
		if pending := manager.pendingSessions[request.SessionID]; pending != nil {
			if !pending.abandoned && pending.spec.ScopeKey == scopeKey &&
				manager.latestGenerations[request.SessionID] == request.PlacementGeneration &&
				manager.releasedGenerations[request.SessionID] != request.PlacementGeneration &&
				manager.requestIdentities[request.SessionID] == fingerprint {
				pending.waiters++
				pending.sessions[request.SessionID] = struct{}{}
				manager.mu.Unlock()
				claim := &launchClaim{request: request, workerID: workerID, fingerprint: fingerprint}
				if err := manager.waitForLaunch(ctx, pending, claim); err != nil {
					return Placement{}, err
				}
				if claim.adopted {
					return claim.placement, nil
				}
				continue
			}
			done := pending.done
			manager.mu.Unlock()
			select {
			case <-ctx.Done():
				return Placement{}, ctx.Err()
			case <-done:
				continue
			}
		}
		latest := manager.latestGenerations[request.SessionID]
		if request.PlacementGeneration < latest {
			manager.mu.Unlock()
			return Placement{}, ErrStalePlacement
		}
		if manager.releasedGenerations[request.SessionID] == request.PlacementGeneration {
			manager.mu.Unlock()
			return Placement{}, ErrStalePlacement
		}
		if request.PlacementGeneration == latest && latest != 0 {
			if existingIdentity := manager.requestIdentities[request.SessionID]; existingIdentity != fingerprint {
				manager.mu.Unlock()
				return Placement{}, ErrPlacementConflict
			}
			if manager.lostGenerations[request.SessionID] == request.PlacementGeneration {
				manager.mu.Unlock()
				return Placement{}, ErrShardLost
			}
			if existing, found := manager.placements[request.SessionID]; found {
				// The process may already have exited while its watcher is
				// waiting for this lock. Fence all residents before replying.
				current := manager.shards[existing.ShardID]
				if current == nil {
					manager.mu.Unlock()
					return Placement{}, ErrShardLost
				}
				if channelClosed(current.exited) {
					stop := manager.failShardLocked(current, "stop exited workerd shard")
					manager.mu.Unlock()
					manager.startTrackedStop(stop)
					return Placement{}, ErrShardLost
				}
				existing.Replayed = true
				manager.mu.Unlock()
				return existing, nil
			}
		}
		if request.PlacementGeneration > latest {
			oldIdentity := manager.requestIdentities[request.SessionID]
			// A newer generation may move a session to another runtime or
			// profile, never to another tenant.
			if latest != 0 && oldIdentity.tenantID != request.TenantID {
				manager.mu.Unlock()
				return Placement{}, ErrPlacementConflict
			}
			delete(manager.lostGenerations, request.SessionID)
			manager.latestGenerations[request.SessionID] = request.PlacementGeneration
			manager.requestIdentities[request.SessionID] = fingerprint
			if existing, found := manager.placements[request.SessionID]; found {
				delete(manager.placements, request.SessionID)
				if oldShard := manager.shards[existing.ShardID]; oldShard != nil {
					delete(oldShard.sessions, request.SessionID)
					if oldShard.estimatedResidentBytes < oldIdentity.estimatedMemoryBytes {
						manager.mu.Unlock()
						return Placement{}, ErrInvalidConfig
					}
					oldShard.estimatedResidentBytes -= oldIdentity.estimatedMemoryBytes
					if existing.Profile.ProcessScope == ScopeSession {
						oldShard.draining = true
					}
					if oldShard.draining && len(oldShard.sessions) == 0 {
						manager.removeShardLocked(oldShard)
						pendingStop := manager.trackStopLocked(oldShard.spec, oldShard.process)
						stopBeforePlacement = &trackedStop{
							key: shardProcessKeyFor(oldShard.spec), pending: pendingStop,
							reason: "stop replaced session shard",
						}
					}
				}
			}
		} else if latest == 0 {
			manager.latestGenerations[request.SessionID] = request.PlacementGeneration
			manager.requestIdentities[request.SessionID] = fingerprint
		}
		if stopBeforePlacement != nil {
			manager.mu.Unlock()
			if err := manager.executeTrackedStop(ctx, *stopBeforePlacement); err != nil {
				return Placement{}, err
			}
			continue
		}
		// A session-scope shard serves only this session, so its earlier
		// shards must be gone before the session is admitted again. Other
		// scopes wait only for the earlier generations of the shard slot they
		// are about to launch (below); a sibling's cleanup never delays them.
		if request.Profile.ProcessScope == ScopeSession {
			if priorStop := manager.firstPendingStopLocked(func(_ shardProcessKey, pending *stopPending) bool {
				return pending.spec.ScopeKey == scopeKey
			}); priorStop != nil {
				manager.mu.Unlock()
				if err := manager.executeTrackedStop(ctx, *priorStop); err != nil {
					return Placement{}, err
				}
				continue
			}
		}

		candidates := make([]*shard, 0)
		expiredStops := make([]trackedStop, 0)
		for _, candidate := range manager.shards {
			if channelClosed(candidate.exited) {
				expiredStops = append(expiredStops, manager.failShardLocked(candidate, "stop exited workerd shard"))
				continue
			}
			if !manager.now().Before(candidate.spec.CreatedAt.Add(manager.limits.MaximumLifetime)) {
				candidate.draining = true
				if len(candidate.sessions) == 0 {
					manager.removeShardLocked(candidate)
					expiredStops = append(expiredStops, trackedStop{
						key:     shardProcessKeyFor(candidate.spec),
						pending: manager.trackStopLocked(candidate.spec, candidate.process),
						reason:  "stop expired workerd shard",
					})
				}
				continue
			}
			if candidate.spec.ScopeKey != scopeKey || candidate.spec.Profile != request.Profile || candidate.draining || len(candidate.sessions) >= manager.limits.MaximumSessions {
				continue
			}
			usedBytes := candidate.estimatedResidentBytes
			if candidate.rssBytes > usedBytes {
				usedBytes = candidate.rssBytes
			}
			if request.EstimatedMemoryBytes > manager.limits.AdmissionMemoryWatermarkBytes-usedBytes || request.EstimatedMemoryBytes > manager.limits.MemoryLimitBytes-usedBytes {
				continue
			}
			candidates = append(candidates, candidate)
		}
		if len(expiredStops) > 0 {
			// Stops are only started here. A session-scope request joins its
			// own session's stop on the next pass, so that failure still fails
			// this Acquire; any other failed stop is retried by Sweep or by the
			// next launch of the same shard slot.
			manager.mu.Unlock()
			for _, stop := range expiredStops {
				manager.startTrackedStop(stop)
			}
			continue
		}
		sort.Slice(candidates, func(left, right int) bool {
			if len(candidates[left].sessions) != len(candidates[right].sessions) {
				return len(candidates[left].sessions) < len(candidates[right].sessions)
			}
			return candidates[left].spec.ShardID < candidates[right].spec.ShardID
		})
		if len(candidates) > 0 {
			selected := candidates[0]
			placement := Placement{
				TenantID: request.TenantID, SessionID: request.SessionID,
				PlacementGeneration: request.PlacementGeneration,
				ShardID:             selected.spec.ShardID, WorkerID: workerID,
				Profile: request.Profile, AdmittedAt: request.Now,
			}
			selected.sessions[request.SessionID] = placement
			selected.estimatedResidentBytes += request.EstimatedMemoryBytes
			manager.placements[request.SessionID] = placement
			manager.mu.Unlock()
			return placement, nil
		}

		if pending := manager.pendingScopes[scopeKey]; pending != nil {
			if !pending.abandoned {
				pending.waiters++
				pending.sessions[request.SessionID] = struct{}{}
				manager.pendingSessions[request.SessionID] = pending
				manager.mu.Unlock()
				claim := &launchClaim{request: request, workerID: workerID, fingerprint: fingerprint}
				if err := manager.waitForLaunch(ctx, pending, claim); err != nil {
					return Placement{}, err
				}
				if claim.adopted {
					return claim.placement, nil
				}
				continue
			}
			done := pending.done
			manager.mu.Unlock()
			select {
			case <-ctx.Done():
				return Placement{}, ctx.Err()
			case <-done:
				continue
			}
		}
		if retryShardID := manager.retryShardIDs[scopeKey]; retryShardID != "" {
			if priorStop := manager.firstPendingStopLocked(func(key shardProcessKey, _ *stopPending) bool {
				return key.shardID == retryShardID
			}); priorStop != nil && priorStop.pending.terminal {
				// A slot whose cleanup failed terminally is never launched
				// again; the scope moves on to a fresh shard ID.
				delete(manager.retryShardIDs, scopeKey)
			} else if priorStop != nil {
				manager.mu.Unlock()
				if err := manager.executeTrackedStop(ctx, *priorStop); err != nil {
					return Placement{}, err
				}
				continue
			}
		}
		shardGeneration := manager.nextShardGeneration
		if shardGeneration == 0 {
			manager.mu.Unlock()
			return Placement{}, fmt.Errorf("%w: shard generation exhausted", ErrInvalidConfig)
		}
		if shardGeneration == ^ShardGeneration(0) {
			manager.nextShardGeneration = 0
		} else {
			manager.nextShardGeneration++
		}
		shardID := manager.retryShardIDs[scopeKey]
		if shardID == "" {
			shardID = fmt.Sprintf("agent-shard-%020d", manager.nextShardSequence)
			manager.nextShardSequence++
		}
		spec := ShardSpec{
			AgentInstanceID: manager.agentInstanceID,
			ShardID:         shardID,
			ShardGeneration: shardGeneration,
			ScopeKey:        scopeKey,
			Profile:         request.Profile,
			Limits:          manager.limits,
			CreatedAt:       manager.now(),
		}
		launchCtx, cancelLaunch := context.WithCancel(context.Background())
		pending := &launchPending{
			ctx:      launchCtx,
			cancel:   cancelLaunch,
			done:     make(chan struct{}),
			spec:     spec,
			sessions: map[identity.ID]struct{}{request.SessionID: {}},
			waiters:  1,
		}
		manager.pendingScopes[scopeKey] = pending
		manager.pendingSessions[request.SessionID] = pending
		manager.mu.Unlock()
		go manager.runLaunch(pending)
		claim := &launchClaim{request: request, workerID: workerID, fingerprint: fingerprint}
		if err := manager.waitForLaunch(ctx, pending, claim); err != nil {
			return Placement{}, err
		}
		if claim.adopted {
			return claim.placement, nil
		}
	}
}

func (manager *Manager) waitForLaunch(ctx context.Context, pending *launchPending, claim *launchClaim) error {
	if claim == nil {
		return ErrInvalidConfig
	}
	ctxDone := ctx.Done()
	waitErr := ctx.Err()
	if waitErr == nil {
		select {
		case <-ctxDone:
			waitErr = ctx.Err()
			if waitErr == nil {
				waitErr = context.Canceled
			}
		case <-pending.done:
		}
	}

	var cancel context.CancelFunc
	var cleanup *trackedStop
	manager.mu.Lock()
	canceled := waitErr != nil
	if !canceled {
		select {
		case <-ctxDone:
			canceled = true
		default:
		}
	}
	if pending.waiters <= 0 {
		manager.mu.Unlock()
		return ErrInvalidConfig
	}
	pending.waiters--
	if canceled {
		if pending.waiters == 0 && !pending.adopted {
			manager.retryShardIDs[pending.spec.ScopeKey] = pending.spec.ShardID
			if !pending.finished {
				if !pending.abandoned {
					pending.abandoned = true
					cancel = pending.cancel
				}
			} else if pending.result.err == nil && pending.result.process != nil {
				stop := manager.transferSuccessfulLaunchLocked(pending)
				cleanup = &trackedStop{
					key: shardProcessKeyFor(pending.spec), pending: stop,
					reason: "stop unadopted workerd process after caller cancellation",
				}
			}
		}
		manager.mu.Unlock()
		if cancel != nil {
			cancel()
		}
		if cleanup != nil {
			manager.startTrackedStop(*cleanup)
		}
		if waitErr == nil {
			waitErr = ctx.Err()
			if waitErr == nil {
				waitErr = context.Canceled
			}
		}
		return waitErr
	}
	if !pending.finished {
		manager.mu.Unlock()
		return ErrInvalidConfig
	}
	if pending.result.err != nil {
		resultErr := pending.result.err
		manager.mu.Unlock()
		return resultErr
	}
	if manager.closed {
		if !pending.adopted {
			stop := manager.transferSuccessfulLaunchLocked(pending)
			cleanup = &trackedStop{
				key: shardProcessKeyFor(pending.spec), pending: stop,
				reason: "stop unadopted workerd process after manager shutdown",
			}
		}
		manager.mu.Unlock()
		if cleanup != nil {
			manager.startTrackedStop(*cleanup)
		}
		return ErrManagerClosed
	}
	if pending.adopted {
		manager.mu.Unlock()
		return nil
	}
	claimErr := error(nil)
	if manager.latestGenerations[claim.request.SessionID] != claim.request.PlacementGeneration || manager.releasedGenerations[claim.request.SessionID] == claim.request.PlacementGeneration {
		claimErr = ErrStalePlacement
	} else if manager.requestIdentities[claim.request.SessionID] != claim.fingerprint {
		claimErr = ErrPlacementConflict
	} else if pending.spec.ScopeKey == "" || manager.shards[pending.spec.ShardID] != nil || manager.placements[claim.request.SessionID] != (Placement{}) {
		claimErr = ErrInvalidConfig
	} else if channelClosed(pending.result.exited) {
		claimErr = fmt.Errorf("launch workerd shard: %w: process exited before placement", ErrShardLost)
	} else if !manager.now().Before(pending.spec.CreatedAt.Add(manager.limits.MaximumLifetime)) {
		// Launch time counts toward the shard lifetime. No placement has
		// been admitted yet, so the caller may retry the same generation.
		claimErr = fmt.Errorf("launch workerd shard: %w: lifetime elapsed before placement", ErrCapacity)
	}
	if claimErr != nil {
		if pending.waiters == 0 {
			stop := manager.transferSuccessfulLaunchLocked(pending)
			cleanup = &trackedStop{
				key: shardProcessKeyFor(pending.spec), pending: stop,
				reason: "stop workerd process without a valid launch claim",
			}
		}
		manager.mu.Unlock()
		if cleanup != nil {
			manager.startTrackedStop(*cleanup)
		}
		return claimErr
	}
	placement := Placement{
		TenantID: claim.request.TenantID, SessionID: claim.request.SessionID,
		PlacementGeneration: claim.request.PlacementGeneration,
		ShardID:             pending.spec.ShardID, WorkerID: claim.workerID,
		Profile: claim.request.Profile, AdmittedAt: claim.request.Now,
	}
	adopted := &shard{
		spec: pending.spec, process: pending.result.process,
		sessions:               map[identity.ID]Placement{claim.request.SessionID: placement},
		estimatedResidentBytes: claim.request.EstimatedMemoryBytes,
		exited:                 pending.result.exited,
		retired:                make(chan struct{}),
	}
	manager.shards[pending.spec.ShardID] = adopted
	manager.placements[claim.request.SessionID] = placement
	pending.adopted = true
	if manager.retryShardIDs[pending.spec.ScopeKey] == pending.spec.ShardID {
		delete(manager.retryShardIDs, pending.spec.ScopeKey)
	}
	manager.removeLaunchPendingLocked(pending)
	claim.placement = placement
	claim.adopted = true
	manager.mu.Unlock()
	go manager.watchShardExit(adopted)
	return nil
}

// removeLaunchPendingLocked releases only the launch barrier; process
// ownership must already be in either shards or pendingStops.
func (manager *Manager) removeLaunchPendingLocked(pending *launchPending) {
	if manager.pendingScopes[pending.spec.ScopeKey] == pending {
		delete(manager.pendingScopes, pending.spec.ScopeKey)
	}
	for sessionID := range pending.sessions {
		if manager.pendingSessions[sessionID] == pending {
			delete(manager.pendingSessions, sessionID)
		}
	}
}

// transferSuccessfulLaunchLocked moves one finished, unadopted process into
// the generation-keyed cleanup ledger. It does not invoke process callbacks.
func (manager *Manager) transferSuccessfulLaunchLocked(pending *launchPending) *stopPending {
	pending.abandoned = true
	manager.retryShardIDs[pending.spec.ScopeKey] = pending.spec.ShardID
	manager.removeLaunchPendingLocked(pending)
	if pending.cleanup == nil {
		pending.cleanup = manager.trackStopLocked(pending.spec, pending.result.process)
	}
	return pending.cleanup
}

func (manager *Manager) runLaunch(pending *launchPending) {
	process, launchErr := manager.launcher.Start(pending.ctx, pending.spec)
	processIsNil := process == nil
	if !processIsNil {
		value := reflect.ValueOf(process)
		switch value.Kind() {
		case reflect.Chan, reflect.Func, reflect.Interface, reflect.Map, reflect.Pointer, reflect.Slice:
			processIsNil = value.IsNil()
		}
	}
	outcomeErr := launchErr
	var exited <-chan struct{}
	if processIsNil {
		if outcomeErr == nil {
			outcomeErr = ErrInvalidConfig
		}
	} else {
		processID := process.ID()
		processAgentInstanceID := process.AgentInstanceID()
		processShardGeneration := process.ShardGeneration()
		exited = process.Exited()
		if processID != pending.spec.ShardID ||
			processAgentInstanceID != pending.spec.AgentInstanceID ||
			processShardGeneration != pending.spec.ShardGeneration ||
			exited == nil {
			if outcomeErr == nil {
				outcomeErr = ErrInvalidConfig
			} else if !errors.Is(outcomeErr, ErrInvalidConfig) {
				outcomeErr = errors.Join(outcomeErr, ErrInvalidConfig)
			}
		}
	}
	var rejectedProcess ShardProcess
	manager.mu.Lock()
	if outcomeErr == nil {
		if manager.closed {
			outcomeErr = ErrManagerClosed
			rejectedProcess = process
		} else if pending.abandoned || pending.waiters == 0 {
			outcomeErr = context.Canceled
			rejectedProcess = process
		} else {
			pending.result = launchResult{process: process, exited: exited}
			pending.finished = true
			close(pending.done)
			manager.mu.Unlock()
			pending.cancel()
			return
		}
	} else if !processIsNil {
		rejectedProcess = process
	}
	if rejectedProcess == nil {
		pending.result = launchResult{err: fmt.Errorf("launch workerd shard: %w", outcomeErr)}
		pending.finished = true
		manager.retryShardIDs[pending.spec.ScopeKey] = pending.spec.ShardID
		manager.removeLaunchPendingLocked(pending)
		close(pending.done)
		manager.mu.Unlock()
		pending.cancel()
		return
	}
	rejectedStop := trackedStop{
		key:     shardProcessKeyFor(pending.spec),
		pending: manager.trackStopLocked(pending.spec, rejectedProcess),
		reason:  "stop rejected workerd process",
	}
	manager.mu.Unlock()

	if stopErr := manager.executeTrackedStop(context.Background(), rejectedStop); stopErr != nil {
		outcomeErr = errors.Join(outcomeErr, stopErr)
	}
	manager.mu.Lock()
	pending.result = launchResult{err: fmt.Errorf("launch workerd shard: %w", outcomeErr)}
	pending.finished = true
	manager.retryShardIDs[pending.spec.ScopeKey] = pending.spec.ShardID
	manager.removeLaunchPendingLocked(pending)
	close(pending.done)
	manager.mu.Unlock()
	pending.cancel()
}

func (manager *Manager) Release(ctx context.Context, request ReleaseRequest) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if manager == nil || request.SessionID.Kind() != identity.Session || request.PlacementGeneration == 0 {
		return ErrInvalidRequest
	}
	manager.mu.Lock()
	if manager.closed {
		manager.mu.Unlock()
		return ErrManagerClosed
	}
	latest := manager.latestGenerations[request.SessionID]
	if request.PlacementGeneration < latest {
		manager.mu.Unlock()
		return ErrStalePlacement
	}
	if request.PlacementGeneration > latest || latest == 0 {
		manager.mu.Unlock()
		return ErrPlacementNotFound
	}
	placement, found := manager.placements[request.SessionID]
	if !found {
		manager.releasedGenerations[request.SessionID] = request.PlacementGeneration
		if manager.lostGenerations[request.SessionID] == request.PlacementGeneration {
			delete(manager.lostGenerations, request.SessionID)
		}
		manager.forgetSessionRetrySlotLocked(request.SessionID)
		cleanup, cleanupFound := manager.releaseCleanups[request.SessionID]
		if cleanupFound && cleanup.placementGeneration == request.PlacementGeneration {
			if pending := manager.pendingStops[cleanup.key]; pending != nil {
				pending, _ = manager.selectStopEpochLocked(pending.spec, pending.process, false)
			}
			if pending := manager.pendingStops[cleanup.key]; pending != nil {
				stop := trackedStop{
					key: cleanup.key, pending: pending, reason: "wait for released workerd shard cleanup",
				}
				manager.mu.Unlock()
				return manager.executeTrackedStop(ctx, stop)
			}
			delete(manager.releaseCleanups, request.SessionID)
		}
		manager.mu.Unlock()
		return nil
	}
	delete(manager.placements, request.SessionID)
	manager.releasedGenerations[request.SessionID] = request.PlacementGeneration
	manager.forgetSessionRetrySlotLocked(request.SessionID)
	currentIdentity := manager.requestIdentities[request.SessionID]
	currentShard := manager.shards[placement.ShardID]
	var stop *trackedStop
	if currentShard != nil {
		delete(currentShard.sessions, request.SessionID)
		currentShard.estimatedResidentBytes -= currentIdentity.estimatedMemoryBytes
		if placement.Profile.ProcessScope == ScopeSession {
			currentShard.draining = true
		}
		if currentShard.draining && len(currentShard.sessions) == 0 {
			manager.removeShardLocked(currentShard)
			stop = &trackedStop{
				key:     shardProcessKeyFor(currentShard.spec),
				pending: manager.trackStopLocked(currentShard.spec, currentShard.process),
				reason:  "stop empty workerd shard",
			}
			manager.releaseCleanups[request.SessionID] = releaseCleanup{
				placementGeneration: request.PlacementGeneration,
				key:                 stop.key,
			}
		}
	}
	manager.mu.Unlock()
	if stop != nil {
		return manager.executeTrackedStop(ctx, *stop)
	}
	return nil
}

// Observe validates shape, manager state, boot identity, shard existence,
// shard generation, and sequence in that order before mutating live state.
func (manager *Manager) Observe(observation ShardObservation) error {
	if manager == nil || observation.AgentInstanceID.Kind() != identity.Process || observation.ShardID == "" ||
		observation.ShardGeneration == 0 || observation.ObservationSequence == 0 || observation.ObservedAt.IsZero() {
		return ErrInvalidRequest
	}
	manager.mu.Lock()
	if manager.closed {
		manager.mu.Unlock()
		return ErrManagerClosed
	}
	if observation.AgentInstanceID != manager.agentInstanceID {
		manager.mu.Unlock()
		return ErrStaleObservation
	}
	current := manager.shards[observation.ShardID]
	if current == nil {
		manager.mu.Unlock()
		return ErrShardNotFound
	}
	if observation.AgentInstanceID != current.spec.AgentInstanceID ||
		observation.ShardGeneration != current.spec.ShardGeneration {
		manager.mu.Unlock()
		return ErrStaleObservation
	}
	if observation.ObservationSequence <= current.lastObservationSequence {
		manager.mu.Unlock()
		return ErrStaleObservationSequence
	}
	current.lastObservationSequence = observation.ObservationSequence
	current.rssBytes = observation.RSSBytes
	if observation.OOMObserved || observation.HeapPressure || observation.RSSBytes >= manager.limits.AdmissionMemoryWatermarkBytes {
		current.draining = true
	}
	var stop *trackedStop
	if current.draining && len(current.sessions) == 0 {
		manager.removeShardLocked(current)
		stop = &trackedStop{
			key:     shardProcessKeyFor(current.spec),
			pending: manager.trackStopLocked(current.spec, current.process),
			reason:  "stop drained workerd shard",
		}
	}
	manager.mu.Unlock()
	if stop != nil {
		return manager.executeTrackedStop(context.Background(), *stop)
	}
	return nil
}

// Shutdown permanently fences admission, waits for launches and previously
// initiated stops to leave their critical windows, and then drains every shard.
// A canceled or failed call may be retried. Retryable Stop failures get a fresh
// epoch; terminal cleanup failures remain cached without another Stop call.
func (manager *Manager) Shutdown(ctx context.Context) error {
	if manager == nil || ctx == nil || manager.shutdownGate == nil {
		return ErrInvalidRequest
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-manager.shutdownGate:
	}
	defer func() { manager.shutdownGate <- struct{}{} }()

	for {
		manager.mu.Lock()
		manager.closed = true
		launches := make([]<-chan struct{}, 0, len(manager.pendingScopes))
		for _, pending := range manager.pendingScopes {
			if pending.finished {
				if !pending.adopted && pending.result.err == nil && pending.result.process != nil {
					manager.transferSuccessfulLaunchLocked(pending)
				}
				continue
			}
			launches = append(launches, pending.done)
		}
		manager.mu.Unlock()
		if len(launches) == 0 {
			break
		}
		for _, done := range launches {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-done:
			}
		}
	}

	manager.mu.Lock()
	shardIDs := make([]string, 0, len(manager.shards))
	for shardID := range manager.shards {
		shardIDs = append(shardIDs, shardID)
	}
	sort.Strings(shardIDs)
	stops := make([]trackedStop, 0, len(shardIDs)+len(manager.pendingStops))
	newStops := make(map[shardProcessKey]struct{}, len(shardIDs))
	for _, shardID := range shardIDs {
		current := manager.shards[shardID]
		manager.removeShardLocked(current)
		for sessionID := range current.sessions {
			delete(manager.placements, sessionID)
		}
		key := shardProcessKeyFor(current.spec)
		pending := manager.trackStopLocked(current.spec, current.process)
		stops = append(stops, trackedStop{
			key: key, pending: pending, reason: "stop workerd shard during shutdown",
		})
		newStops[key] = struct{}{}
	}
	pendingKeys := make([]shardProcessKey, 0, len(manager.pendingStops))
	for key := range manager.pendingStops {
		if _, newlyTracked := newStops[key]; !newlyTracked {
			pendingKeys = append(pendingKeys, key)
		}
	}
	sort.Slice(pendingKeys, func(left, right int) bool {
		if pendingKeys[left].shardID != pendingKeys[right].shardID {
			return pendingKeys[left].shardID < pendingKeys[right].shardID
		}
		return pendingKeys[left].shardGeneration < pendingKeys[right].shardGeneration
	})
	for _, key := range pendingKeys {
		previous := manager.pendingStops[key]
		pending, fresh := manager.selectStopEpochLocked(previous.spec, previous.process, false)
		if pending == nil {
			continue
		}
		reason := "wait for workerd shard stop during shutdown"
		if fresh {
			reason = "retry uncertain workerd shard stop during shutdown"
		}
		stops = append(stops, trackedStop{key: key, pending: pending, reason: reason})
	}
	manager.placements = make(map[identity.ID]Placement)
	sort.Slice(stops, func(left, right int) bool {
		if stops[left].key.shardID != stops[right].key.shardID {
			return stops[left].key.shardID < stops[right].key.shardID
		}
		return stops[left].key.shardGeneration < stops[right].key.shardGeneration
	})
	manager.mu.Unlock()

	for _, stop := range stops {
		manager.startTrackedStop(stop)
	}
	var stopErr error
	for _, stop := range stops {
		if err := manager.executeTrackedStop(ctx, stop); err != nil {
			stopErr = errors.Join(stopErr, err)
			if ctx.Err() != nil {
				break
			}
		}
	}
	return stopErr
}

// trackStopLocked transfers process ownership from the live shard map to a
// manager-owned cleanup epoch. manager.mu must be held by the caller.
func (manager *Manager) trackStopLocked(spec ShardSpec, process ShardProcess) *stopPending {
	pending, _ := manager.selectStopEpochLocked(spec, process, true)
	return pending
}

// selectStopEpochLocked joins unfinished work, replays a completed terminal
// result, or installs one fresh epoch after a retryable result. A missing
// record is created only while ownership is being transferred into cleanup.
// manager.mu must be held by the caller.
func (manager *Manager) selectStopEpochLocked(spec ShardSpec, process ShardProcess, create bool) (*stopPending, bool) {
	key := shardProcessKeyFor(spec)
	pending := manager.pendingStops[key]
	if pending == nil {
		if !create {
			return nil, false
		}
		pending = &stopPending{spec: spec, process: process, done: make(chan struct{})}
		manager.pendingStops[key] = pending
		return pending, true
	}
	select {
	case <-pending.done:
		if pending.err == nil {
			if manager.pendingStops[key] == pending {
				manager.forgetStopLocked(key)
			}
			if !create {
				return nil, false
			}
		} else if pending.terminal {
			return pending, false
		}
		pending = &stopPending{spec: pending.spec, process: pending.process, done: make(chan struct{})}
		manager.pendingStops[key] = pending
		return pending, true
	default:
		return pending, false
	}
}

// firstPendingStopLocked returns the lowest shard generation cleanup that
// matches, joined or retried in its current epoch, or nil. manager.mu must be
// held by the caller.
func (manager *Manager) firstPendingStopLocked(matches func(shardProcessKey, *stopPending) bool) *trackedStop {
	var priorStop *trackedStop
	for key, pending := range manager.pendingStops {
		if !matches(key, pending) {
			continue
		}
		if priorStop == nil || key.shardID < priorStop.key.shardID || (key.shardID == priorStop.key.shardID && key.shardGeneration < priorStop.key.shardGeneration) {
			priorStop = &trackedStop{
				key: key, pending: pending, reason: "wait for prior workerd shard generation cleanup",
			}
		}
	}
	if priorStop == nil {
		return nil
	}
	priorStop.pending, _ = manager.selectStopEpochLocked(priorStop.pending.spec, priorStop.pending.process, false)
	if priorStop.pending == nil {
		// The matched cleanup had already succeeded and is now forgotten.
		return manager.firstPendingStopLocked(matches)
	}
	return priorStop
}

func (manager *Manager) startTrackedStop(stop trackedStop) {
	stop.pending.startOnce.Do(func() {
		go func() {
			stopCtx, cancel := context.WithTimeout(context.Background(), manager.stopTimeout)
			err := stop.pending.process.Stop(stopCtx)
			cancel()
			terminal := errors.Is(err, ErrTerminalShardCleanup)
			manager.mu.Lock()
			stop.pending.err = err
			stop.pending.terminal = terminal
			close(stop.pending.done)
			if err == nil && manager.pendingStops[stop.key] == stop.pending {
				manager.forgetStopLocked(stop.key)
			}
			manager.mu.Unlock()
		}()
	})
}

func (manager *Manager) executeTrackedStop(ctx context.Context, stop trackedStop) error {
	manager.startTrackedStop(stop)
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-stop.pending.done:
		manager.mu.Lock()
		err := stop.pending.err
		manager.mu.Unlock()
		if err != nil {
			return fmt.Errorf("%s: %w", stop.reason, err)
		}
		return nil
	}
}

// forgetStopLocked drops a cleanup epoch that succeeded, together with the
// release records that only existed so a Release could join it.
// manager.mu must be held by the caller.
func (manager *Manager) forgetStopLocked(key shardProcessKey) {
	delete(manager.pendingStops, key)
	for sessionID, cleanup := range manager.releaseCleanups {
		if cleanup.key == key {
			delete(manager.releaseCleanups, sessionID)
		}
	}
}

// forgetSessionRetrySlotLocked drops the retry shard ID of a released
// session-scope session. Its scope key names the session, so nothing else can
// reuse the slot; it is kept only while a launch or a stop still uses it.
// manager.mu must be held by the caller.
func (manager *Manager) forgetSessionRetrySlotLocked(sessionID identity.ID) {
	profile := manager.requestIdentities[sessionID].profile
	if profile.ProcessScope != ScopeSession {
		return
	}
	scopeKey := string(profile.ProcessScope) + "/" + string(profile.OuterIsolation) + "/" + sessionID.String()
	shardID, found := manager.retryShardIDs[scopeKey]
	if !found || manager.pendingScopes[scopeKey] != nil {
		return
	}
	for key := range manager.pendingStops {
		if key.shardID == shardID {
			return
		}
	}
	delete(manager.retryShardIDs, scopeKey)
}

// removeShardLocked takes one shard out of the live routing map and releases
// its exit watcher. Process ownership must move into pendingStops by the
// caller. manager.mu must be held by the caller.
func (manager *Manager) removeShardLocked(current *shard) {
	if manager.shards[current.spec.ShardID] == current {
		delete(manager.shards, current.spec.ShardID)
	}
	if current.retired != nil && !channelClosed(current.retired) {
		close(current.retired)
	}
}

// failShardLocked removes a shard that can no longer serve its resident
// sessions: its process exited, or its drain deadline passed. Every resident
// placement generation is fenced as lost, so a replayed Acquire fails closed
// instead of resolving to a dead or recycled process, and a Release of that
// generation joins the shard's cleanup. manager.mu must be held by the caller.
func (manager *Manager) failShardLocked(current *shard, reason string) trackedStop {
	manager.removeShardLocked(current)
	key := shardProcessKeyFor(current.spec)
	for sessionID, placement := range current.sessions {
		if manager.placements[sessionID] == placement {
			delete(manager.placements, sessionID)
		}
		manager.lostGenerations[sessionID] = placement.PlacementGeneration
		manager.releaseCleanups[sessionID] = releaseCleanup{
			placementGeneration: placement.PlacementGeneration,
			key:                 key,
		}
	}
	current.sessions = map[identity.ID]Placement{}
	current.estimatedResidentBytes = 0
	return trackedStop{
		key:     key,
		pending: manager.trackStopLocked(current.spec, current.process),
		reason:  reason,
	}
}

// watchShardExit fails one adopted shard as soon as its process reports an
// exit, unless the shard already left the live map for another reason.
func (manager *Manager) watchShardExit(current *shard) {
	select {
	case <-current.retired:
		return
	case <-current.exited:
	}
	manager.mu.Lock()
	if manager.closed || manager.shards[current.spec.ShardID] != current {
		manager.mu.Unlock()
		return
	}
	stop := manager.failShardLocked(current, "stop exited workerd shard")
	manager.mu.Unlock()
	manager.startTrackedStop(stop)
}

// Sweep applies lifetime and drain policy without waiting for an Acquire. It
// marks shards past MaximumLifetime as draining, stops draining shards with no
// resident sessions, force-recycles draining shards whose DrainGracePeriod
// has elapsed (their resident placements fail with ErrShardLost), fails shards
// whose process exited, and retries retryable cleanup failures. now is the
// caller's clock and must not be zero. Sweep waits for the stops it started.
func (manager *Manager) Sweep(ctx context.Context, now time.Time) error {
	if manager == nil || ctx == nil || now.IsZero() {
		return ErrInvalidRequest
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	manager.mu.Lock()
	if manager.closed {
		manager.mu.Unlock()
		return ErrManagerClosed
	}
	shardIDs := make([]string, 0, len(manager.shards))
	for shardID := range manager.shards {
		shardIDs = append(shardIDs, shardID)
	}
	sort.Strings(shardIDs)
	stops := make([]trackedStop, 0)
	for _, shardID := range shardIDs {
		current := manager.shards[shardID]
		if channelClosed(current.exited) {
			stops = append(stops, manager.failShardLocked(current, "stop exited workerd shard"))
			continue
		}
		expiry := current.spec.CreatedAt.Add(manager.limits.MaximumLifetime)
		if !now.Before(expiry) {
			current.draining = true
			if forced := expiry.Add(manager.limits.DrainGracePeriod); current.drainDeadline.IsZero() || forced.Before(current.drainDeadline) {
				current.drainDeadline = forced
			}
		}
		if !current.draining {
			continue
		}
		if current.drainDeadline.IsZero() {
			current.drainDeadline = now.Add(manager.limits.DrainGracePeriod)
		}
		if len(current.sessions) == 0 {
			manager.removeShardLocked(current)
			stops = append(stops, trackedStop{
				key:     shardProcessKeyFor(current.spec),
				pending: manager.trackStopLocked(current.spec, current.process),
				reason:  "stop drained workerd shard",
			})
			continue
		}
		if !now.Before(current.drainDeadline) {
			stops = append(stops, manager.failShardLocked(current, "force-recycle draining workerd shard"))
		}
	}
	scheduled := make(map[shardProcessKey]struct{}, len(stops))
	for _, stop := range stops {
		scheduled[stop.key] = struct{}{}
	}
	retryKeys := make([]shardProcessKey, 0)
	for key, pending := range manager.pendingStops {
		if _, found := scheduled[key]; found || !channelClosed(pending.done) || pending.err == nil || pending.terminal {
			continue
		}
		retryKeys = append(retryKeys, key)
	}
	sort.Slice(retryKeys, func(left, right int) bool {
		if retryKeys[left].shardID != retryKeys[right].shardID {
			return retryKeys[left].shardID < retryKeys[right].shardID
		}
		return retryKeys[left].shardGeneration < retryKeys[right].shardGeneration
	})
	for _, key := range retryKeys {
		previous := manager.pendingStops[key]
		pending, fresh := manager.selectStopEpochLocked(previous.spec, previous.process, false)
		if pending == nil || !fresh {
			continue
		}
		stops = append(stops, trackedStop{key: key, pending: pending, reason: "retry failed workerd shard stop"})
	}
	manager.mu.Unlock()

	for _, stop := range stops {
		manager.startTrackedStop(stop)
	}
	var stopErr error
	for _, stop := range stops {
		if err := manager.executeTrackedStop(ctx, stop); err != nil {
			stopErr = errors.Join(stopErr, err)
			if ctx.Err() != nil {
				break
			}
		}
	}
	return stopErr
}

// RunSweeper calls Sweep once per tick, using each tick's value as the clock,
// until ctx is done, ticks is closed, or the Manager shuts down. A production
// caller passes time.Ticker.C; tests inject their own ticks. Sweep errors
// other than shutdown are passed to report, which may be nil, and the loop
// keeps running so one failed cleanup never stops later sweeps.
func (manager *Manager) RunSweeper(ctx context.Context, ticks <-chan time.Time, report func(error)) error {
	if manager == nil || ctx == nil || ticks == nil {
		return ErrInvalidRequest
	}
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case now, ok := <-ticks:
			if !ok {
				return nil
			}
			err := manager.Sweep(ctx, now)
			if errors.Is(err, ErrManagerClosed) {
				return err
			}
			if err != nil && ctx.Err() != nil {
				return ctx.Err()
			}
			if err != nil && report != nil {
				report(err)
			}
		}
	}
}

func channelClosed(channel <-chan struct{}) bool {
	if channel == nil {
		return false
	}
	select {
	case <-channel:
		return true
	default:
		return false
	}
}

func shardProcessKeyFor(spec ShardSpec) shardProcessKey {
	return shardProcessKey{shardID: spec.ShardID, shardGeneration: spec.ShardGeneration}
}

func (manager *Manager) Snapshot() ManagerSnapshot {
	if manager == nil {
		return ManagerSnapshot{}
	}
	manager.mu.Lock()
	defer manager.mu.Unlock()
	snapshot := ManagerSnapshot{Shards: len(manager.shards), ResidentSessions: len(manager.placements)}
	for _, current := range manager.shards {
		snapshot.ResidentMemoryReservationBytes += current.estimatedResidentBytes
		if current.draining {
			snapshot.DrainingShards++
		}
	}
	return snapshot
}

func validDigest(value string) bool {
	if len(value) != 71 || !strings.HasPrefix(value, "sha256:") || strings.ToLower(value) != value {
		return false
	}
	decoded, err := hex.DecodeString(strings.TrimPrefix(value, "sha256:"))
	return err == nil && len(decoded) == 32
}
