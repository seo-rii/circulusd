package authstate

import (
	"crypto/sha256"
	"errors"
	"strconv"
	"time"

	"github.com/hancomac/circulusd/internal/canonical"
	"github.com/hancomac/circulusd/internal/celld"
	"github.com/hancomac/circulusd/internal/identity"
)

// Audit chain layout (state schema version 2).
//
// A credential or account object holds its current records, the chain head and
// an open tail of at most segmentEntries-1 audit rows. The transaction that
// appends the segmentEntries-th open row seals those rows into one immutable
// receipt of the SAME object (auth-audit-segment.v1/<index>), so credential
// state and its audit row still commit atomically while the state bytes stay
// bounded by the record set plus one segment. Segment index k holds sequences
// k*segmentEntries+1 through (k+1)*segmentEntries.
//
// retainedSequence is the retention floor. It advances only through
// AdvanceAuditRetention, whose caller must first verify a signed checkpoint
// that covers the floor (see internal/auditcheckpoint Publisher.Truncate).
// Rows at or below the floor are no longer served or required for
// verification; celld.Storage has no receipt deletion, so reclaiming their
// sealed receipts is a native storage maintenance task.
const (
	stateSchemaVersion         = int64(2)
	defaultAuditSegmentEntries = 128
	maximumAuditSegmentEntries = 512
	// maximumAuditEntryBytes bounds one encoded audit row of either store with
	// margin. Identifiers are typed, scopes and usernames are at most 256 bytes.
	maximumAuditEntryBytes = 2048
	// recordGrowthBytes bounds how much one record or account can still grow
	// through non-growth transitions (use, revocation, login state).
	recordGrowthBytes     = 128
	reservedOverheadBytes = 4096
	auditSegmentProtocol  = "circulusd.auth.audit-segment.v1"
	auditSegmentPrefix    = "auth-audit-segment.v1/"
	maximumSourceBytes    = 16 << 20
	patAuditDomain        = "circulusd.auth.pat-audit-entry"
	accountAuditDomain    = "circulusd.auth.account-audit-entry"
)

var (
	// ErrAuditTruncated reports a request for audit rows at or below the
	// checkpoint-anchored retention floor.
	ErrAuditTruncated = errors.New("authstate: audit rows were truncated after a signed checkpoint")
	// ErrAuditAnchorMismatch reports that a claimed (sequence, digest) is not a
	// prefix of the retained chain.
	ErrAuditAnchorMismatch = errors.New("authstate: audit anchor is not part of the retained chain")
	// ErrUnsupportedSchema reports durable state written by another schema
	// version. Version 1 state (unbounded audit) is rejected, not migrated.
	ErrUnsupportedSchema = errors.New("authstate: unsupported durable authentication schema version")
)

// AuditAnchor names one position of an audit chain.
type AuditAnchor struct {
	Sequence uint64
	Digest   string
}

type auditChain struct {
	segmentEntries               uint64
	headSequence, sealedSequence uint64
	retainedSequence             uint64
	headDigest, sealedDigest     string
	retainedDigest               string
	headCommittedAt              time.Time
}

func newChain(segmentEntries int) auditChain {
	return auditChain{segmentEntries: uint64(segmentEntries), headDigest: zeroDigest, sealedDigest: zeroDigest, retainedDigest: zeroDigest}
}

func (chain auditChain) value() canonical.Map {
	var committed canonical.Value
	if chain.headSequence != 0 {
		committed = timeText(chain.headCommittedAt)
	}
	return canonical.Map{"segmentEntries": chain.segmentEntries, "headSequence": chain.headSequence, "headDigest": chain.headDigest,
		"headCommittedAt": committed, "sealedSequence": chain.sealedSequence, "sealedDigest": chain.sealedDigest,
		"retainedSequence": chain.retainedSequence, "retainedDigest": chain.retainedDigest}
}

func parseChain(value canonical.Value) (auditChain, error) {
	m, ok := exactMap(value, "segmentEntries", "headSequence", "headDigest", "headCommittedAt", "sealedSequence", "sealedDigest", "retainedSequence", "retainedDigest")
	if !ok {
		return auditChain{}, ErrCorruptState
	}
	var chain auditChain
	if m["headCommittedAt"] != nil {
		if chain.headCommittedAt, ok = parseTime(m["headCommittedAt"]); !ok {
			return auditChain{}, ErrCorruptState
		}
	}
	for key, target := range map[string]*uint64{"segmentEntries": &chain.segmentEntries, "headSequence": &chain.headSequence,
		"sealedSequence": &chain.sealedSequence, "retainedSequence": &chain.retainedSequence} {
		if *target, ok = integer(m[key]); !ok {
			return auditChain{}, ErrCorruptState
		}
	}
	for key, target := range map[string]*string{"headDigest": &chain.headDigest, "sealedDigest": &chain.sealedDigest, "retainedDigest": &chain.retainedDigest} {
		if *target, ok = m[key].(string); !ok {
			return auditChain{}, ErrCorruptState
		}
	}
	if !chain.valid() {
		return auditChain{}, ErrCorruptState
	}
	return chain, nil
}

func (chain auditChain) valid() bool {
	if chain.segmentEntries < 1 || chain.segmentEntries > maximumAuditSegmentEntries ||
		chain.retainedSequence > chain.sealedSequence || chain.sealedSequence > chain.headSequence || chain.headSequence > maximumInteger ||
		chain.sealedSequence%chain.segmentEntries != 0 || chain.headSequence-chain.sealedSequence >= chain.segmentEntries ||
		(chain.headSequence == 0) != chain.headCommittedAt.IsZero() {
		return false
	}
	for _, anchor := range []AuditAnchor{{chain.headSequence, chain.headDigest}, {chain.sealedSequence, chain.sealedDigest},
		{chain.retainedSequence, chain.retainedDigest}} {
		if (anchor.Sequence == 0) != (anchor.Digest == zeroDigest) || (anchor.Sequence != 0 && !validDigest(anchor.Digest)) {
			return false
		}
	}
	return (chain.sealedSequence != chain.headSequence || chain.sealedDigest == chain.headDigest) &&
		(chain.retainedSequence != chain.sealedSequence || chain.retainedDigest == chain.sealedDigest)
}

// clampNow returns now, or the commit time of the chain head when the wall
// clock reads earlier than it. A clock that stepped backwards must not stop
// issue, use, revocation or login: rows keep a non-decreasing commit time and
// transitions are judged against the same high-water mark. An invalid clock
// is returned unchanged so callers still reject it.
func (chain auditChain) clampNow(now time.Time) time.Time {
	if validNow(now) && chain.headSequence > 0 && now.Before(chain.headCommittedAt) {
		return chain.headCommittedAt
	}
	return now
}

// tailLength is the number of open rows held in state bytes.
func (chain auditChain) tailLength() uint64 { return chain.headSequence - chain.sealedSequence }

// growthReserve is the state headroom a record-creating operation must leave
// so that use, revocation and login transitions of every existing record, plus
// one full open tail, still fit. Those operations never check this reserve.
func growthReserve(bound limits, records int) int {
	return bound.segmentEntries*maximumAuditEntryBytes + records*recordGrowthBytes + reservedOverheadBytes
}

func segmentID(index uint64) string { return auditSegmentPrefix + strconv.FormatUint(index, 10) }

// sealSegment writes the full open tail as one immutable receipt in the same
// transaction and advances the sealed anchor. entries must be exactly the
// encoded open tail (with digests) in sequence order.
func (chain *auditChain) sealSegment(tx celld.Transaction, objectID, tenantID string, entries canonical.Array, lastDigest string) error {
	if uint64(len(entries)) != chain.segmentEntries || chain.tailLength() != chain.segmentEntries {
		return ErrCorruptState
	}
	index := chain.sealedSequence / chain.segmentEntries
	response, err := canonical.Encode(canonical.Map{"protocol": auditSegmentProtocol, "objectId": objectID, "tenantId": tenantID,
		"segment": index, "segmentEntries": chain.segmentEntries, "previousDigest": chain.sealedDigest, "lastDigest": lastDigest,
		"entries": entries}, segmentOptions())
	if err != nil {
		return ErrCapacity
	}
	if err := tx.WriteReceipt(segmentID(index), celld.StoredReceipt{CommandDigest: celld.Digest(sha256.Sum256(response)), Response: response}); err != nil {
		return err
	}
	chain.sealedSequence += chain.segmentEntries
	chain.sealedDigest = lastDigest
	return nil
}

type sealedSegment struct {
	previousDigest, lastDigest string
	entries                    canonical.Array
}

// readSegment loads one sealed segment and checks its framing, sequence range
// and generic hash links. Store-specific code still parses every row.
func (chain auditChain) readSegment(tx celld.Transaction, objectID, tenantID, domain string, index uint64) (sealedSegment, error) {
	if index >= chain.sealedSequence/chain.segmentEntries {
		return sealedSegment{}, ErrInvalidRequest
	}
	receipt, found, err := tx.LookupReceipt(segmentID(index))
	if err != nil {
		return sealedSegment{}, err
	}
	if !found || len(receipt.CapabilityClaims) != 0 || receipt.CommandDigest != celld.Digest(sha256.Sum256(receipt.Response)) {
		return sealedSegment{}, ErrCorruptState
	}
	value, err := canonical.Decode(receipt.Response, segmentOptions())
	if err != nil {
		return sealedSegment{}, ErrCorruptState
	}
	m, ok := exactMap(value, "protocol", "objectId", "tenantId", "segment", "segmentEntries", "previousDigest", "lastDigest", "entries")
	if !ok || m["protocol"] != auditSegmentProtocol || m["objectId"] != objectID || m["tenantId"] != tenantID {
		return sealedSegment{}, ErrCorruptState
	}
	segment, segmentOK := integer(m["segment"])
	entriesPerSegment, entriesOK := integer(m["segmentEntries"])
	previous, previousOK := m["previousDigest"].(string)
	last, lastOK := m["lastDigest"].(string)
	entries, arrayOK := m["entries"].(canonical.Array)
	if !segmentOK || segment != index || !entriesOK || entriesPerSegment != chain.segmentEntries || !previousOK || !lastOK || !arrayOK ||
		uint64(len(entries)) != chain.segmentEntries || (index == 0) != (previous == zeroDigest) || (index != 0 && !validDigest(previous)) {
		return sealedSegment{}, ErrCorruptState
	}
	expectedPrevious := previous
	for i, raw := range entries {
		sequence, digest, err := genericEntry(raw, domain, expectedPrevious)
		if err != nil || sequence != index*chain.segmentEntries+uint64(i)+1 {
			return sealedSegment{}, ErrCorruptState
		}
		expectedPrevious = digest
	}
	if expectedPrevious != last || ((index+1)*chain.segmentEntries == chain.sealedSequence && last != chain.sealedDigest) {
		return sealedSegment{}, ErrCorruptState
	}
	return sealedSegment{previousDigest: previous, lastDigest: last, entries: entries}, nil
}

// genericEntry recomputes one row's digest without knowing its store type.
// Both row schemas are their digest payload plus the "digest" key.
func genericEntry(raw canonical.Value, domain, previous string) (uint64, string, error) {
	m, ok := raw.(canonical.Map)
	if !ok {
		return 0, "", ErrCorruptState
	}
	sequence, sequenceOK := integer(m["sequence"])
	digest, digestOK := m["digest"].(string)
	if !sequenceOK || sequence == 0 || !digestOK || !validDigest(digest) || m["previousDigest"] != previous {
		return 0, "", ErrCorruptState
	}
	payload := make(canonical.Map, len(m)-1)
	for key, value := range m {
		if key != "digest" {
			payload[key] = value
		}
	}
	computed, err := canonical.StructuredDigest(domain, 1, payload)
	if err != nil || computed != digest {
		return 0, "", ErrCorruptState
	}
	return sequence, digest, nil
}

func segmentOptions() canonical.Options {
	return canonical.Options{MaxBytes: maximumAuditSegmentEntries*maximumAuditEntryBytes + 4096, MaxDepth: 8, MaxItems: 64 * maximumAuditSegmentEntries}
}

// rawChainView decodes only the shared chain fields of a version 2 object.
type rawChainView struct {
	state canonical.Map
	chain auditChain
	tail  canonical.Array
}

func readChainView(tx celld.Transaction, objectID, tenantID string) (rawChainView, string, error) {
	domain, err := objectDomain(objectID, tenantID)
	if err != nil {
		return rawChainView{}, "", err
	}
	bytes, err := tx.ReadState()
	if err != nil {
		return rawChainView{}, "", err
	}
	if len(bytes) == 0 {
		return rawChainView{chain: newChain(defaultAuditSegmentEntries)}, domain, nil
	}
	if len(bytes) > maximumSourceBytes {
		return rawChainView{}, "", ErrCorruptState
	}
	value, err := canonical.Decode(bytes, canonical.Options{MaxBytes: maximumSourceBytes, MaxDepth: 12, MaxItems: 1_000_000})
	if err != nil {
		return rawChainView{}, "", ErrCorruptState
	}
	m, ok := value.(canonical.Map)
	if !ok || m["tenantId"] != tenantID {
		return rawChainView{}, "", ErrCorruptState
	}
	if m["version"] != stateSchemaVersion {
		return rawChainView{}, "", ErrUnsupportedSchema
	}
	chain, err := parseChain(m["chain"])
	if err != nil {
		return rawChainView{}, "", err
	}
	tail, ok := m["audit"].(canonical.Array)
	if !ok || uint64(len(tail)) != chain.tailLength() {
		return rawChainView{}, "", ErrCorruptState
	}
	previous := chain.sealedDigest
	for i, raw := range tail {
		sequence, digest, err := genericEntry(raw, domain, previous)
		if err != nil || sequence != chain.sealedSequence+uint64(i)+1 {
			return rawChainView{}, "", ErrCorruptState
		}
		previous = digest
	}
	if previous != chain.headDigest {
		return rawChainView{}, "", ErrCorruptState
	}
	return rawChainView{state: m, chain: chain, tail: tail}, domain, nil
}

func objectDomain(objectID, tenantID string) (string, error) {
	if _, err := identity.Parse(identity.Tenant, tenantID); err != nil {
		return "", ErrInvalidRequest
	}
	switch objectID {
	case "auth:" + tenantID:
		return patAuditDomain, nil
	case "auth-accounts:" + tenantID:
		return accountAuditDomain, nil
	}
	return "", ErrInvalidRequest
}

func (view rawChainView) digestAt(tx celld.Transaction, objectID, tenantID, domain string, sequence uint64) (string, error) {
	chain := view.chain
	switch {
	case sequence > chain.headSequence:
		return "", ErrAuditAnchorMismatch
	case sequence < chain.retainedSequence:
		return "", ErrAuditTruncated
	case sequence == 0:
		return zeroDigest, nil
	case sequence == chain.headSequence:
		return chain.headDigest, nil
	case sequence == chain.sealedSequence:
		return chain.sealedDigest, nil
	case sequence == chain.retainedSequence:
		return chain.retainedDigest, nil
	case sequence > chain.sealedSequence:
		// readChainView already verified every open row's link and digest.
		digest, _ := view.tail[sequence-chain.sealedSequence-1].(canonical.Map)["digest"].(string)
		return digest, nil
	}
	index := (sequence - 1) / chain.segmentEntries
	segment, err := chain.readSegment(tx, objectID, tenantID, domain, index)
	if err != nil {
		return "", err
	}
	digest, _ := segment.entries[(sequence-1)%chain.segmentEntries].(canonical.Map)["digest"].(string)
	return digest, nil
}

// VerifyAuditAnchor checks, inside the caller's transaction on objectID, that
// anchor is a position of the object's retained audit chain. It reads at most
// one sealed segment receipt and never writes. A later head does not
// invalidate an anchor: the chain is append-only.
func VerifyAuditAnchor(tx celld.Transaction, objectID, tenantID string, anchor AuditAnchor) error {
	if nilInterface(tx) || anchor.Sequence > maximumInteger || (anchor.Sequence == 0) != (anchor.Digest == zeroDigest) ||
		(anchor.Sequence != 0 && !validDigest(anchor.Digest)) {
		return ErrInvalidRequest
	}
	view, domain, err := readChainView(tx, objectID, tenantID)
	if err != nil {
		return err
	}
	digest, err := view.digestAt(tx, objectID, tenantID, domain, anchor.Sequence)
	if err != nil {
		return err
	}
	if digest != anchor.Digest {
		return ErrAuditAnchorMismatch
	}
	return nil
}

// AdvanceAuditRetention moves the retention floor of objectID to the verified
// anchor, inside the caller's transaction. The caller MUST have verified a
// signed checkpoint for this exact object and anchor first; this function
// re-checks only that the anchor is on the retained chain. The floor never
// moves into the open tail (it is clamped to the last sealed row), never moves
// backwards, and changes no record. It returns the resulting floor.
func AdvanceAuditRetention(tx celld.Transaction, objectID, tenantID string, anchor AuditAnchor) (AuditAnchor, error) {
	if err := VerifyAuditAnchor(tx, objectID, tenantID, anchor); err != nil {
		return AuditAnchor{}, err
	}
	view, _, err := readChainView(tx, objectID, tenantID)
	if err != nil {
		return AuditAnchor{}, err
	}
	chain := view.chain
	floor := anchor
	if floor.Sequence > chain.sealedSequence {
		floor = AuditAnchor{Sequence: chain.sealedSequence, Digest: chain.sealedDigest}
	}
	if floor.Sequence <= chain.retainedSequence {
		return AuditAnchor{Sequence: chain.retainedSequence, Digest: chain.retainedDigest}, nil
	}
	chain.retainedSequence, chain.retainedDigest = floor.Sequence, floor.Digest
	if !chain.valid() {
		return AuditAnchor{}, ErrCorruptState
	}
	view.state["chain"] = chain.value()
	encoded, err := canonical.Encode(view.state, canonical.Options{MaxBytes: maximumSourceBytes, MaxDepth: 12, MaxItems: 1_000_000})
	if err != nil {
		return AuditAnchor{}, ErrCapacity
	}
	if err := tx.WriteState(encoded); err != nil {
		return AuditAnchor{}, err
	}
	return floor, nil
}
