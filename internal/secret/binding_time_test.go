package secret_test

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/hancomac/circulusd/internal/secret"
)

// relocated returns the same instant in another location, as a dependency
// that stores a binding and reloads it may return it.
func relocated(binding secret.UseRecoveryBinding) secret.UseRecoveryBinding {
	binding.AuthorityExpiresAt = binding.AuthorityExpiresAt.In(time.FixedZone("UTC+9", 9*60*60))
	return binding
}

type relocatingGateway struct {
	*recordingGateway
}

func (gateway *relocatingGateway) Dispatch(
	ctx context.Context,
	dispatch secret.GatewayDispatch,
	credential secret.CredentialMaterial,
) (secret.GatewayResponse, error) {
	response, err := gateway.recordingGateway.Dispatch(ctx, dispatch, credential)
	response.Recovery = relocated(response.Recovery)
	return response, err
}

type relocatingSandbox struct {
	*recordingSandbox
}

func (sandbox *relocatingSandbox) Prepare(
	ctx context.Context,
	dispatch secret.SandboxDispatch,
	recovery secret.SandboxRecoveryReference,
) (secret.SandboxExposurePermit, error) {
	permit, err := sandbox.recordingSandbox.Prepare(ctx, dispatch, recovery)
	permit.Recovery = relocated(permit.Recovery)
	return permit, err
}

func (sandbox *relocatingSandbox) Use(
	ctx context.Context,
	dispatch secret.SandboxDispatch,
	permit secret.SandboxExposurePermit,
	credential secret.CredentialMaterial,
) (secret.SandboxCleanupReceipt, error) {
	receipt, err := sandbox.recordingSandbox.Use(ctx, dispatch, permit, credential)
	receipt.Recovery = relocated(receipt.Recovery)
	return receipt, err
}

func TestGatewayAcceptsItsBindingWithTheDeadlineInAnotherLocation(t *testing.T) {
	ctx := context.Background()
	store := newDurableMemoryStore()
	record := secret.Record{
		SecretID: "secret_relocated_gateway", TenantID: tenantID, Version: 1,
		Exposure: secret.ExposureGatewayHeader, Value: []byte("gateway-value"),
		InjectionName: "Authorization", Endpoint: "https://gateway.internal",
		Audience: "gateway.internal", Active: true,
	}
	if err := store.CompareAndSwap(ctx, 0, record); err != nil {
		t.Fatalf("CompareAndSwap() error = %v", err)
	}
	gateway := &relocatingGateway{recordingGateway: &recordingGateway{response: []byte("ok")}}
	service, err := newTestService(secret.Config{
		Store: store, Authorizer: &allowingAuthorizer{}, Audit: &recordingAudit{durable: true},
		Gateway: gateway, MaximumRequestBytes: 1024, MaximumResponseBytes: 1024,
	})
	if err != nil {
		t.Fatalf("NewService() error = %v", err)
	}
	handle, err := service.IssueHandle(ctx, secret.IssueRequest{
		Access: access(), SecretID: record.SecretID, Exposure: record.Exposure,
		Endpoint: record.Endpoint, Audience: record.Audience,
	})
	if err != nil {
		t.Fatalf("IssueHandle() error = %v", err)
	}
	request := secret.GatewayUseRequest{
		Access: access(), Handle: handle, Endpoint: record.Endpoint,
		Audience: record.Audience, Payload: []byte("request"),
	}
	response, err := service.UseGateway(ctx, request)
	if err != nil || string(response.Payload) != "ok" {
		t.Fatalf("UseGateway() = %q, %v; want the dispatched response", response.Payload, err)
	}

	// An uncertain dispatch is recovered by a gateway that also reports the
	// binding with the deadline in another location.
	gateway.recordingGateway.err = errors.New("connection reset after send")
	uncertain, err := service.UseGateway(ctx, request)
	if !errors.Is(err, secret.ErrGatewayFailed) {
		t.Fatalf("UseGateway(uncertain) error = %v, want ErrGatewayFailed", err)
	}
	gateway.recordingGateway.recoveryReceipt = relocated(uncertain.Recovery)
	if _, err := service.RecoverGateway(ctx, secret.GatewayRecoveryRequest{
		Authority: secret.RecoveryAuthority{TenantID: tenantID, SubjectID: subjectID},
		Recovery:  uncertain.Recovery,
	}); err != nil {
		t.Fatalf("RecoverGateway() error = %v", err)
	}
}

func TestSandboxAcceptsItsBindingWithTheDeadlineInAnotherLocation(t *testing.T) {
	ctx := context.Background()
	store := newDurableMemoryStore()
	record := secret.Record{
		SecretID: "secret_relocated_sandbox", TenantID: tenantID, Version: 1,
		Exposure: secret.ExposureSandboxEnv, Value: []byte("sandbox-value"),
		InjectionName: "SERVICE_TOKEN", Active: true,
	}
	if err := store.CompareAndSwap(ctx, 0, record); err != nil {
		t.Fatalf("CompareAndSwap() error = %v", err)
	}
	sandbox := &relocatingSandbox{recordingSandbox: &recordingSandbox{
		quarantineDurable: true,
		receipt:           secret.SandboxCleanupReceipt{InvocationID: invocationID, EnvironmentCleared: true},
	}}
	service, err := newTestService(secret.Config{
		Store: store, Authorizer: &allowingAuthorizer{}, Audit: &recordingAudit{durable: true},
		Sandbox: sandbox, MaximumRequestBytes: 1024, MaximumResponseBytes: 1024,
	})
	if err != nil {
		t.Fatalf("NewService() error = %v", err)
	}
	handle, err := service.IssueHandle(ctx, secret.IssueRequest{
		Access: access(), SecretID: record.SecretID, Exposure: record.Exposure,
		InvocationID: invocationID,
	})
	if err != nil {
		t.Fatalf("IssueHandle() error = %v", err)
	}
	if _, err := service.UseSandbox(ctx, secret.SandboxUseRequest{
		Access: access(), Handle: handle, InvocationID: invocationID,
		BaseCacheKey: "sha256:" + strings.Repeat("a", 64),
	}); err != nil {
		t.Fatalf("UseSandbox() error = %v", err)
	}
	if sandbox.calls != 1 || sandbox.cleanupCalls != 0 || sandbox.quarantineCalls != 0 {
		t.Fatalf("sandbox calls use/cleanup/quarantine = %d/%d/%d, want 1/0/0",
			sandbox.calls, sandbox.cleanupCalls, sandbox.quarantineCalls)
	}
}

type relocatingAdmitter struct {
	*allowingAuthorizer
}

func (admitter *relocatingAdmitter) Admit(
	ctx context.Context,
	request secret.UseAdmissionRequest,
) (secret.UseAdmissionPermit, error) {
	permit, err := admitter.allowingAuthorizer.Admit(ctx, request)
	permit.IssuedAt = permit.IssuedAt.In(time.FixedZone("UTC+9", 9*60*60))
	return permit, err
}

// The admission permit is checked before any credential is read. Its times
// must be canonical like the authority deadline it carries; the check used
// Time.Equal and so accepted any representation.
func TestUseAdmissionRejectsNonCanonicalPermitTimes(t *testing.T) {
	ctx := context.Background()
	store := newDurableMemoryStore()
	record := secret.Record{
		SecretID: "secret_admission_times", TenantID: tenantID, Version: 1,
		Exposure: secret.ExposureGatewayHeader, Value: []byte("gateway-value"),
		InjectionName: "Authorization", Endpoint: "https://gateway.internal",
		Audience: "gateway.internal", Active: true,
	}
	if err := store.CompareAndSwap(ctx, 0, record); err != nil {
		t.Fatalf("CompareAndSwap() error = %v", err)
	}
	gateway := &recordingGateway{response: []byte("ok")}
	authorizer := &allowingAuthorizer{}
	service, err := newTestService(secret.Config{
		Store: store, Authorizer: authorizer, Admitter: &relocatingAdmitter{allowingAuthorizer: authorizer},
		Audit: &recordingAudit{durable: true}, Gateway: gateway,
		MaximumRequestBytes: 1024, MaximumResponseBytes: 1024,
	})
	if err != nil {
		t.Fatalf("NewService() error = %v", err)
	}
	handle, err := service.IssueHandle(ctx, secret.IssueRequest{
		Access: access(), SecretID: record.SecretID, Exposure: record.Exposure,
		Endpoint: record.Endpoint, Audience: record.Audience,
	})
	if err != nil {
		t.Fatalf("IssueHandle() error = %v", err)
	}
	if _, err := service.UseGateway(ctx, secret.GatewayUseRequest{
		Access: access(), Handle: handle, Endpoint: record.Endpoint,
		Audience: record.Audience, Payload: []byte("request"),
	}); !errors.Is(err, secret.ErrAccessDenied) {
		t.Fatalf("UseGateway(non-canonical admission) error = %v, want ErrAccessDenied", err)
	}
	if gateway.calls != 0 {
		t.Fatalf("non-canonical admission reached the gateway: calls = %d", gateway.calls)
	}
}
