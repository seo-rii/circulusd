package secret_test

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/hancomac/circulusd/internal/secret"
)

type denyingAdmitter struct{}

func (denyingAdmitter) Admit(context.Context, secret.UseAdmissionRequest) (secret.UseAdmissionPermit, error) {
	return secret.UseAdmissionPermit{}, errors.New("policy revoked the permission")
}

// A sandbox use that admission or the store refuses never happened, so it
// must not leave a "sandbox-use" audit record.
func TestRefusedSandboxUseLeavesNoAuditRecord(t *testing.T) {
	record := secret.Record{
		SecretID: "secret_refused_sandbox", TenantID: tenantID, Version: 1,
		Exposure: secret.ExposureSandboxEnv, Value: []byte("sandbox-value"),
		InjectionName: "SERVICE_TOKEN", Active: true,
	}
	for name, setup := range map[string]func(*testing.T, *durableMemoryStore, *secret.Config){
		"admission denied": func(_ *testing.T, _ *durableMemoryStore, config *secret.Config) {
			config.Admitter = denyingAdmitter{}
		},
		"revoked after the handle was issued": func(t *testing.T, store *durableMemoryStore, _ *secret.Config) {
			revoked := record
			revoked.Version = 2
			revoked.Active = false
			if err := store.CompareAndSwap(context.Background(), 1, revoked); err != nil {
				t.Fatalf("CompareAndSwap(revoke) error = %v", err)
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			store := newDurableMemoryStore()
			if err := store.CompareAndSwap(ctx, 0, record); err != nil {
				t.Fatalf("CompareAndSwap() error = %v", err)
			}
			audit := &recordingAudit{durable: true}
			sandbox := &recordingSandbox{quarantineDurable: true}
			config := secret.Config{
				Store: store, Authorizer: &allowingAuthorizer{}, Audit: audit, Sandbox: sandbox,
				MaximumRequestBytes: 1024, MaximumResponseBytes: 1024,
			}
			issuer, err := newTestService(config)
			if err != nil {
				t.Fatalf("NewService() error = %v", err)
			}
			handle, err := issuer.IssueHandle(ctx, secret.IssueRequest{
				Access: access(), SecretID: record.SecretID, Exposure: record.Exposure,
				InvocationID: invocationID,
			})
			if err != nil {
				t.Fatalf("IssueHandle() error = %v", err)
			}
			setup(t, store, &config)
			service, err := newTestService(config)
			if err != nil {
				t.Fatalf("NewService() error = %v", err)
			}
			if _, err := service.UseSandbox(ctx, secret.SandboxUseRequest{
				Access: access(), Handle: handle, InvocationID: invocationID,
				BaseCacheKey: "sha256:" + strings.Repeat("a", 64),
			}); err == nil {
				t.Fatal("UseSandbox() succeeded, want a refusal")
			}
			if len(audit.events) != 0 || sandbox.prepareCalls != 0 || sandbox.calls != 0 {
				t.Fatalf("audit events/prepare/inject = %d/%d/%d, want 0/0/0",
					len(audit.events), sandbox.prepareCalls, sandbox.calls)
			}
		})
	}
}
