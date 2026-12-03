package sandboxrpc

import (
	"errors"

	"connectrpc.com/connect"
	v1 "github.com/hancomac/circulusd/api/generated/circulus/v1alpha"
)

// Reasons carried by a resource_exhausted error from sandboxd. They name
// which bound was reached, because the caller's remedy differs: a full ledger
// is cured only by time or a new sandbox generation, a disconnected lagging
// attachment by attaching again from the last sequence, and exhausted
// attachment capacity by attaching again once another attachment has closed.
const (
	ExhaustedIdempotencyLedger  = "IDEMPOTENCY_LEDGER_FULL"
	ExhaustedOutputBackpressure = "PROCESS_OUTPUT_BACKPRESSURE"
	ExhaustedAttachmentCapacity = "PROCESS_ATTACHMENT_CAPACITY"
)

// ExhaustedReason returns the reason of a resource_exhausted error from
// sandboxd, or "" when err is not one or names no reason (for example a
// message over the transport's size limit).
func ExhaustedReason(err error) string {
	var connectError *connect.Error
	if !errors.As(err, &connectError) || connectError.Code() != connect.CodeResourceExhausted {
		return ""
	}
	for _, detail := range connectError.Details() {
		value, valueErr := detail.Value()
		if valueErr != nil {
			continue
		}
		if public, ok := value.(*v1.PublicError); ok &&
			public.GetCode() == v1.ErrorCode_ERROR_CODE_RESOURCE_EXHAUSTED && public.GetReason() != "" {
			return public.GetReason()
		}
	}
	return ""
}

func exhaustedError(reason, message string) *connect.Error {
	exhausted := connect.NewError(connect.CodeResourceExhausted, errors.New(message))
	if detail, err := connect.NewErrorDetail(&v1.PublicError{
		Code:    v1.ErrorCode_ERROR_CODE_RESOURCE_EXHAUSTED,
		Reason:  reason,
		Message: message,
	}); err == nil {
		exhausted.AddDetail(detail)
	}
	return exhausted
}
