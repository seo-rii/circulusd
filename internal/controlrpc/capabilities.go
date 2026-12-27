package controlrpc

import (
	"strings"
	"unicode"
	"unicode/utf8"

	v1 "github.com/hancomac/circulusd/api/generated/circulus/v1alpha"
)

// ValidCapabilityName applies the same grammar to daemon reports and CLI requirements.
func ValidCapabilityName(name string) bool {
	if name == "" || len(name) > 256 {
		return false
	}
	for _, c := range name {
		if (c < 'a' || c > 'z') && (c < '0' || c > '9') && !strings.ContainsRune("._:/-", c) {
			return false
		}
	}
	return true
}

// IndexCapabilities validates the entire report before exposing any status.
// Callers decide which capabilities must be present and available.
func IndexCapabilities(statuses []*v1.CapabilityStatus) (map[string]v1.CapabilityAvailability, bool) {
	index := make(map[string]v1.CapabilityAvailability, len(statuses))
	for _, status := range statuses {
		name := status.GetName()
		if _, duplicate := index[name]; duplicate || !ValidCapabilityName(name) || !validCapabilityFields(status.GetAttributes()) {
			return nil, false
		}
		reason := status.GetUnavailableReason()
		switch status.GetAvailability() {
		case v1.CapabilityAvailability_CAPABILITY_AVAILABILITY_AVAILABLE:
			if reason != nil {
				return nil, false
			}
		case v1.CapabilityAvailability_CAPABILITY_AVAILABILITY_UNAVAILABLE,
			v1.CapabilityAvailability_CAPABILITY_AVAILABILITY_DEGRADED,
			v1.CapabilityAvailability_CAPABILITY_AVAILABILITY_FORBIDDEN:
			if reason == nil || reason.GetCode() <= v1.ErrorCode_ERROR_CODE_UNSPECIFIED ||
				reason.GetCode() > v1.ErrorCode_ERROR_CODE_NEEDS_CONFIRMATION ||
				reason.GetReason() == "" || reason.GetReason() != strings.TrimSpace(reason.GetReason()) ||
				!validCapabilityText(reason.GetReason(), 256) || reason.GetMessage() == "" ||
				!validCapabilityText(reason.GetMessage(), 1024) || !validCapabilityFields(reason.GetMetadata()) ||
				reason.GetRequestId() != nil && len(reason.GetRequestId().GetValue()) != 16 {
				return nil, false
			}
		default:
			return nil, false
		}
		index[name] = status.GetAvailability()
	}
	return index, true
}

func validCapabilityFields(fields map[string]string) bool {
	if len(fields) > 32 {
		return false
	}
	for key, value := range fields {
		if key == "" || !validCapabilityText(key, 256) || !validCapabilityText(value, 1024) {
			return false
		}
	}
	return true
}

func validCapabilityText(text string, limit int) bool {
	return len(text) <= limit && utf8.ValidString(text) && strings.IndexFunc(text, unicode.IsControl) < 0
}
