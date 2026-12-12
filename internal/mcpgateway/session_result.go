package mcpgateway

import (
	"bytes"
	"encoding/json"
	"math"
	"strconv"

	"github.com/hancomac/circulusd/internal/canonical"
)

const maximumSessionPiResultBytes = 1 << 20

// ValidateSessionPiResultBounds validates the immutable MCP policy used when
// reading terminal observations. It performs no provider or ledger operation.
func ValidateSessionPiResultBounds(bounds Bounds) error { return validateBounds(bounds) }

// SessionPiMetadata is bound to the claimed Pi command and gateway clock.
// It never comes from the MCP server's response.
type SessionPiMetadata struct {
	ToolCallID string
	ToolName   string
	Timestamp  int64
}

// ValidateSessionPiResult requires byte equality for legacy canonical results.
// For a native v2 observation it rebuilds the Pi body from the retained raw
// JSON and the captured call metadata, then checks the complete canonical body.
//
// The caller must authenticate the terminal records, verify TerminalCommitted
// and exact effect/invocation/request/result identity, and qualify the durable
// reader. This pure codec grants no settlement authority or production evidence.
// Pi checks the tool identity and image capability against its durable call.
func ValidateSessionPiResult(encodedLedgerResult, normalizedCBOR []byte, bounds Bounds) ([]byte, error) {
	if len(normalizedCBOR) == 0 || len(normalizedCBOR) > maximumSessionPiResultBytes ||
		len(encodedLedgerResult) == 0 || len(encodedLedgerResult) > maximumSessionPiResultBytes+hardMaxExternalCommitIDBytes+sessionDispatchEnvelopeBytes {
		return nil, ErrInvalidRequest
	}
	facts, err := DecodeSessionDispatchResult(encodedLedgerResult, bounds)
	if err != nil {
		return nil, ErrInvalidRequest
	}
	if facts.Pi != nil {
		expected, err := facts.nativePiBody()
		if err != nil || !bytes.Equal(expected, normalizedCBOR) {
			return nil, ErrInvalidRequest
		}
		return expected, nil
	}
	if !bytes.Equal(facts.Output, normalizedCBOR) {
		return nil, ErrInvalidRequest
	}
	return validatePiBody(normalizedCBOR)
}

// Only the losslessly representable subset of CallToolResult is supported.
// MCP allows isError to be omitted, which denotes a successful tool result.
func (facts SessionDispatchResult) nativePiBody() ([]byte, error) {
	if facts.Pi == nil || len(facts.Output) > maximumSessionPiResultBytes || validateMCPJSON(facts.Output) != nil {
		return nil, ErrInvalidRequest
	}
	var raw map[string]any
	if json.Unmarshal(facts.Output, &raw) != nil {
		return nil, ErrInvalidRequest
	}
	content, ok := raw["content"].([]any)
	if !ok {
		return nil, ErrInvalidRequest
	}
	isError := false
	if value, present := raw["isError"]; present {
		isError, ok = value.(bool)
		if !ok {
			return nil, ErrInvalidRequest
		}
		delete(raw, "isError")
	}
	if len(raw) != 1 {
		return nil, ErrInvalidRequest
	}
	blocks := make(canonical.Array, len(content))
	for index, value := range content {
		block, ok := value.(map[string]any)
		if !ok {
			return nil, ErrInvalidRequest
		}
		blocks[index] = canonical.Map(block)
	}
	body, err := canonical.Encode(canonical.Map{
		"version": int64(1), "toolCallId": facts.Pi.ToolCallID, "toolName": facts.Pi.ToolName,
		"timestamp": facts.Pi.Timestamp, "content": blocks, "isError": isError,
	}, canonical.Options{MaxBytes: maximumSessionPiResultBytes, MaxDepth: 64, MaxItems: 100_000})
	if err != nil {
		return nil, ErrInvalidRequest
	}
	return validatePiBody(body)
}

func validatePiBody(normalizedCBOR []byte) ([]byte, error) {
	value, err := canonical.Decode(normalizedCBOR, canonical.Options{MaxBytes: maximumSessionPiResultBytes, MaxDepth: 64, MaxItems: 1_000_000})
	if err != nil {
		return nil, ErrInvalidRequest
	}
	result, ok := sessionPiRecord(value,
		[]string{"version", "toolCallId", "toolName", "content", "isError", "timestamp"}, []string{"details", "detailsEncoding"})
	if !ok || result["version"] != int64(1) {
		return nil, ErrInvalidRequest
	}
	if encoding, marked := result["detailsEncoding"]; marked {
		details, present := result["details"]
		if encoding != "pi-tool-details-json-v1" || !present || !validPiToolDetailsJSON(details) {
			return nil, ErrInvalidRequest
		}
	}
	for _, key := range []string{"toolCallId", "toolName"} {
		if text, ok := result[key].(string); !ok || text == "" || (key == "toolName" && len(text) > 256) {
			return nil, ErrInvalidRequest
		}
	}
	if _, ok := result["isError"].(bool); !ok {
		return nil, ErrInvalidRequest
	}
	if timestamp, ok := result["timestamp"].(int64); !ok || timestamp < 0 {
		return nil, ErrInvalidRequest
	}
	content, ok := result["content"].(canonical.Array)
	if !ok {
		return nil, ErrInvalidRequest
	}
	for _, value := range content {
		block, ok := value.(canonical.Map)
		if !ok {
			return nil, ErrInvalidRequest
		}
		var fields []string
		switch block["type"] {
		case "text":
			block, ok = sessionPiRecord(block, []string{"type", "text"}, []string{"textSignature"})
			fields = []string{"text", "textSignature"}
		case "image":
			block, ok = sessionPiRecord(block, []string{"type", "data", "mimeType"}, nil)
			fields = []string{"data", "mimeType"}
		default:
			return nil, ErrInvalidRequest
		}
		if !ok {
			return nil, ErrInvalidRequest
		}
		for _, key := range fields {
			if value, present := block[key]; present {
				if _, ok := value.(string); !ok {
					return nil, ErrInvalidRequest
				}
			}
		}
	}
	return bytes.Clone(normalizedCBOR), nil
}

func sessionPiRecord(value canonical.Value, required, optional []string) (canonical.Map, bool) {
	object, ok := value.(canonical.Map)
	if !ok || len(object) < len(required) || len(object) > len(required)+len(optional) {
		return nil, false
	}
	allowed := make(map[string]bool, len(required)+len(optional))
	for _, key := range required {
		if _, present := object[key]; !present {
			return nil, false
		}
		allowed[key] = true
	}
	for _, key := range optional {
		allowed[key] = true
	}
	for key := range object {
		if !allowed[key] {
			return nil, false
		}
	}
	return object, true
}

// Validate the marked JSON payload without interpreting unmarked legacy details.
// The enclosing canonical decoder already bounds depth/items/bytes. Number
// strings use the same shortest binary64 decimal as the existing Pi JSON codec.
func validPiToolDetailsJSON(value canonical.Value) bool {
	switch value := value.(type) {
	case nil, bool, string, int64:
		return true
	case canonical.Array:
		for _, child := range value {
			if !validPiToolDetailsJSON(child) {
				return false
			}
		}
		return true
	case canonical.Map:
		if wrapped, present := value["$pi.number.v1"]; present {
			decimal, ok := wrapped.(string)
			if !ok || len(value) != 1 || len(decimal) > 32 {
				return false
			}
			number, err := strconv.ParseFloat(decimal, 64)
			if err != nil || math.IsInf(number, 0) || math.IsNaN(number) || (number == 0 && math.Signbit(number)) || (math.Trunc(number) == number && math.Abs(number) <= 9007199254740991) {
				return false
			}
			encoded, err := json.Marshal(number)
			return err == nil && string(encoded) == decimal
		}
		for _, child := range value {
			if !validPiToolDetailsJSON(child) {
				return false
			}
		}
		return true
	default:
		return false
	}
}
