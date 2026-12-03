import {
  ProtocolValidationError,
  decodeCanonicalCbor,
  type NormalizedValue,
} from "@circulusd/protocol-types";

import { PiRuntimeError } from "./errors.ts";

const checkpointPayloadMaxDepth = 64;

// The shared decoder states its reason after the value path ("$.x: reason").
// Keep the two text failures recognizable in the runtime's own vocabulary.
function checkpointFailure(error: ProtocolValidationError): string {
  if (error.message.endsWith("text string must contain valid UTF-8")) return "checkpoint CBOR text is invalid UTF-8";
  if (error.message.endsWith("text string must already be NFC-normalized")) return "checkpoint CBOR text is not NFC";
  return "checkpoint payload is not canonical CBOR";
}

/**
 * Decodes an engine checkpoint payload with the shared canonical CBOR decoder
 * (pinned Unicode 15 NFC, deterministic map order, minimal arguments), so the
 * engine reads checkpoints exactly as Go and the rest of TypeScript do.
 */
export function decodeCanonicalCheckpointPayload(
  bytes: Uint8Array,
  maxBytes: number,
): NormalizedValue {
  if (
    !(bytes instanceof Uint8Array) ||
    Object.getPrototypeOf(bytes) !== Uint8Array.prototype ||
    bytes.byteLength > maxBytes
  ) {
    throw new PiRuntimeError("INVALID_CHECKPOINT", "checkpoint payload exceeds its byte budget");
  }
  try {
    // Copy so a caller cannot change the bytes while they are decoded, and so
    // the decoder sees a view that covers its whole backing buffer.
    return decodeCanonicalCbor(new Uint8Array(bytes), { maxBytes, maxDepth: checkpointPayloadMaxDepth });
  } catch (error) {
    if (error instanceof ProtocolValidationError) {
      throw new PiRuntimeError("INVALID_CHECKPOINT", checkpointFailure(error), { cause: error });
    }
    throw error;
  }
}
