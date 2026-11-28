import { validationError } from "./errors.ts";
import { UNICODE_15_NON_STARTER_RANGES } from "./unicode15-stream-safe-table.ts";
import { UNICODE_15_UNASSIGNED_RANGES } from "./unicode15-table.ts";

export function assertUnicodeScalarString(value: string, path: string): string {
  for (let index = 0; index < value.length; index += 1) {
    const codeUnit = value.charCodeAt(index);
    if (codeUnit >= 0xd800 && codeUnit <= 0xdbff) {
      const following = value.charCodeAt(index + 1);
      if (!(following >= 0xdc00 && following <= 0xdfff)) {
        validationError(path, "must contain only valid Unicode scalar values");
      }
      index += 1;
      continue;
    }
    if (codeUnit >= 0xdc00 && codeUnit <= 0xdfff) {
      validationError(path, "must contain only valid Unicode scalar values");
    }
  }
  return value;
}

// U+10EFD (combining class 220) is new in Unicode 15.0.0; an older normalizer
// treats it as unassigned and leaves it after U+0300.
const runtimeNormalizesUnicode15 =
  "\u0300\u{10EFD}".normalize("NFC") === "\u{10EFD}\u0300";
// Planes 0 and 1 hold nearly all text, so they get a bitmap; higher planes use
// binary search over the generated ranges.
const unicode15UnassignedLowPlanes = new Uint32Array(0x20000 / 32);
for (let index = 0; index < UNICODE_15_UNASSIGNED_RANGES.length; index += 2) {
  const first = UNICODE_15_UNASSIGNED_RANGES[index] ?? 0;
  const last = Math.min(UNICODE_15_UNASSIGNED_RANGES[index + 1] ?? 0, 0x1ffff);
  for (let codePoint = first; codePoint <= last;) {
    const word = codePoint >>> 5;
    const bit = codePoint & 31;
    const span = Math.min(32 - bit, last - codePoint + 1);
    const mask = span === 32 ? 0xffffffff : ((1 << span) - 1) << bit;
    unicode15UnassignedLowPlanes[word] = (unicode15UnassignedLowPlanes[word] ?? 0) | mask;
    codePoint += span;
  }
}
// The first code point unassigned in Unicode 15.0.0 is U+0378; this native scan
// skips the per-code-point loop for text without anything at or above it.
const atOrAboveFirstUnassigned = /[^\0-\u{377}]/u;

function unassignedInUnicode15(codePoint: number): boolean {
  if (codePoint <= 0x1ffff) {
    return ((unicode15UnassignedLowPlanes[codePoint >>> 5] ?? 0) & (1 << (codePoint & 31))) !== 0;
  }
  let low = 0;
  let high = UNICODE_15_UNASSIGNED_RANGES.length / 2;
  while (low < high) {
    const middle = (low + high) >>> 1;
    if ((UNICODE_15_UNASSIGNED_RANGES[middle * 2 + 1] ?? 0) < codePoint) {
      low = middle + 1;
    } else {
      high = middle;
    }
  }
  return (UNICODE_15_UNASSIGNED_RANGES[low * 2] ?? Number.POSITIVE_INFINITY) <= codePoint;
}

// The longest run of non-starters canonical text may contain.
const maximumNonStarters = 30;
// Lead and trail non-starter counts (lead * 4 + trail) by code point. Code
// points past the table count 0 and 0.
const nonStarterCounts = new Uint8Array(
  (UNICODE_15_NON_STARTER_RANGES[UNICODE_15_NON_STARTER_RANGES.length - 2] ?? -1) + 1,
);
for (let index = 0; index < UNICODE_15_NON_STARTER_RANGES.length; index += 3) {
  nonStarterCounts.fill(
    UNICODE_15_NON_STARTER_RANGES[index + 2] ?? 0,
    UNICODE_15_NON_STARTER_RANGES[index] ?? 0,
    (UNICODE_15_NON_STARTER_RANGES[index + 1] ?? -1) + 1,
  );
}
// Every code point below U+00A8 counts 0 and 0.
const atOrAboveFirstNonStarterCount = /[^\0-\xA7]/u;

/**
 * Reports whether text has a run of more than 30 non-starters by the rule Go
 * enforces: golang.org/x/text NFC inserts U+034F into such a run, so Go
 * rejects the text when encoding and decoding (internal/canonical nfc.go).
 *
 * The count follows x/text, not only canonical combining classes. Each code
 * point adds the non-starters before the first starter of its compatibility
 * decomposition, and a code point with none starts a new run with the
 * non-starters after its last starter. A non-starter is a code point with a
 * non-zero combining class or one that combines with the code point before it,
 * such as Hangul Jamo V and T or U+0BBE. The counts come from x/text's
 * Unicode 15.0.0 tables (scripts/generate-unicode15-stream-safe-table.go).
 * Canonically equivalent texts have the same runs, so the input and its NFC
 * give the same answer.
 */
function exceedsNonStarterLimit(value: string): boolean {
  // Each code point counts at most 3, so a longer run needs 11 code points.
  if (value.length <= maximumNonStarters / 3 || !atOrAboveFirstNonStarterCount.test(value)) {
    return false;
  }
  let run = 0;
  for (let index = 0; index < value.length; index += 1) {
    let codePoint = value.charCodeAt(index);
    if (codePoint >= 0xd800 && codePoint <= 0xdbff) {
      const following = value.charCodeAt(index + 1);
      if (following >= 0xdc00 && following <= 0xdfff) {
        codePoint = 0x10000 + ((codePoint - 0xd800) << 10) + (following - 0xdc00);
        index += 1;
      }
    }
    let counts: number;
    if (codePoint >= 0xac00 && codePoint <= 0xd7a3) {
      // Hangul syllables: LV ends with one Jamo V, LVT with V and T.
      counts = (codePoint - 0xac00) % 28 === 0 ? 1 : 2;
    } else {
      counts = nonStarterCounts[codePoint] ?? 0;
    }
    const lead = counts >>> 2;
    run += lead;
    if (run > maximumNonStarters) {
      return true;
    }
    if (lead === 0) {
      run = counts & 3;
    }
  }
  return false;
}

/**
 * Returns text in canonical form: NFC as defined by Unicode 15.0.0, whatever
 * Unicode version the runtime's normalizer implements.
 *
 * A code point unassigned in Unicode 15.0.0 has combining class 0, no
 * decomposition and no composition there, so it is a normalization boundary.
 * Splitting at those code points and normalizing each segment with the
 * runtime gives the Unicode 15.0.0 result on any runtime of version 15.0.0 or
 * later: the segments contain only characters assigned in 15.0.0, whose
 * normalization the Unicode Normalization Stability Policy freezes. Go applies
 * the same rule (internal/canonical text.go).
 */
function normalizeUnicode15(value: string): string {
  if (!runtimeNormalizesUnicode15) {
    throw new Error("canonical text requires a Unicode 15.0.0 or later normalizer");
  }
  if (!atOrAboveFirstUnassigned.test(value)) {
    return value.normalize("NFC");
  }
  let pieces: string[] | undefined;
  let segmentStart = 0;
  for (let index = 0; index < value.length; index += 1) {
    let codePoint = value.charCodeAt(index);
    let width = 1;
    if (codePoint >= 0xd800 && codePoint <= 0xdbff) {
      const following = value.charCodeAt(index + 1);
      if (following >= 0xdc00 && following <= 0xdfff) {
        codePoint = 0x10000 + ((codePoint - 0xd800) << 10) + (following - 0xdc00);
        width = 2;
      }
    }
    if (unassignedInUnicode15(codePoint)) {
      pieces ??= [];
      pieces.push(value.slice(segmentStart, index).normalize("NFC"), value.slice(index, index + width));
      segmentStart = index + width;
    }
    index += width - 1;
  }
  if (pieces === undefined) {
    return value.normalize("NFC");
  }
  pieces.push(value.slice(segmentStart).normalize("NFC"));
  return pieces.join("");
}

/**
 * Returns text in canonical form (NFC as defined by Unicode 15.0.0) and throws
 * ProtocolValidationError at path for text with a run of more than 30
 * non-starters, which has no canonical form; Go rejects the same text.
 */
export function normalizeCanonicalText(value: string, path = "$"): string {
  if (exceedsNonStarterLimit(value)) {
    validationError(path, "text must not contain more than 30 consecutive non-starters");
  }
  return normalizeUnicode15(value);
}

/**
 * Reports whether text is already in the form normalizeCanonicalText returns.
 * It is false, never an exception, for text normalizeCanonicalText rejects.
 */
export function isCanonicalText(value: string): boolean {
  return !exceedsNonStarterLimit(value) && normalizeUnicode15(value) === value;
}
