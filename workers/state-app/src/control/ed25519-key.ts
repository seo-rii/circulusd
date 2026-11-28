// Validates Ed25519 public keys that act as signing trust roots, with the
// rule of internal/ed25519key: the key must be the canonical encoding of a
// non-identity point in the prime-order subgroup. WebCrypto accepts any
// 32-byte point encoding; under a small-order key such as the identity a fixed
// signature verifies every message, and non-canonical or mixed-order encodings
// let one authority appear under distinct key material.

const P = (1n << 255n) - 19n;
const L = (1n << 252n) + 27742317777372353535851937790883648493n;

function mod(value: bigint): bigint {
  const result = value % P;
  return result < 0n ? result + P : result;
}

function power(base: bigint, exponent: bigint): bigint {
  let result = 1n;
  let current = mod(base);
  let remaining = exponent;
  while (remaining > 0n) {
    if ((remaining & 1n) === 1n) {
      result = mod(result * current);
    }
    current = mod(current * current);
    remaining >>= 1n;
  }
  return result;
}

const D = mod(-121665n * power(121666n, P - 2n));
const D2 = mod(2n * D);
const SQRT_MINUS_ONE = power(2n, (P - 1n) / 4n);

interface ExtendedPoint {
  readonly x: bigint;
  readonly y: bigint;
  readonly z: bigint;
  readonly t: bigint;
}

const IDENTITY: ExtendedPoint = { x: 0n, y: 1n, z: 1n, t: 0n };

// Complete addition for a = -1 twisted Edwards curves (add-2008-hwcd-3).
function add(left: ExtendedPoint, right: ExtendedPoint): ExtendedPoint {
  const a = mod((left.y - left.x) * (right.y - right.x));
  const b = mod((left.y + left.x) * (right.y + right.x));
  const c = mod(left.t * D2 * right.t);
  const d = mod(left.z * 2n * right.z);
  const e = b - a;
  const f = d - c;
  const g = d + c;
  const h = b + a;
  return { x: mod(e * f), y: mod(g * h), z: mod(f * g), t: mod(e * h) };
}

function multiply(point: ExtendedPoint, scalar: bigint): ExtendedPoint {
  let result = IDENTITY;
  let addend = point;
  let remaining = scalar;
  while (remaining > 0n) {
    if ((remaining & 1n) === 1n) {
      result = add(result, addend);
    }
    addend = add(addend, addend);
    remaining >>= 1n;
  }
  return result;
}

function isIdentity(point: ExtendedPoint): boolean {
  return point.x === 0n && point.y === point.z;
}

/** Decodes a canonical point encoding, or returns null. */
function decodeCanonicalPoint(encoded: Uint8Array): ExtendedPoint | null {
  let y = 0n;
  for (let index = 31; index >= 0; index -= 1) {
    y = (y << 8n) | BigInt(encoded[index] ?? 0);
  }
  const sign = y >> 255n;
  y &= (1n << 255n) - 1n;
  if (y >= P) {
    return null;
  }
  const y2 = mod(y * y);
  const u = mod(y2 - 1n);
  const v = mod(D * y2 + 1n);
  const v3 = mod(v * v * v);
  let x = mod(u * v3 * power(u * v3 * v3 * v, (P - 5n) / 8n));
  const check = mod(v * x * x);
  if (check === mod(-u)) {
    x = mod(x * SQRT_MINUS_ONE);
  } else if (check !== u) {
    return null;
  }
  if (x === 0n && sign === 1n) {
    return null;
  }
  if ((x & 1n) !== sign) {
    x = P - x;
  }
  return { x, y, z: 1n, t: mod(x * y) };
}

export function isCanonicalPrimeOrderEd25519PublicKey(publicKey: Uint8Array): boolean {
  if (!(publicKey instanceof Uint8Array) || publicKey.byteLength !== 32) {
    return false;
  }
  const point = decodeCanonicalPoint(publicKey);
  return point !== null && !isIdentity(point) && isIdentity(multiply(point, L));
}
