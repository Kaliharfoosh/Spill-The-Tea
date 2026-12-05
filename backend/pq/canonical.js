// Deterministic JSON for signing (PQ-ACIL Milestone A, docs/pq-signatures-plan.md).
//
// A signature covers bytes, not "the same object". JSON.stringify({a:1,b:2}) and
// JSON.stringify({b:2,a:1}) give different bytes for the same data, so a valid signature would fail
// after a harmless reordering, or worse, two parties could disagree about what was signed.
// canonicalize() gives exactly one byte string for each value, following RFC 8785 (JSON
// Canonicalization Scheme) for the subset we need:
//   - object keys sorted by UTF-16 code units (plain JS sort, as RFC 8785 section 3.2.3 says);
//   - no whitespace;
//   - strings written the way JSON.stringify writes them (RFC 8785 section 3.2.2.2);
//   - numbers: SAFE INTEGERS ONLY. RFC 8785 also defines how to write decimals; we never sign
//     decimals, so we refuse them instead of carrying rules we don't use.
// Anything that could be read two ways is refused rather than guessed: undefined, functions,
// NaN/Infinity, BigInt, Dates, Maps, class instances, and strings with broken UTF-16 (lone surrogates,
// which RFC 8785 forbids through I-JSON, RFC 7493).

export class CanonicalError extends Error {}

export function canonicalize(value) {
  return write(value, '$');
}

function write(value, path) {
  if (value === null) return 'null';
  switch (typeof value) {
    case 'boolean':
      return value ? 'true' : 'false';
    case 'number':
      if (!Number.isSafeInteger(value)) throw new CanonicalError(`${path}: only safe integers can be signed`);
      return Object.is(value, -0) ? '0' : String(value);
    case 'string':
      if (!value.isWellFormed()) throw new CanonicalError(`${path}: string has broken Unicode`);
      return JSON.stringify(value);
    case 'object':
      if (Array.isArray(value)) return `[${value.map((item, i) => write(item, `${path}[${i}]`)).join(',')}]`;
      if (!isPlainObject(value)) throw new CanonicalError(`${path}: only plain objects can be signed`);
      return `{${Object.keys(value)
        .sort()
        .map((key) => {
          if (!key.isWellFormed()) throw new CanonicalError(`${path}: key has broken Unicode`);
          return `${JSON.stringify(key)}:${write(value[key], `${path}.${key}`)}`;
        })
        .join(',')}}`;
    default: // undefined, function, symbol, bigint
      throw new CanonicalError(`${path}: ${typeof value} cannot be signed`);
  }
}

function isPlainObject(value) {
  const proto = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}
