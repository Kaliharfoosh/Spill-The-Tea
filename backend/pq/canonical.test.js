// Tests for the deterministic JSON used before signing (PQ-ACIL Milestone A). Run with: npm test
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { canonicalize, CanonicalError } from './canonical.js';

test('key order does not change the bytes', () => {
  assert.equal(canonicalize({ b: 2, a: 1, c: { y: 1, x: 2 } }), canonicalize({ c: { x: 2, y: 1 }, a: 1, b: 2 }));
  assert.equal(canonicalize({ b: 2, a: 1 }), '{"a":1,"b":2}');
});

test('no whitespace, arrays keep their order, nested values work', () => {
  assert.equal(canonicalize({ list: [3, 1, 2], ok: true, none: null, s: 'x' }), '{"list":[3,1,2],"none":null,"ok":true,"s":"x"}');
});

test('keys sort by UTF-16 code units, as RFC 8785 says', () => {
  // "€" (euro) sorts before "😀" (emoji, a surrogate pair), and capitals before lower case.
  assert.equal(canonicalize({ '😀': 1, '€': 2, a: 3, B: 4 }), '{"B":4,"a":3,"€":2,"😀":1}');
});

test('strings are written like JSON.stringify, including Arabic and control characters', () => {
  assert.equal(canonicalize('شاي "hot"\n'), JSON.stringify('شاي "hot"\n'));
});

test('-0 is written as 0', () => {
  assert.equal(canonicalize({ n: -0 }), '{"n":0}');
});

test('anything that could be read two ways is refused', () => {
  const bad = [
    { n: 1.5 }, // decimals: not in our subset
    { n: Number.MAX_SAFE_INTEGER + 1 },
    { n: NaN },
    { n: Infinity },
    { u: undefined },
    { f: () => 1 },
    { b: 10n },
    { d: new Date(0) },
    { m: new Map() },
    { s: 'broken \ud800 surrogate' },
    { ['\udc00']: 1 },
  ];
  for (const value of bad) assert.throws(() => canonicalize(value), CanonicalError, JSON.stringify(Object.keys(value)));
});

test('an object without a prototype is still a plain object', () => {
  const o = Object.create(null);
  o.a = 1;
  assert.equal(canonicalize(o), '{"a":1}');
});
