import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { scrubCommon, truncateCodePoints, isIpv6 } from '../src/scrub.js';

const CONTRACT = new URL('../contract/', import.meta.url);
const scrubVectors = JSON.parse(readFileSync(new URL('scrub-vectors.json', CONTRACT), 'utf8'));
const truncateVectors = JSON.parse(readFileSync(new URL('truncate-vectors.json', CONTRACT), 'utf8'));

const allScope = scrubVectors.filter((v) => v.scope === 'all');

test('hay vectores de depuracion de alcance "all"', () => {
  assert.ok(allScope.length >= 100);
});

for (const v of allScope) {
  const opts = { filename: v.field === 'filename' };
  test(`depuracion: ${v.name}`, () => {
    assert.equal(scrubCommon(v.input, opts), v.expected);
  });
  // Punto fijo (7.10): aplicar otra vez los pasos comunes no cambia la salida.
  if (v.name !== 'filename_field_trailing_separator_gives_empty') {
    test(`depuracion, punto fijo: ${v.name}`, () => {
      assert.equal(scrubCommon(v.expected, opts), v.expected);
    });
  }
}

for (const v of truncateVectors) {
  test(`truncado: ${v.name}`, () => {
    assert.equal(truncateCodePoints(v.input, v.limit), v.expected);
  });
}

test('truncado: nunca deja un sustituto UTF-16 suelto', () => {
  const out = truncateCodePoints('abcd\u{1F600}e', 4);
  assert.equal(out, 'abcd');
  assert.doesNotMatch(out, /[\ud800-\udfff]/);
});

test('un sustituto UTF-16 suelto se conserva y cuenta como un punto de codigo', () => {
  assert.equal(scrubCommon('a\ud800b'), 'a\ud800b');
  assert.equal(truncateCodePoints('xx\ud800yy', 3), 'xx\ud800');
});

test('IPv6: sintaxis valida e invalida', () => {
  for (const ok of ['::1', '2001:db8::', '1:2:3:4:5:6:7:8', '::ffff:192.0.2.1', '1::8', 'cafe::beef']) {
    assert.equal(isIpv6(ok), true, ok);
  }
  for (const bad of ['::', '1:2:3:4:5:6:7', '1:2:3:4:5:6:7:8:9', '2001:db8:::1', '1::2::3', '12345::1', '::1.2.3', '1.2.3.4']) {
    assert.equal(isIpv6(bad), false, bad);
  }
});

test('el usuario y el equipo no se depuran en el Worker (paso 1 es del cliente)', () => {
  // Sin conocer USERNAME/COMPUTERNAME, un nombre suelto queda igual.
  assert.equal(scrubCommon('alice en DESKTOP-EXAMPLE'), 'alice en DESKTOP-EXAMPLE');
});
