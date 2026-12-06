import { test } from 'node:test';
import assert from 'node:assert/strict';
import { validateEvent, validateEnvelope, parseBody } from '../src/validate.js';
import { buildRows } from '../src/ingest.js';

const ev = (kind, name, data, extra = {}) => ({ seq: 0, t_ms: 0, kind, name, data, ...extra });
const crash = (data) => ev('crash', 'crash', { code: 3221225477, offset: 1, module: 'a.dll', ...data });
const fatal = (name, data) => ev('fatal', name, { error: 'x', location: '', thread_main: true, ...data });

test('crash: dll y proc son opcionales e independientes (decision 12)', () => {
  assert.ok(validateEvent(crash({})).ok);
  assert.ok(validateEvent(crash({ dll: 'user32.dll' })).ok);
  assert.ok(validateEvent(crash({ proc: 'CreateWindowExW' })).ok);
  assert.ok(!validateEvent(crash({ proc: 5 })).ok);
});

test('crash: module, dll y proc se reducen a nombre de archivo y se depuran', () => {
  const r = validateEvent(crash({ module: 'C:\\Users\\bob\\x\\evil.dll', dll: '//srv/share/u.dll', proc: 'f_192.0.2.1' }));
  assert.deepEqual(r.event.data, { code: 3221225477, offset: 1, module: 'evil.dll', dll: 'u.dll', proc: 'f_<ip>' });
});

test('fatal: action, step y label solo con plan_run; label solo con la accion Run', () => {
  assert.ok(validateEvent(fatal('gui_init', {})).ok);
  assert.ok(!validateEvent(fatal('gui_init', { action: 'Run', step: 0 })).ok);
  assert.ok(!validateEvent(fatal('plan_run', {})).ok);
  assert.ok(!validateEvent(fatal('plan_run', { action: 'Run' })).ok);
  assert.ok(validateEvent(fatal('plan_run', { action: 'Extract', step: 3 })).ok);
  assert.ok(validateEvent(fatal('plan_run', { action: 'Run', step: 3, label: 'Registrar tarea' })).ok);
  assert.ok(!validateEvent(fatal('plan_run', { action: 'Extract', step: 3, label: 'x' })).ok);
  assert.ok(!validateEvent(fatal('plan_run', { action: 'Run', step: 3, label: 'a\u007fb' })).ok);
  assert.ok(!validateEvent(fatal('plan_run', { action: 'Run', step: 3, label: 'caf\u00e9' })).ok);
  assert.ok(!validateEvent(fatal('plan_run', { action: 'Nope', step: 3 })).ok);
  assert.ok(!validateEvent(fatal('start', {})).ok);
});

test('los textos se depuran, se truncan despues y no descartan el evento', () => {
  const long = 'x'.repeat(600);
  const r = validateEvent(fatal('ui_ready', { error: `${long} 192.0.2.7`, location: 'C:\\Temp\\src\\main.rs:10' }));
  assert.equal(Array.from(r.event.data.error).length, 512);
  assert.equal(r.event.data.location, 'main.rs:10');
  const ip = validateEvent(fatal('ui_ready', { error: 'conexion con 192.0.2.7 fallida' }));
  assert.equal(ip.event.data.error, 'conexion con <ip> fallida');
});

test('los nombres que coinciden con propiedades de Object no son validos', () => {
  for (const name of ['constructor', '__proto__', 'toString', 'hasOwnProperty']) {
    assert.ok(!validateEvent(ev('stage', name, {})).ok, name);
    assert.ok(!validateEvent(ev(name, 'x', {})).ok, name);
  }
});

test('tipos de contrato: u32, uint, utc y enteros seguros', () => {
  const osData = (over) => ({
    os_major: 10, os_minor: 0, os_build: 26100, os_product_type: 'workstation', os_installation_type: 'Client',
    os_edition: 'Pro', arch: 'x64', elevated: true, rdp: false, utc: '2026-12-06T10:20:30Z', zone_id: null,
    exe_size: 9007199254740991, missing_dlls: [], ...over,
  });
  assert.ok(validateEvent(ev('start', 'start', osData({}))).ok);
  assert.ok(!validateEvent(ev('start', 'start', osData({ exe_size: 9007199254740992 }))).ok);
  assert.ok(!validateEvent(ev('start', 'start', osData({ os_build: 4294967296 }))).ok);
  assert.ok(!validateEvent(ev('start', 'start', osData({ os_build: -1 }))).ok);
  assert.ok(!validateEvent(ev('start', 'start', osData({ os_build: 1.5 }))).ok);
  assert.ok(!validateEvent(ev('start', 'start', osData({ utc: '2026-12-06T10:20:30.000Z' }))).ok);
  assert.ok(!validateEvent(ev('start', 'start', osData({ utc: '2026-13-06T10:20:30Z' }))).ok);
  assert.ok(validateEvent(ev('start', 'start', osData({ utc: '2026-02-31T23:59:59Z' }))).ok, 'el calendario no se valida');
  assert.ok(!validateEvent(ev('start', 'start', osData({ missing_dlls: ['A.dll'] }))).ok);
  assert.ok(!validateEvent(ev('start', 'start', osData({ missing_dlls: ['a'.repeat(30) + '.dll'] }))).ok);
  assert.ok(validateEvent(ev('start', 'start', osData({ missing_dlls: ['a'.repeat(28) + '.dll'] }))).ok);
  assert.ok(!validateEvent(ev('start', 'start', osData({ zone_id: undefined }))).ok);
});

test('el sobre exige exactamente sus claves y la clave configurada', () => {
  const env = (over = {}) => ({
    v: 1, key: 'EXAMPLE-KEY-NOT-REAL-0000', run: 'a'.repeat(32), product: 'script', version: '1.2.3+b_4-x', events: [{}], ...over,
  });
  const k = 'EXAMPLE-KEY-NOT-REAL-0000';
  assert.ok(validateEnvelope(env(), k).ok);
  assert.ok(!validateEnvelope(env(), null).ok);
  assert.ok(!validateEnvelope(env(), undefined).ok);
  assert.ok(!validateEnvelope(env({ extra: 1 }), k).ok);
  assert.ok(!validateEnvelope(env({ events: new Array(65).fill({}) }), k).ok);
  assert.ok(validateEnvelope(env({ events: new Array(64).fill({}) }), k).ok);
  assert.ok(!validateEnvelope([], k).ok);
  assert.ok(!validateEnvelope(null, k).ok);
});

test('parseBody: UTF-8 estricto y un unico valor JSON', () => {
  assert.ok(parseBody(Buffer.from(' \t\n{"a":1}\r\n ')).ok);
  assert.ok(!parseBody(Buffer.from([0x7b, 0xff, 0xfe, 0x7d])).ok);
  assert.ok(!parseBody(Buffer.from('{"a":1} x')).ok);
  assert.ok(!parseBody(Buffer.from('')).ok);
});

test('buildRows: solo quedan filas de eventos validos', () => {
  const swapped = { data: { b: 1 }, name: 'end', kind: 'end', t_ms: 2, seq: 7 };
  const rows = buildRows(
    { run: 'a'.repeat(32), product: 'host', version: '1', events: [swapped, { seq: 8, t_ms: 3, name: 'end', kind: 'end', data: {} }] },
    '2026-12-06T10:20:30Z',
  );
  assert.deepEqual(rows.map((r) => [r.seq, r.data]), [[8, '{}']]);
});
