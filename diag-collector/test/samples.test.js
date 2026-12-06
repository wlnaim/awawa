// Todas las muestras de contract/samples/index.json contra el Worker completo (fetch).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, readdirSync } from 'node:fs';
import worker from '../src/index.js';
import { CONTRACT_DIR, makeEnv, post, readSample, rows, storedSeq } from './support.js';

const index = JSON.parse(readFileSync(new URL('samples/index.json', CONTRACT_DIR), 'utf8'));

const RECEIVED_AT_RE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$/;

function valueAt(obj, path) {
  return path.split('.').reduce((o, k) => o[k], obj);
}

test('el indice trae muestras', () => {
  assert.ok(index.requests.length >= 60);
});

// `worker_only` son muestras que solo el Worker puede leer (sustitutos UTF-16 sueltos).
for (const sample of [...index.requests, ...(index.worker_only ?? [])]) {
  test(`muestra ${sample.file} -> ${sample.http}`, async () => {
    const body = readSample(sample.file);
    assert.equal(body.length, sample.bytes, 'tamano de la muestra segun el indice');
    const env = makeEnv();
    const res = await worker.fetch(post(body), env);
    assert.equal(res.status, sample.http);
    assert.equal((await res.arrayBuffer()).byteLength, 0, 'el cuerpo de la respuesta es vacio');

    const stored = storedSeq(env);
    assert.deepEqual([...new Set(stored)].sort((a, b) => a - b), [...sample.stored_seq].sort((a, b) => a - b));
    assert.equal(stored.length, new Set(stored).size);

    if (!sample.accept) return;
    const req = JSON.parse(body.toString('utf8'));
    for (const r of rows(env)) {
      assert.equal(r.run, req.run);
      assert.equal(r.product, req.product);
      assert.equal(r.version, req.version);
      assert.match(r.received_at, RECEIVED_AT_RE);
    }
    // Las muestras canonicas ya vienen depuradas: lo guardado es exactamente su `data`.
    if (sample.file.includes('/valid/')) {
      for (const ev of req.events) {
        const row = rows(env).find((r) => r.seq === ev.seq);
        assert.ok(row, `seq ${ev.seq} guardado`);
        assert.equal(row.kind, ev.kind);
        assert.equal(row.name, ev.name);
        assert.equal(row.t_ms, ev.t_ms);
        assert.equal(row.data, JSON.stringify(ev.data));
      }
    }
    for (const exp of sample.expect_stored_text ?? []) {
      const seq = req.events[exp.index].seq;
      const row = rows(env).find((r) => r.seq === seq);
      assert.ok(row, `seq ${seq} guardado`);
      const value = valueAt({ name: row.name, data: JSON.parse(row.data) }, exp.path);
      if (exp.text !== undefined) assert.equal(value, exp.text);
      if (exp.chars !== undefined) assert.equal(Array.from(value).length, exp.chars);
    }
  });
}

test('las muestras de la carpeta coinciden con las del indice', () => {
  const listed = new Set(index.requests.map((s) => s.file));
  for (const dir of ['valid', 'invalid', 'non-canonical']) {
    const files = readdirSync(new URL(`samples/requests/${dir}`, CONTRACT_DIR));
    for (const f of files) assert.ok(listed.has(`requests/${dir}/${f}`), `${dir}/${f} esta en index.json`);
  }
});

