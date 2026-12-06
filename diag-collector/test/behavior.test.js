// Comportamiento del Worker fuera de las muestras: rutas, orden de comprobaciones, clave, tamano,
// duplicados, IP, limite de tasa, tope diario, almacenamiento caido y configuracion.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, readdirSync } from 'node:fs';
import worker from '../src/index.js';
import { handle, KEY_MARKER } from '../src/ingest.js';
import {
  SAMPLE_KEY, URL_EVENTS, createDb, dailyRows, envelope, makeEnv, post, readSample, rows, stageEvent, storedSeq,
} from './support.js';

const run = (request, env, deps) => handle(request, env, deps);
const fatalGuiInit = () => readSample('requests/valid/fatal-gui-init.json');

// ---- ruta y metodo ----

test('404 para cualquier ruta distinta de /v1/events (con cuerpo vacio y sin guardar)', async () => {
  const env = makeEnv();
  for (const path of ['/', '/v1/events/', '/v1/event', '/v1', '/V1/events', '/v2/events', '/v1/events/x']) {
    for (const method of ['POST', 'GET']) {
      const res = await worker.fetch(post(fatalGuiInit(), { method, url: `https://collector.example${path}` }), env);
      assert.equal(res.status, 404, `${method} ${path}`);
      assert.equal((await res.arrayBuffer()).byteLength, 0);
    }
  }
  assert.deepEqual(rows(env), []);
});

test('405 para un metodo distinto de POST en /v1/events', async () => {
  const env = makeEnv();
  for (const method of ['GET', 'PUT', 'DELETE', 'PATCH', 'HEAD', 'OPTIONS']) {
    const res = await worker.fetch(post(fatalGuiInit(), { method }), env);
    assert.equal(res.status, 405, method);
    assert.equal((await res.arrayBuffer()).byteLength, 0);
  }
  assert.deepEqual(rows(env), []);
});

test('la ruta se evalua antes que el metodo y la consulta no cambia la ruta', async () => {
  const env = makeEnv();
  assert.equal(await run(post(undefined, { method: 'GET', url: 'https://collector.example/otra' }), env), 404);
  assert.equal(await run(post(fatalGuiInit(), { url: `${URL_EVENTS}?x=1` }), env), 204);
});

test('no existe ninguna respuesta con datos: toda respuesta es de cuerpo vacio', async () => {
  const env = makeEnv();
  const res = await worker.fetch(post(fatalGuiInit()), env);
  assert.equal(res.status, 204);
  assert.equal(res.body, null);
});

// ---- clave de ingesta ----

test('clave ausente, distinta o con otra forma: 400 y nada guardado', async () => {
  const env = makeEnv();
  const base = JSON.parse(envelope([stageEvent(0)]));
  const bad = [
    { ...base, key: 'EXAMPLE-KEY-NOT-REAL-0001' },
    { ...base, key: SAMPLE_KEY.toLowerCase() },
    { ...base, key: SAMPLE_KEY + ' ' },
    { ...base, key: '' },
    { ...base, key: 12345 },
  ];
  for (const b of bad) assert.equal(await run(post(JSON.stringify(b)), env), 400);
  const { key, ...noKey } = base;
  assert.equal(await run(post(JSON.stringify(noKey)), env), 400);
  assert.deepEqual(rows(env), []);
  assert.equal(await run(post(JSON.stringify(base)), env), 204);
});

test('sin INGEST_KEY, con el marcador o con una clave de forma invalida: el Worker rechaza todo (400)', async () => {
  for (const configured of [undefined, '', KEY_MARKER, 'corta', 'tiene espacios y mas de dieciseis', 'a'.repeat(65)]) {
    const env = makeEnv({ INGEST_KEY: configured });
    // el cliente envia justo la clave configurada, valga o no
    const sent = typeof configured === 'string' && /^[A-Za-z0-9_-]{16,64}$/.test(configured) ? configured : SAMPLE_KEY;
    const res = await run(post(envelope([stageEvent(0)], { key: sent })), env);
    assert.equal(res, 400, `INGEST_KEY=${JSON.stringify(configured)}`);
    assert.deepEqual(rows(env), []);
  }
  const env = makeEnv();
  delete env.INGEST_KEY;
  assert.equal(await run(post(fatalGuiInit()), env), 400);
});

test('el marcador de wrangler.toml es el mismo que rechaza el codigo', () => {
  const toml = readFileSync(new URL('../wrangler.toml', import.meta.url), 'utf8');
  assert.match(toml, new RegExp(`^INGEST_KEY = "${KEY_MARKER}"$`, 'm'));
});

// ---- tamano ----

test('16384 bytes se acepta y 16385 se rechaza (incluso sin Content-Length confiable)', async () => {
  const ok = readSample('requests/valid/max-size-16384.json');
  const over = readSample('requests/invalid/body-over-16384.json');
  assert.equal(ok.length, 16384);
  assert.equal(over.length, 16385);
  const env = makeEnv();
  assert.equal(await run(post(over), env), 400);
  assert.deepEqual(rows(env), []);
  assert.equal(await run(post(ok), env), 204);
  assert.ok(rows(env).length > 0);
});

test('un cuerpo en flujo sin Content-Length se corta al pasar el tope y no se lee entero', async () => {
  const env = makeEnv();
  let pulled = 0;
  const chunk = new Uint8Array(1024).fill(0x20);
  const stream = new ReadableStream({
    pull(controller) {
      pulled++;
      if (pulled > 1000) controller.close();
      else controller.enqueue(chunk);
    },
  });
  const req = new Request(URL_EVENTS, { method: 'POST', body: stream, duplex: 'half' });
  assert.equal(await run(req, env), 400);
  assert.ok(pulled < 100, `se leyeron ${pulled} fragmentos`);
  assert.deepEqual(rows(env), []);
});

test('un Content-Length mayor que el tope se rechaza sin analizar el cuerpo', async () => {
  const env = makeEnv();
  const fake = {
    url: URL_EVENTS,
    method: 'POST',
    headers: new Headers({ 'content-length': '999999' }),
    get body() {
      throw new Error('no debia leerse el cuerpo');
    },
  };
  assert.equal(await run(fake, env), 400);
});

test('un BOM al principio del cuerpo es invalido (no es espacio en blanco JSON)', async () => {
  const body = Buffer.concat([Buffer.from([0xef, 0xbb, 0xbf]), fatalGuiInit()]);
  assert.equal(await run(post(body), makeEnv()), 400);
});

test('se acepta un salto de linea final y el Content-Type no se exige', async () => {
  const env = makeEnv();
  const body = Buffer.concat([fatalGuiInit(), Buffer.from('\r\n')]);
  assert.equal(await run(post(body, { headers: { 'content-type': 'text/plain' } }), env), 204);
  assert.deepEqual(storedSeq(env), [0]);
});

// ---- duplicados ----

test('un duplicado (run, seq) se ignora y la respuesta es 204: gana el primero', async () => {
  const env = makeEnv();
  const first = envelope([{ seq: 0, t_ms: 1, kind: 'stage', name: 'cli_parsed', data: {} }]);
  const second = envelope([{ seq: 0, t_ms: 99, kind: 'stage', name: 'gui_init', data: {} }, stageEvent(1)]);
  assert.equal(await run(post(first), env), 204);
  assert.equal(await run(post(second), env), 204);
  const stored = rows(env);
  assert.deepEqual(stored.map((r) => [r.seq, r.name, r.t_ms]), [[0, 'cli_parsed', 1], [1, 'gui_init', 1]]);
  // reintentar el mismo lote no cambia nada
  assert.equal(await run(post(second), env), 204);
  assert.equal(rows(env).length, 2);
});

test('el mismo seq en corridas distintas son filas distintas', async () => {
  const env = makeEnv();
  await run(post(envelope([stageEvent(0)])), env);
  await run(post(envelope([stageEvent(0)], { run: 'a1b2c3d4e5f60718293a4b5c6d7e0098' })), env);
  assert.equal(rows(env).length, 2);
});

// ---- IP ----

test('la IP no se guarda en ninguna fila ni columna; solo es clave del limitador', async () => {
  const sentinels = ['203.0.113.77', '2001:db8::7e57', '198.51.100.250'];
  for (const ip of sentinels) {
    const seen = [];
    const env = makeEnv({
      RATE_LIMITER: {
        async limit(arg) {
          seen.push(arg.key);
          return { success: true };
        },
      },
    });
    const forwarded = { 'CF-Connecting-IP': ip, 'X-Forwarded-For': ip, 'X-Real-IP': ip };
    assert.equal(await run(post(readSample('requests/valid/batch-typical-failure.json'), { headers: forwarded }), env), 204);
    assert.deepEqual(seen, [ip]);
    assert.ok(rows(env).length > 0);
    const dump = JSON.stringify([
      env.DB.sqlite.prepare('SELECT * FROM events').all(),
      env.DB.sqlite.prepare('SELECT * FROM daily').all(),
      env.DB.sqlite.prepare("SELECT name, sql FROM sqlite_master").all(),
    ]);
    assert.ok(!dump.includes(ip), `la IP ${ip} aparece en la base`);
    // tambien se busca la IP en bruto, byte a byte, en el archivo de la base serializada
    const raw = Buffer.from(env.DB.sqlite.prepare('SELECT group_concat(run || data) AS t FROM events').get().t);
    assert.ok(!raw.includes(ip));
  }
});

test('el Worker no escribe en consola (sin registro de cuerpos ni cabeceras)', async () => {
  const calls = [];
  const original = {};
  for (const m of ['log', 'info', 'warn', 'error', 'debug']) {
    original[m] = console[m];
    console[m] = (...a) => calls.push([m, a]);
  }
  try {
    const env = makeEnv({ DB: createDb({ failBatch: true }) });
    await worker.fetch(post(fatalGuiInit(), { headers: { 'CF-Connecting-IP': '203.0.113.9' } }), env);
    await worker.fetch(post('no es json'), makeEnv());
    await worker.fetch(post(fatalGuiInit()), makeEnv());
  } finally {
    Object.assign(console, original);
  }
  assert.deepEqual(calls, []);
  const src = new URL('../src/', import.meta.url);
  for (const f of readdirSync(src)) {
    assert.doesNotMatch(readFileSync(new URL(f, src), 'utf8'), /console\s*\./, `${f} usa console`);
  }
});

// ---- limite de tasa ----

test('limite de tasa superado: 429, cuerpo vacio y nada guardado', async () => {
  const env = makeEnv({ RATE_LIMITER: { limit: async () => ({ success: false }) } });
  const res = await worker.fetch(post(fatalGuiInit()), env);
  assert.equal(res.status, 429);
  assert.equal(res.body, null);
  assert.deepEqual(rows(env), []);
  assert.deepEqual(dailyRows(env), []);
});

test('el limite de tasa va antes que tamano, JSON y clave, y despues de ruta y metodo', async () => {
  const deny = { limit: async () => ({ success: false }) };
  const env = makeEnv({ RATE_LIMITER: deny });
  assert.equal(await run(post(readSample('requests/invalid/body-over-16384.json')), env), 429);
  assert.equal(await run(post('no es json'), env), 429);
  assert.equal(await run(post(envelope([stageEvent(0)], { key: 'otra-clave-distinta-1234' })), env), 429);
  assert.equal(await run(post(fatalGuiInit(), { method: 'GET' }), env), 405);
  assert.equal(await run(post(fatalGuiInit(), { url: 'https://collector.example/x' }), env), 404);
});

test('limite de tasa que permite, que no existe o que falla: el Worker sigue funcionando', async () => {
  for (const limiter of [
    { limit: async () => ({ success: true }) },
    undefined,
    { limit: async () => { throw new Error('binding no disponible'); } },
  ]) {
    const env = makeEnv({ RATE_LIMITER: limiter });
    assert.equal(await run(post(fatalGuiInit()), env), 204);
    assert.deepEqual(storedSeq(env), [0]);
  }
});

// ---- tope diario ----

const fixedNow = (iso) => ({ now: () => new Date(iso) });

test('tope diario: superado da 503 y no se guarda nada; el contador cuenta eventos validos', async () => {
  const env = makeEnv({ DAILY_EVENT_CAP: '3' });
  const clock = fixedNow('2026-12-06T10:20:30.789Z');
  const four = envelope([0, 1, 2, 3].map((n) => stageEvent(n)));
  assert.equal(await run(post(four), env, clock), 204); // 0 < 3: se acepta el lote completo
  assert.deepEqual(dailyRows(env), [{ day: '2026-12-06', count: 4 }]);
  assert.equal(rows(env)[0].received_at, '2026-12-06T10:20:30Z');
  const before = rows(env);
  const more = envelope([stageEvent(10)], { run: 'a1b2c3d4e5f60718293a4b5c6d7e0097' });
  assert.equal(await run(post(more), env, clock), 503);
  assert.deepEqual(rows(env), before);
  assert.deepEqual(dailyRows(env), [{ day: '2026-12-06', count: 4 }]);
  // otro dia UTC: contador propio
  assert.equal(await run(post(more), env, fixedNow('2026-12-07T00:00:00.000Z')), 204);
  assert.deepEqual(dailyRows(env), [{ day: '2026-12-06', count: 4 }, { day: '2026-12-07', count: 1 }]);
});

test('tope diario: a un tope de 0 se rechaza todo; el sobre invalido se comprueba antes (400)', async () => {
  const env = makeEnv({ DAILY_EVENT_CAP: '0' });
  assert.equal(await run(post(fatalGuiInit()), env), 503);
  assert.equal(await run(post('x'), env), 400);
  assert.equal(await run(post(envelope([stageEvent(0)], { v: 2 })), env), 400);
  assert.deepEqual(rows(env), []);
  assert.deepEqual(dailyRows(env), []);
});

test('tope diario: solo cuentan los eventos validos y un sobre sin eventos validos no cambia el contador', async () => {
  const env = makeEnv();
  const mixed = envelope([stageEvent(0), { seq: 1, t_ms: 1, kind: 'stage', name: 'nope', data: {} }, stageEvent(2)]);
  assert.equal(await run(post(mixed), env), 204);
  assert.deepEqual(dailyRows(env), [{ day: dailyRows(env)[0].day, count: 2 }]);
  const none = envelope([{ seq: 5, t_ms: 1, kind: 'x', name: 'y', data: {} }], { run: 'a1b2c3d4e5f60718293a4b5c6d7e0096' });
  assert.equal(await run(post(none), env), 204);
  assert.equal(dailyRows(env)[0].count, 2);
  assert.equal(rows(env).length, 2);
});

test('DAILY_EVENT_CAP ausente o invalido usa el valor por defecto', async () => {
  for (const cap of [undefined, '', 'mucho', '-1', '1.5']) {
    const env = makeEnv({ DAILY_EVENT_CAP: cap });
    assert.equal(await run(post(fatalGuiInit()), env), 204, String(cap));
  }
});

// ---- almacenamiento caido ----

test('si el almacenamiento falla: 503 sin cuerpo y sin excepcion', async () => {
  const env = makeEnv({ DB: createDb({ failBatch: true }) });
  const res = await worker.fetch(post(fatalGuiInit()), env);
  assert.equal(res.status, 503);
  assert.equal(res.body, null);
});

// ---- configuracion de despliegue ----

test('wrangler.toml: registros desactivados, limite de tasa, tope diario y D1', () => {
  const toml = readFileSync(new URL('../wrangler.toml', import.meta.url), 'utf8');
  assert.match(toml, /^\[observability\]\s*\nenabled = false$/m);
  assert.match(toml, /^\[observability\.logs\]\s*\nenabled = false\ninvocation_logs = false$/m);
  assert.match(toml, /^\[\[ratelimits\]\]$/m);
  assert.match(toml, /^name = "RATE_LIMITER"$/m);
  assert.match(toml, /^\[ratelimits\.simple\]$/m);
  assert.match(toml, /^period = (10|60)$/m);
  assert.match(toml, /^DAILY_EVENT_CAP = "\d+"$/m);
  assert.match(toml, /^binding = "DB"$/m);
  assert.doesNotMatch(toml, /enabled = true/);
});

test('la migracion crea exactamente el esquema fijado', () => {
  const env = makeEnv();
  const cols = (t) => env.DB.sqlite.prepare(`PRAGMA table_info(${t})`).all().map((c) => `${c.name}:${c.type}:${c.notnull}:${c.pk}`);
  assert.deepEqual(cols('events'), [
    'run:TEXT:1:1', 'seq:INTEGER:1:2', 'received_at:TEXT:1:0', 'product:TEXT:1:0', 'version:TEXT:1:0',
    't_ms:INTEGER:1:0', 'kind:TEXT:1:0', 'name:TEXT:1:0', 'data:TEXT:1:0',
  ]);
  assert.deepEqual(cols('daily'), ['day:TEXT:0:1', 'count:INTEGER:1:0']);
  const idx = env.DB.sqlite.prepare("SELECT name, tbl_name FROM sqlite_master WHERE type = 'index' AND name NOT LIKE 'sqlite_%'").all();
  assert.deepEqual(idx.map((i) => ({ ...i })), [{ name: 'events_received_at', tbl_name: 'events' }]);
});
