// Apoyo de pruebas: D1 simulado sobre node:sqlite (el SQL real, incluido INSERT OR IGNORE, se ejecuta)
// y utilidades para armar peticiones. No es parte del Worker.
import { DatabaseSync } from 'node:sqlite';
import { readFileSync } from 'node:fs';

export const CONTRACT_DIR = new URL('../contract/', import.meta.url);
export const SAMPLE_KEY = 'EXAMPLE-KEY-NOT-REAL-0000';
export const URL_EVENTS = 'https://collector.example/v1/events';
const MIGRATION = readFileSync(new URL('../migrations/0001_init.sql', import.meta.url), 'utf8');

class Statement {
  constructor(db, sql, params = []) {
    this.db = db;
    this.sql = sql;
    this.params = params;
  }
  bind(...params) {
    return new Statement(this.db, this.sql, params);
  }
  async first() {
    const r = this.db.prepare(this.sql).get(...this.params);
    return r === undefined ? null : { ...r };
  }
  async all() {
    return { results: this.db.prepare(this.sql).all(...this.params).map((r) => ({ ...r })) };
  }
  async run() {
    const r = this.db.prepare(this.sql).run(...this.params);
    return { success: true, meta: { changes: Number(r.changes) } };
  }
}

// Nueva base en memoria con la migracion real. `failBatch` simula una caida del almacenamiento.
export function createDb({ failBatch = false } = {}) {
  const sqlite = new DatabaseSync(':memory:');
  sqlite.exec(MIGRATION);
  const d1 = {
    sqlite,
    prepare: (sql) => new Statement(sqlite, sql),
    async batch(statements) {
      if (failBatch) throw new Error('D1 no disponible');
      sqlite.exec('BEGIN');
      try {
        const out = [];
        for (const s of statements) out.push(await s.run());
        sqlite.exec('COMMIT');
        return out;
      } catch (e) {
        sqlite.exec('ROLLBACK');
        throw e;
      }
    },
  };
  return d1;
}

export function makeEnv(overrides = {}) {
  return { DB: createDb(), INGEST_KEY: SAMPLE_KEY, DAILY_EVENT_CAP: '1000000', ...overrides };
}

export function post(body, { headers = {}, method = 'POST', url = URL_EVENTS } = {}) {
  const init = { method, headers };
  if (method !== 'GET' && method !== 'HEAD' && body !== undefined) init.body = body;
  return new Request(url, init);
}

export const rows = (env) => env.DB.sqlite.prepare('SELECT * FROM events ORDER BY run, seq').all().map((r) => ({ ...r }));
export const storedSeq = (env) => rows(env).map((r) => r.seq);
export const dailyRows = (env) => env.DB.sqlite.prepare('SELECT * FROM daily ORDER BY day').all().map((r) => ({ ...r }));

export function readSample(file) {
  return readFileSync(new URL(`samples/${file}`, CONTRACT_DIR));
}

export function envelope(events, overrides = {}) {
  return JSON.stringify({
    v: 1,
    key: SAMPLE_KEY,
    run: 'a1b2c3d4e5f60718293a4b5c6d7e0099',
    product: 'installer',
    version: '0.1.0',
    events,
    ...overrides,
  });
}

export const stageEvent = (seq, name = 'gui_init') => ({ seq, t_ms: seq, kind: 'stage', name, data: {} });
