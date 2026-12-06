// Logica de ingesta de POST /v1/events (contrato v1, secciones 1.2 y 1.3).
// handle() devuelve solo un codigo HTTP; el cuerpo de toda respuesta es vacio.
// Este modulo no escribe en la consola: el colector no registra cuerpos ni cabeceras.

import { KEY_RE, MAX_BODY_BYTES, parseBody, validateEnvelope, validateEvent } from './validate.js';

export const ROUTE = '/v1/events';
export const KEY_MARKER = 'CAMBIAR-ESTA-CLAVE-ANTES-DE-DESPLEGAR';
export const DEFAULT_DAILY_EVENT_CAP = 20000;

const INSERT_EVENT_SQL =
  'INSERT OR IGNORE INTO events (run, seq, received_at, product, version, t_ms, kind, name, data) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)';
const UPSERT_DAILY_SQL =
  'INSERT INTO daily (day, count) VALUES (?, ?) ON CONFLICT(day) DO UPDATE SET count = count + excluded.count';
const SELECT_DAILY_SQL = 'SELECT count FROM daily WHERE day = ?';

// Clave configurada utilizable, o null (falla cerrado: sin clave, con el marcador o con forma invalida).
export function configuredKey(env) {
  const k = env && env.INGEST_KEY;
  if (typeof k !== 'string' || k === KEY_MARKER || !KEY_RE.test(k)) return null;
  return k;
}

export function dailyCap(env) {
  const raw = env && env.DAILY_EVENT_CAP;
  const n = typeof raw === 'number' ? raw : typeof raw === 'string' && /^\d{1,15}$/.test(raw) ? Number(raw) : NaN;
  return Number.isSafeInteger(n) && n >= 0 ? n : DEFAULT_DAILY_EVENT_CAP;
}

// 'AAAA-MM-DDTHH:MM:SSZ' (hora del Worker, sin fracciones).
export function formatReceivedAt(date) {
  return date.toISOString().slice(0, 19) + 'Z';
}

// Lee el cuerpo con tope. Devuelve null si pasa de `max` bytes (no se confia solo en Content-Length).
export async function readBodyCapped(request, max = MAX_BODY_BYTES) {
  const declared = request.headers.get('content-length');
  if (declared !== null && /^\d+$/.test(declared) && Number(declared) > max) return null;
  if (!request.body) return new Uint8Array(0);
  const reader = request.body.getReader();
  const chunks = [];
  let total = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.byteLength;
    if (total > max) {
      try {
        await reader.cancel();
      } catch {
        // el flujo ya se descarta
      }
      return null;
    }
    chunks.push(value);
  }
  const out = new Uint8Array(total);
  let off = 0;
  for (const c of chunks) {
    out.set(c, off);
    off += c.byteLength;
  }
  return out;
}

// Eventos del sobre -> filas a guardar (los invalidos se descartan solos).
export function buildRows(envelope, receivedAt) {
  const rows = [];
  for (const raw of envelope.events) {
    const r = validateEvent(raw);
    if (!r.ok) continue;
    const e = r.event;
    rows.push({
      run: envelope.run,
      seq: e.seq,
      received_at: receivedAt,
      product: envelope.product,
      version: envelope.version,
      t_ms: e.t_ms,
      kind: e.kind,
      name: e.name,
      data: JSON.stringify(e.data),
    });
  }
  return rows;
}

// Un lote atomico: las filas (INSERT OR IGNORE) y el contador diario.
export function storageStatements(db, rows, day) {
  const stmts = rows.map((r) =>
    db
      .prepare(INSERT_EVENT_SQL)
      .bind(r.run, r.seq, r.received_at, r.product, r.version, r.t_ms, r.kind, r.name, r.data),
  );
  stmts.push(db.prepare(UPSERT_DAILY_SQL).bind(day, rows.length));
  return stmts;
}

// Orden del contrato 1.3: ruta y metodo, limite de tasa, tamano, UTF-8, JSON, sobre, tope diario, eventos.
export async function handle(request, env, deps = {}) {
  const now = deps.now ? deps.now() : new Date();

  if (new URL(request.url).pathname !== ROUTE) return 404;
  if (request.method !== 'POST') return 405;

  // Limite de tasa. La IP solo es la clave efimera del limitador: no se guarda ni se registra.
  const limiter = env && env.RATE_LIMITER;
  if (limiter && typeof limiter.limit === 'function') {
    let allowed = true;
    try {
      const key = request.headers.get('CF-Connecting-IP') || 'unknown';
      const res = await limiter.limit({ key });
      allowed = !res || res.success !== false;
    } catch {
      allowed = true; // si el limitador falla, el colector sigue funcionando sin limite
    }
    if (!allowed) return 429;
  }

  const bytes = await readBodyCapped(request);
  if (bytes === null) return 400;
  const parsed = parseBody(bytes);
  if (!parsed.ok) return 400;
  const checked = validateEnvelope(parsed.value, configuredKey(env));
  if (!checked.ok) return 400;
  const envelope = checked.envelope;

  const receivedAt = formatReceivedAt(now);
  const day = receivedAt.slice(0, 10);
  try {
    const row = await env.DB.prepare(SELECT_DAILY_SQL).bind(day).first();
    const used = row && Number.isSafeInteger(row.count) ? row.count : 0;
    if (used >= dailyCap(env)) return 503;

    const rows = buildRows(envelope, receivedAt);
    if (rows.length > 0) await env.DB.batch(storageStatements(env.DB, rows, day));
  } catch {
    return 503; // almacenamiento no disponible: sin cuerpo y sin registro
  }
  return 204;
}
