// Validacion del sobre y de los eventos (contrato v1, secciones 1 a 3 y 8).
// Funciones puras. Los textos que pasan la validacion salen ya depurados y truncados.

import { scrubAndTruncate } from './scrub.js';

export const MAX_BODY_BYTES = 16384;
export const MAX_EVENTS = 64;

export const PRODUCTS = new Set(['installer', 'host', 'operator', 'session-agent', 'service', 'script']);
export const KINDS = new Set(['start', 'stage', 'probe', 'fatal', 'crash', 'end']);

const STAGE_NAMES = ['cli_parsed', 'probe_dxgi', 'gui_init', 'ui_ready', 'plan_start', 'plan_done', 'service_run'];
const PROBE_NAMES = ['dxgi_adapters', 'exe_hash', 'os', 'signature', 'sac_state', 'launch', 'video', 'event', 'pending_runs'];
const ACTIONS = [
  'Run', 'CreateInstallDir', 'Extract', 'ValidateProgramFiles', 'CreateRelayDataDir', 'CreateDir',
  'WriteFile', 'RemoveFile', 'RemoveDir', 'RemoveDirIfEmpty', 'WaitForFile', 'CreateShortcut',
  'RemoveService', 'StartService', 'RestartService', 'ConfigurePassword', 'ReadServiceIdentity',
  'WriteConnectionFile',
];

const INVALID = Symbol('invalid');

// ---- tipos (cada uno devuelve el valor procesado o INVALID) ----

const MAX_UINT = Number.MAX_SAFE_INTEGER;

const uint = (v) => (Number.isSafeInteger(v) && v >= 0 && v <= MAX_UINT ? v : INVALID);
const u32 = (v) => (Number.isSafeInteger(v) && v >= 0 && v <= 4294967295 ? v : INVALID);
const bool = (v) => (typeof v === 'boolean' ? v : INVALID);
const nullable = (inner) => (v) => (v === null ? null : inner(v));
const text = (limit) => (v) => (typeof v === 'string' ? scrubAndTruncate(v, limit) : INVALID);
const fileName = (limit) => (v) => (typeof v === 'string' ? scrubAndTruncate(v, limit, { filename: true }) : INVALID);
const ascii = (limit) => (v) =>
  typeof v === 'string' && /^[\x20-\x7e]*$/.test(v) ? scrubAndTruncate(v, limit) : INVALID;
const hex = (len) => {
  const re = new RegExp(`^[0-9a-f]{${len}}$`);
  return (v) => (typeof v === 'string' && re.test(v) ? v : INVALID);
};
const hex64 = hex(64);
const hex32 = hex(32);
const oneOf = (values) => {
  const set = new Set(values);
  return (v) => (typeof v === 'string' && set.has(v) ? v : INVALID);
};
const UTC_RE = /^\d{4}-(0[1-9]|1[0-2])-(0[1-9]|[12]\d|3[01])T([01]\d|2[0-3]):[0-5]\d:[0-5]\dZ$/;
const utc = (v) => (typeof v === 'string' && UTC_RE.test(v) ? v : INVALID);
const DLL_RE = /^[a-z0-9][a-z0-9_.-]*\.dll$/;
const dll = (v) => (typeof v === 'string' && v.length <= 32 && DLL_RE.test(v) ? v : INVALID);

const isPlainObject = (v) => typeof v === 'object' && v !== null && !Array.isArray(v);

const arrayOf = (inner, max) => (v) => {
  if (!Array.isArray(v) || v.length > max) return INVALID;
  const out = [];
  for (const item of v) {
    const r = inner(item);
    if (r === INVALID) return INVALID;
    out.push(r);
  }
  return out;
};

// fields: [[clave, validador, opcional?], ...] en orden canonico.
// Devuelve un objeto nuevo con las claves en orden canonico, o INVALID.
function validateObject(value, fields) {
  if (!isPlainObject(value)) return INVALID;
  const keys = Object.keys(value);
  const known = new Set(fields.map((f) => f[0]));
  for (const k of keys) {
    if (!known.has(k)) return INVALID;
  }
  const out = {};
  for (const [key, validator, optional] of fields) {
    if (!Object.hasOwn(value, key)) {
      if (optional) continue;
      return INVALID;
    }
    const r = validator(value[key]);
    if (r === INVALID) return INVALID;
    out[key] = r;
  }
  return out;
}

const objectOf = (fields) => (v) => validateObject(v, fields);

// ---- tabla de la seccion 3 ----

const OS_FIELDS = [
  ['os_major', u32],
  ['os_minor', u32],
  ['os_build', u32],
  ['os_product_type', oneOf(['workstation', 'server', 'domain_controller'])],
  ['os_installation_type', text(32)],
  ['os_edition', text(48)],
  ['arch', oneOf(['x64', 'arm64', 'x86'])],
  ['elevated', bool],
  ['rdp', bool],
];

const START_FIELDS = [
  ...OS_FIELDS,
  ['utc', utc],
  ['zone_id', nullable(u32)],
  ['exe_size', uint],
  ['missing_dlls', arrayOf(dll, 17)],
];

const FATAL_BASE_FIELDS = [
  ['error', text(512)],
  ['location', text(128)],
  ['thread_main', bool],
];

const FATAL_PLAN_RUN_FIELDS = [
  ...FATAL_BASE_FIELDS,
  ['action', oneOf(ACTIONS)],
  ['step', u32],
  ['label', ascii(64), true],
];

const PROBE_FIELDS = {
  dxgi_adapters: [
    [
      'adapters',
      arrayOf(
        objectOf([
          ['desc', text(128)],
          ['vendor', u32],
          ['device', u32],
          ['vram_mb', u32],
          ['software', bool],
        ]),
        8,
      ),
    ],
    ['hr', u32, true],
  ],
  exe_hash: [['sha256', hex64]],
  os: [...OS_FIELDS, ['utc', utc], ['missing_dlls', arrayOf(dll, 17)]],
  signature: [
    ['status', text(32)],
    ['sha256', hex64],
    ['zone_id', nullable(u32)],
  ],
  sac_state: [['state', u32]],
  launch: [
    ['attempted', bool],
    ['exit_code', u32],
    ['win32_error', u32],
  ],
  video: [
    [
      'controllers',
      arrayOf(
        objectOf([
          ['desc', text(128)],
          ['driver_version', text(32)],
        ]),
        8,
      ),
    ],
  ],
  event: [
    ['provider', text(64)],
    ['event_id', u32],
    ['level', u32],
    ['age_min', u32],
    ['codes', arrayOf(u32, 4)],
    ['module', fileName(64)],
    ['offset', uint],
  ],
  pending_runs: [['runs', arrayOf(hex32, 8)]],
};

const CRASH_FIELDS = [
  ['code', u32],
  ['offset', uint],
  ['module', fileName(64)],
  ['dll', fileName(64), true],
  ['proc', fileName(64), true],
];

// kind -> name -> { fields, refine? }. Sets/Maps: ningun nombre del cliente toca un prototipo.
const SCHEMAS = new Map([
  ['start', new Map([['start', { fields: START_FIELDS }]])],
  ['stage', new Map(STAGE_NAMES.map((n) => [n, { fields: [] }]))],
  ['probe', new Map(PROBE_NAMES.map((n) => [n, { fields: PROBE_FIELDS[n] }]))],
  [
    'fatal',
    new Map([
      ...STAGE_NAMES.map((n) => [n, { fields: FATAL_BASE_FIELDS }]),
      // label solo con la accion Run
      ['plan_run', { fields: FATAL_PLAN_RUN_FIELDS, refine: (d) => !('label' in d) || d.action === 'Run' }],
    ]),
  ],
  ['crash', new Map([['crash', { fields: CRASH_FIELDS }]])],
  ['end', new Map([['end', { fields: [] }]])],
]);

const EVENT_KEYS = ['seq', 't_ms', 'kind', 'name', 'data'];

// Devuelve { ok: true, event } con data depurada/truncada y en orden canonico, o { ok: false }.
export function validateEvent(ev) {
  if (!isPlainObject(ev)) return { ok: false };
  const keys = Object.keys(ev);
  if (keys.length !== EVENT_KEYS.length || !EVENT_KEYS.every((k) => Object.hasOwn(ev, k))) return { ok: false };
  const seq = u32(ev.seq);
  const tMs = uint(ev.t_ms);
  if (seq === INVALID || tMs === INVALID) return { ok: false };
  if (typeof ev.kind !== 'string' || typeof ev.name !== 'string') return { ok: false };
  const names = SCHEMAS.get(ev.kind);
  const schema = names && names.get(ev.name);
  if (!schema) return { ok: false };
  const data = validateObject(ev.data, schema.fields);
  if (data === INVALID) return { ok: false };
  if (schema.refine && !schema.refine(data)) return { ok: false };
  return { ok: true, event: { seq, t_ms: tMs, kind: ev.kind, name: ev.name, data } };
}

// ---- sobre ----

export const KEY_RE = /^[A-Za-z0-9_-]{16,64}$/;
const RUN_RE = /^[0-9a-f]{32}$/;
const VERSION_RE = /^[0-9A-Za-z.+_-]{1,32}$/;
const ENVELOPE_KEYS = ['v', 'key', 'run', 'product', 'version', 'events'];

// configuredKey: la clave ya comprobada como utilizable (o null: falla cerrado).
// Devuelve { ok: true, envelope } o { ok: false }.
export function validateEnvelope(obj, configuredKey) {
  if (!isPlainObject(obj)) return { ok: false };
  const keys = Object.keys(obj);
  if (keys.length !== ENVELOPE_KEYS.length || !ENVELOPE_KEYS.every((k) => Object.hasOwn(obj, k))) return { ok: false };
  if (obj.v !== 1) return { ok: false };
  if (typeof obj.key !== 'string' || !KEY_RE.test(obj.key)) return { ok: false };
  if (configuredKey === null || configuredKey === undefined || obj.key !== configuredKey) return { ok: false };
  if (typeof obj.run !== 'string' || !RUN_RE.test(obj.run)) return { ok: false };
  if (typeof obj.product !== 'string' || !PRODUCTS.has(obj.product)) return { ok: false };
  if (typeof obj.version !== 'string' || !VERSION_RE.test(obj.version)) return { ok: false };
  if (!Array.isArray(obj.events) || obj.events.length < 1 || obj.events.length > MAX_EVENTS) return { ok: false };
  return {
    ok: true,
    envelope: { run: obj.run, product: obj.product, version: obj.version, events: obj.events },
  };
}

// Cuerpo (bytes) -> valor JSON. UTF-8 estricto (sin quitar un BOM), un unico valor JSON.
export function parseBody(bytes) {
  let str;
  try {
    str = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(bytes);
  } catch {
    return { ok: false };
  }
  try {
    return { ok: true, value: JSON.parse(str) };
  } catch {
    return { ok: false };
  }
}
