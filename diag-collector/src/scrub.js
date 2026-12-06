// Depuracion de privacidad del colector: pasos 0 y 2 a 9 de la seccion 7 del contrato.
// Funciones puras, sin dependencias. El paso 1 (usuario y equipo actuales) solo lo aplica el cliente.

const BS = 0x5c; // "\"

function isAsciiLetter(c) {
  return (c >= 0x41 && c <= 0x5a) || (c >= 0x61 && c <= 0x7a);
}

function isDigit(c) {
  return c >= 0x30 && c <= 0x39;
}

function isAlnum(c) {
  return isAsciiLetter(c) || isDigit(c);
}

function isAlnumOrUnderscore(c) {
  return isAlnum(c) || c === 0x5f;
}

function isHexDigit(c) {
  return isDigit(c) || (c >= 0x41 && c <= 0x46) || (c >= 0x61 && c <= 0x66);
}

// Solo A-Z pasan a minuscula: conserva la longitud y no toca caracteres no ASCII.
function asciiLower(s) {
  return s.replace(/[A-Z]/g, (ch) => String.fromCharCode(ch.charCodeAt(0) + 32));
}

// Paso 0: nombre de archivo (module, dll, proc).
export function toFileName(s) {
  const i = Math.max(s.lastIndexOf('\\'), s.lastIndexOf('/'));
  return i < 0 ? s : s.slice(i + 1);
}

// Paso 2: UNC.
const UNC_TRAILING = '.,;:)]}';

function isUncStop(c) {
  // espacio en blanco (U+0000 a U+0020), comillas y barra vertical
  return c <= 0x20 || c === 0x22 || c === 0x27 || c === 0x7c;
}

export function scrubUnc(s) {
  const n = s.length;
  let out = '';
  let pos = 0;
  let i = 0;
  while (i < n - 2) {
    if (
      s.charCodeAt(i) === BS &&
      s.charCodeAt(i + 1) === BS &&
      (i === 0 || s.charCodeAt(i - 1) !== BS)
    ) {
      const first = s.charCodeAt(i + 2);
      if (first !== BS && first !== 0x3f && first !== 0x2e && !isUncStop(first)) {
        let j = i + 2;
        while (j < n && !isUncStop(s.charCodeAt(j))) j++;
        let e = j;
        while (e > i + 2 && UNC_TRAILING.includes(s[e - 1])) e--;
        if (e > i + 2) {
          out += s.slice(pos, i) + '<unc>';
          pos = e;
          i = e;
          continue;
        }
      }
    }
    i++;
  }
  return out + s.slice(pos);
}

// Paso 3: perfil de usuario (\Users\<nombre>\).
function isProfileStop(c) {
  return c < 0x20 || c === BS || c === 0x2f || c === 0x22 || c === 0x27 || c === 0x7c || c === 0x2a || c === 0x3f;
}

export function scrubProfile(s) {
  const low = asciiLower(s);
  const needle = '\\users\\';
  const n = s.length;
  let out = '';
  let pos = 0;
  let from = 0;
  for (;;) {
    const idx = low.indexOf(needle, from);
    if (idx < 0) break;
    const ns = idx + needle.length;
    let j = ns;
    while (j < n && !isProfileStop(s.charCodeAt(j))) j++;
    if (j > ns && j < n && s.charCodeAt(j) === BS) {
      out += s.slice(pos, ns) + '<user>';
      pos = j;
      // la barra final puede abrir otro \Users\: se reanuda ahi
      from = j;
    } else {
      from = idx + 1;
    }
  }
  return out + s.slice(pos);
}

// Paso 4: rutas con letra de unidad.
const KNOWN_FOLDERS = ['windows\\', 'programdata\\', 'program files\\', 'program files (x86)\\'];

function isPathStart(s, i) {
  if (!isAsciiLetter(s.charCodeAt(i))) return false;
  if (s.charCodeAt(i + 1) !== 0x3a || s.charCodeAt(i + 2) !== BS) return false;
  return i === 0 || !isAlnum(s.charCodeAt(i - 1));
}

function isPathStop(c) {
  return c <= 0x20 || c === 0x22 || c === 0x27 || c === 0x7c || c === 0x2a || c === 0x3f;
}

function knownPrefixLength(lowerRest) {
  for (const k of KNOWN_FOLDERS) {
    if (lowerRest.startsWith(k)) return k.length;
  }
  return 0;
}

// Devuelve el texto y los rangos [inicio, fin) (en el texto de salida) de las rutas conocidas,
// que el paso 5 no debe reinterpretar.
export function scrubDrivePaths(s) {
  const low = asciiLower(s);
  const n = s.length;
  let out = '';
  const protectedRanges = [];
  let i = 0;
  let pos = 0; // inicio del texto aun no volcado
  while (i < n) {
    if (!isPathStart(s, i)) {
      i++;
      continue;
    }
    const known = knownPrefixLength(low.slice(i + 3, i + 3 + 20));
    let k = i + 3 + known;
    while (k < n && !isPathStop(s.charCodeAt(k)) && !isPathStart(s, k)) k++;
    out += s.slice(pos, i);
    const path = s.slice(i, k);
    if (known > 0) {
      protectedRanges.push([out.length, out.length + path.length]);
      out += path;
    } else {
      out += path.slice(path.lastIndexOf('\\') + 1);
    }
    pos = k;
    i = k;
  }
  out += s.slice(pos);
  return { text: out, protectedRanges };
}

// Paso 5: DOMINIO\usuario.
function isOperandChar(c) {
  return isAlnum(c) || c === 0x2e || c === 0x5f || c === 0x24 || c === 0x2d;
}

function hasAlnum(s, from, to) {
  for (let i = from; i < to; i++) {
    if (isAlnum(s.charCodeAt(i))) return true;
  }
  return false;
}

function isMarkerAt(s, i) {
  return s.startsWith('<host>', i) || s.startsWith('<user>', i);
}

export function scrubAccounts(s, protectedRanges = []) {
  const n = s.length;
  const prot = new Uint8Array(n);
  for (const [a, b] of protectedRanges) prot.fill(1, a, b);
  let out = '';
  let pos = 0;
  for (let b = 0; b < n; b++) {
    if (s.charCodeAt(b) !== BS || prot[b]) continue;
    if (b > 0 && s.charCodeAt(b - 1) === BS) continue;
    if (b + 1 < n && s.charCodeAt(b + 1) === BS) continue;

    // operando izquierdo
    let ls;
    if (b >= 6 && isMarkerAt(s, b - 6)) {
      ls = b - 6;
    } else {
      let k = b;
      while (k > 0 && !prot[k - 1] && isOperandChar(s.charCodeAt(k - 1))) k--;
      if (k === b || !hasAlnum(s, k, b)) continue;
      ls = k;
    }
    if (ls < pos) continue;
    if (ls > 0 && s.charCodeAt(ls - 1) === BS) continue;

    // operando derecho
    let re;
    if (isMarkerAt(s, b + 1)) {
      re = b + 7;
    } else {
      let k = b + 1;
      while (k < n && !prot[k] && isOperandChar(s.charCodeAt(k))) k++;
      let e = k;
      while (e > b + 1 && s.charCodeAt(e - 1) === 0x2e) e--;
      if (e === b + 1 || !hasAlnum(s, b + 1, e)) continue;
      re = e;
    }
    if (re < n && s.charCodeAt(re) === BS) continue;

    out += s.slice(pos, ls) + '<account>';
    pos = re;
    b = re - 1;
  }
  return out + s.slice(pos);
}

// Paso 6: SID. Todos los grupos consecutivos, sin tope y sin retroceso: "S-1-5-21x" no es un SID.
const SID_RE = /(?<![A-Za-z0-9_])[Ss]-1-(?=(\d+(?:-\d+)*))\1(?![A-Za-z0-9_])/g;

export function scrubSid(s) {
  return s.replace(SID_RE, '<sid>');
}

// Paso 7: IPv6.
function isIpv4Quad(g) {
  const parts = g.split('.');
  return (
    parts.length === 4 &&
    parts.every((p) => /^\d{1,3}$/.test(p) && Number(p) <= 255)
  );
}

export function isIpv6(c) {
  if (!/[0-9A-Fa-f]/.test(c)) return false;
  const parts = c.split('::');
  if (parts.length > 2) return false;
  const hasDouble = parts.length === 2;
  const head = parts[0] === '' ? [] : parts[0].split(':');
  const tail = hasDouble && parts[1] !== '' ? parts[1].split(':') : [];
  const groups = hasDouble ? head.concat(tail) : head;
  let count = 0;
  for (let g = 0; g < groups.length; g++) {
    const grp = groups[g];
    const isLast = g === groups.length - 1 && (!hasDouble || tail.length > 0);
    if (isLast && grp.includes('.')) {
      if (!isIpv4Quad(grp)) return false;
      count += 2;
    } else {
      if (!/^[0-9A-Fa-f]{1,4}$/.test(grp)) return false;
      count += 1;
    }
  }
  return hasDouble ? count <= 7 : count === 8;
}

function isRunChar(c) {
  return isHexDigit(c) || c === 0x3a || c === 0x2e;
}

function isZoneChar(c) {
  return isAlnum(c) || c === 0x5f || c === 0x2d;
}

export function scrubIpv6(s) {
  const n = s.length;
  let out = '';
  let pos = 0;
  let i = 0;
  while (i < n) {
    if (!isRunChar(s.charCodeAt(i))) {
      i++;
      continue;
    }
    let j = i;
    while (j < n && isRunChar(s.charCodeAt(j))) j++;
    let a = i;
    let b = j;
    while (a < b && s.charCodeAt(a) === 0x2e) a++;
    while (b > a && s.charCodeAt(b - 1) === 0x2e) b--;
    const c = s.slice(a, b);
    const lead = c.startsWith(':') && !c.startsWith('::');
    const trail = c.endsWith(':') && !c.endsWith('::');
    const candidates = [[a, b]];
    if (lead) candidates.push([a + 1, b]);
    if (trail) candidates.push([a, b - 1]);
    if (lead && trail) candidates.push([a + 1, b - 1]);
    let hit = null;
    for (const [x, y] of candidates) {
      if (y > x && isIpv6(s.slice(x, y))) {
        hit = [x, y];
        break;
      }
    }
    let next = j;
    if (hit) {
      const [x, y] = hit;
      const before = x > 0 ? s.charCodeAt(x - 1) : 0;
      const after = y < n ? s.charCodeAt(y) : 0;
      if (!isAlnumOrUnderscore(before) && !isAlnumOrUnderscore(after)) {
        let end = y;
        if (after === 0x25) {
          let z = y + 1;
          while (z < n && isZoneChar(s.charCodeAt(z))) z++;
          if (z > y + 1) end = z;
        }
        out += s.slice(pos, x) + '<ip>';
        pos = end;
        next = Math.max(j, end);
      }
    }
    i = next;
  }
  return out + s.slice(pos);
}

// Paso 8: IPv4 (exactamente cuatro partes de 1 a 3 digitos, 0 a 255).
export function scrubIpv4(s) {
  return s.replace(/\d+(?:\.\d+)*/g, (m) => {
    const parts = m.split('.');
    return parts.length === 4 && parts.every((p) => p.length <= 3 && Number(p) <= 255) ? '<ip>' : m;
  });
}

// Paso 9: truncado por puntos de codigo Unicode.
export function truncateCodePoints(s, limit) {
  if (s.length <= limit) return s;
  const cps = Array.from(s);
  return cps.length <= limit ? s : cps.slice(0, limit).join('');
}

// Pasos comunes (0 si es nombre de archivo, luego 2 a 8). No trunca.
export function scrubCommon(text, { filename = false } = {}) {
  let s = filename ? toFileName(text) : text;
  s = scrubUnc(s);
  s = scrubProfile(s);
  const drive = scrubDrivePaths(s);
  s = scrubAccounts(drive.text, drive.protectedRanges);
  s = scrubSid(s);
  s = scrubIpv6(s);
  s = scrubIpv4(s);
  return s;
}

// Pasos 0 y 2 a 9.
export function scrubAndTruncate(text, limit, { filename = false } = {}) {
  return truncateCodePoints(scrubCommon(text, { filename }), limit);
}
