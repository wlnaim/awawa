# Contrato versión 1 del diagnóstico remoto de Awawa

Este documento es normativo. Lo implementan, de forma independiente, tres piezas que no comparten código:

- el crate Rust `awawa-diag` (productor: arma peticiones y rastros, depura, procesa pendientes),
- el Cloudflare Worker del colector (JavaScript: valida, depura otra vez y guarda),
- el recolector PowerShell 5.1 `scripts\Awawa-Diagnostico.ps1` (productor: arma sondas y sube rastros).

Las palabras DEBE, NO DEBE y PUEDE se usan en sentido normativo. Todo lo que no está aquí no existe en la versión 1: una clave, un tipo, un nombre o un valor que no figure en este contrato es inválido.

Los archivos de este directorio son datos que las pruebas de las tres piezas consumen (sección 14). Si una implementación y una muestra discrepan, el error está en la implementación; si dos muestras se contradicen, es un defecto del contrato y se corrige aquí primero.

## 1. Petición `POST /v1/events`

Una petición lleva uno o más eventos de una misma corrida (`run`).

```json
{"v":1,"key":"<clave pública de ingesta>","run":"<32 hex>","product":"installer","version":"0.1.0","events":[{"seq":0,"t_ms":0,"kind":"stage","name":"gui_init","data":{}}]}
```

### 1.1 Sobre

El sobre es un objeto con exactamente estas claves (en este orden canónico):

| Clave | Tipo | Regla |
|---|---|---|
| `v` | entero | Exactamente `1`. |
| `key` | texto | De 16 a 64 caracteres de `[A-Za-z0-9_-]`. Debe ser igual a la clave que el Worker tiene configurada. |
| `run` | texto | 32 caracteres hexadecimales en minúsculas (`[0-9a-f]{32}`). |
| `product` | texto | Uno de la lista cerrada de la sección 8 (distingue mayúsculas). |
| `version` | texto | De 1 a 32 caracteres de `[0-9A-Za-z.+_-]`. |
| `events` | arreglo | De 1 a 64 eventos. Vacío o con más de 64 es inválido. |

Cualquier clave adicional, o la falta de una, hace inválido el sobre. El Worker NO exige un orden de claves en la entrada (solo el cliente lo emite en el orden canónico).

### 1.2 Límites del cuerpo

- Tamaño máximo del cuerpo: 16 KB = **16384 bytes** (UTF-8, tal como llega, sin descomprimir). Un cuerpo de 16384 bytes se acepta; uno de 16385 se rechaza.
- El cuerpo DEBE ser UTF-8 válido y un único valor JSON sin texto posterior (se tolera espacio en blanco JSON al principio y al final).
- El cliente emite el cuerpo sin salto de línea final. El Worker acepta que lo traiga.
- El cliente envía `Content-Type: application/json`; el Worker no lo exige.

### 1.3 Respuestas

La respuesta nunca lleva datos; el cliente la descarta sin leerla.

| Código | Cuándo | Cuerpo |
|---|---|---|
| **204** | El sobre es válido. Se guardaron los eventos válidos y se descartaron los inválidos. Incluye el caso de que ningún evento fuera válido o de que todos fueran duplicados. | vacío |
| **400** | Sobre inválido: cuerpo mayor de 16384 bytes, no UTF-8, no JSON, raíz que no es un objeto, o cualquier regla de la sección 1.1 incumplida. No se guarda nada. | vacío |
| 404 | La ruta no es `/v1/events`. | vacío |
| 405 | El método no es `POST`. | vacío |
| 429 | Límite de tasa por IP superado. | vacío |
| 503 | Tope diario global de eventos agotado. | vacío |

Las respuestas 404, 405, 429 y 503 no tienen muestras (dependen del entorno); su contabilidad (cómo se cuenta el tope diario) pertenece al diseño del Worker, no a este contrato.

Orden de comprobaciones del Worker (solo importa cuando falla más de una cosa): ruta y método, límite de tasa, tamaño, UTF-8, JSON, sobre, tope diario, eventos.

### 1.4 Evento

Un evento es un objeto con exactamente estas claves (orden canónico): `seq`, `t_ms`, `kind`, `name`, `data`.

| Clave | Tipo | Regla |
|---|---|---|
| `seq` | entero `u32` | Posición del evento en la corrida. Empieza en 0 y crece en 1 en el orden en que se escribe; PUEDE haber huecos. Debe ser único dentro de la corrida. |
| `t_ms` | entero `uint` | Milisegundos transcurridos desde el inicio de la corrida (reloj monótono; en el script, desde que arrancó). No es hora de pared: la hora de pared está en `utc` del evento `start` y de la sonda `os`. |
| `kind` | texto | Uno de la lista cerrada de la sección 8. |
| `name` | texto | Uno de los nombres de la tabla de la sección 3 para ese `kind` (distingue mayúsculas). |
| `data` | objeto | Exactamente las claves de la fila de la tabla (sección 3). |

### 1.5 Un evento inválido se descarta solo

Un evento es inválido si incumple cualquier regla de las secciones 1.4 o 3: no es un objeto; le falta una clave o le sobra una; una clave de `data` está fuera de la tabla o falta una obligatoria; un valor tiene un tipo, rango o formato incorrecto; el par `kind`/`name` no está en la tabla. Se descarta solo ese evento y el resto del lote se guarda (respuesta 204). El índice `samples\index.json` dice, por muestra, qué posiciones se descartan.

Un texto que sobrepasa su límite NO es inválido: se trunca (sección 7.9). Un `seq` repetido dentro de la misma corrida (en la misma petición o en otra) no es un error: se guarda el primero y se ignora el resto (clave primaria `(run, seq)` con `INSERT OR IGNORE`).

## 2. Tipos de dato

| Tipo | Definición |
|---|---|
| `uint` | Entero sin signo de 0 a 9007199254740991 (2^53 - 1), en decimal. Es el máximo que JavaScript representa sin perder precisión. |
| `u32` | Entero sin signo de 0 a 4294967295. Los códigos de Windows (`0xC06D007E`), los HRESULT (`0x887A0004`) y los códigos de salida se envían SIEMPRE como entero decimal sin signo (`3228369022`, `2289696772`); el recolector convierte a 32 bits sin signo antes de enviar. |
| `bool` | `true` o `false`. |
| `null` | Solo donde se indica (`zone_id`). Ningún otro valor puede ser nulo. |
| `text(N)` | Cadena JSON de hasta N puntos de código Unicode. Puede estar vacía. Se depura (sección 7) y se trunca a N. |
| `name(N)` | Como `text(N)`, pero antes de depurar se reduce al nombre de archivo (sección 7.2, paso 0). Nunca es una ruta. |
| `ascii(N)` | Como `text(N)`, pero solo admite los caracteres U+0020 a U+007E; con cualquier otro el evento es inválido. |
| `hex64` / `hex32` | 64 / 32 caracteres `[0-9a-f]` (minúsculas). |
| `enum` | Uno de los valores listados, distingue mayúsculas. |
| `utc` | Cadena de **20 caracteres** exactos `AAAA-MM-DDTHH:MM:SSZ` (ISO 8601 en UTC, con segundos, sin fracciones ni desfase): `^\d{4}-(0[1-9]\|1[0-2])-(0[1-9]\|[12]\d\|3[01])T([01]\d\|2[0-3]):[0-5]\d:[0-5]\dZ$`. No se valida el calendario (31 de febrero pasa). |
| `dll` (nombre) | Nombre de DLL: `^[a-z0-9][a-z0-9_.-]*\.dll$`, en minúsculas, de hasta 32 caracteres. |

Un número que no sea un entero escrito en decimal sin parte fraccionaria ni exponente, o que se salga del rango de su tipo, hace inválido el valor. Como `JSON.parse` no distingue `1.0` de `1`, las muestras no usan esa forma; basta con rechazar lo que no sea un entero seguro de JavaScript (`Number.isSafeInteger`) dentro del rango.

**Sustitutos UTF-16 sueltos en la entrada del Worker.** Un escape `\ud800` a `\udfff` sin su pareja dentro de un texto NO invalida el evento ni se sustituye: el Worker lo trata como un punto de código más (cuenta 1 al truncar, ninguna regla de depuración lo reconoce) y lo conserva; al guardarse dentro de `data` queda escapado como `\udXXX`. El cliente nunca lo emite (sección 4, punto 4). La muestra es `samples\worker-only\lone-surrogate.json` (solo la lee el Worker: el crate y el script no pueden representar ese texto).

Los tipos con formato cerrado (`hex`, `enum`, `utc`, `dll`, enteros, booleanos) NO se depuran: se validan o el evento se descarta. Se depuran y truncan solo `text`, `name` y `ascii`.

## 3. Tabla de `kind`, `name` y `data`

El orden de las filas de cada tabla es el **orden canónico de las claves** en el JSON que produce el cliente. Obligatoria = la clave DEBE estar; las opcionales PUEDEN omitirse y, si están, van en su lugar.

### 3.1 `start` / `start`

Lo emite todo binario de Awawa al iniciar la corrida. La versión de Windows se lee con `RtlGetVersion`.

| Clave | Tipo | Oblig. | Nota |
|---|---|---|---|
| `os_major` | `u32` | sí | |
| `os_minor` | `u32` | sí | |
| `os_build` | `u32` | sí | |
| `os_product_type` | `enum` `workstation`, `server`, `domain_controller` | sí | |
| `os_installation_type` | `text(32)` | sí | Por ejemplo `Client`, `Server`, `Server Core`; vacío si no se pudo leer. |
| `os_edition` | `text(48)` | sí | Vacío si no se pudo leer. |
| `arch` | `enum` `x64`, `arm64`, `x86` | sí | |
| `elevated` | `bool` | sí | |
| `rdp` | `bool` | sí | Sesión de Escritorio remoto. |
| `utc` | `utc` | sí | Hora de pared UTC del inicio de la corrida (observación 11). |
| `zone_id` | `u32` o `null` | sí | `ZoneId` de la marca de descarga; `null` si no hay marca. |
| `exe_size` | `uint` | sí | Tamaño en bytes del ejecutable. |
| `missing_dlls` | arreglo de `dll`, hasta 17 | sí | DLL de la lista diferida (`delay-load-dlls.txt`) que faltan en System32. `[]` si no falta ninguna (observación 1). |

### 3.2 `stage` (`data` vacío)

`name` en la lista cerrada de etapas (sección 8). `data` es `{}`.

### 3.3 `probe`

| `name` | Clave | Tipo | Oblig. | Nota |
|---|---|---|---|---|
| `dxgi_adapters` | `adapters` | arreglo de hasta 8 objetos | sí | Cada objeto, en este orden: `desc` `text(128)`, `vendor` `u32`, `device` `u32`, `vram_mb` `u32`, `software` `bool` (todas obligatorias, sin claves extra). |
| | `hr` | `u32` | no | Opcional, sin validación cruzada con `adapters`: el cliente lo emite solo si la sonda falló (y entonces `adapters` es `[]`), pero el validador acepta `adapters` vacío sin `hr` y `adapters` con elementos junto a `hr`. |
| `exe_hash` | `sha256` | `hex64` | sí | |
| `os` | `os_major`, `os_minor`, `os_build`, `os_product_type`, `os_installation_type`, `os_edition`, `arch`, `elevated`, `rdp` | como en 3.1 | sí | Las mismas claves y el mismo orden que en `start`. |
| | `utc` | `utc` | sí | Hora UTC en que se tomó la sonda. Va después de `rdp`. |
| | `missing_dlls` | arreglo de `dll`, hasta 17 | sí | Última clave. Misma forma que en `start`. |
| `signature` | `status` | `text(32)` | sí | |
| | `sha256` | `hex64` | sí | |
| | `zone_id` | `u32` o `null` | sí | |
| `sac_state` | `state` | `u32` | sí | Si Smart App Control no está disponible (la clave de registro no existe), la sonda se **omite**: no se emite ningún evento `sac_state`. |
| `launch` | `attempted` | `bool` | sí | |
| | `exit_code` | `u32` | sí | `0` si `attempted` es `false`, si el proceso no se pudo crear o si la espera se agotó. |
| | `win32_error` | `u32` | sí | `0` si `attempted` es `false` o si el proceso se ejecutó y terminó. Si el proceso no se pudo crear: `attempted` = `true`, `exit_code` = `0` y `win32_error` = el código de error de Windows de la creación. Si la espera se agotó: `exit_code` = `0` y `win32_error` = `258`. |
| `video` | `controllers` | arreglo de hasta 8 objetos | sí | Cada objeto, en este orden: `desc` `text(128)`, `driver_version` `text(32)` (ambas obligatorias). |
| `event` | `provider` | `text(64)` | sí | |
| | `event_id` | `u32` | sí | |
| | `level` | `u32` | sí | |
| | `age_min` | `u32` | sí | |
| | `codes` | arreglo de hasta 4 `u32` | sí | |
| | `module` | `name(64)` | sí | `""` si el evento no trae módulo. |
| | `offset` | `uint` | sí | `0` si el evento no trae desplazamiento. |
| `pending_runs` | `runs` | arreglo de hasta 8 `hex32` | sí | Identificadores de corrida que el script subió en esa ejecución. |

Las sondas `os`, `signature`, `sac_state`, `launch`, `video`, `event` y `pending_runs` son del script; `dxgi_adapters` y `exe_hash` son del crate. El contrato no impide que `probe` de cualquiera de ellas llegue con cualquier `product` (no hay validación cruzada entre `product` y `name`).

### 3.4 `fatal`

`name` es una etapa de la lista cerrada (la etapa en que ocurrió el fallo) o `plan_run`. Si el fallo ocurre antes de haber emitido ninguna etapa, el cliente usa `cli_parsed`.

| Clave | Tipo | Oblig. | Nota |
|---|---|---|---|
| `error` | `text(512)` | sí | |
| `location` | `text(128)` | sí | `archivo:línea` de un pánico; `""` si no aplica. |
| `thread_main` | `bool` | sí | |
| `action` | `enum` (sección 8.4) | solo si `name` = `plan_run` | Nombre de la variante de `plan::Action` que falló. Con cualquier otro `name` la clave NO puede estar. |
| `step` | `u32` | solo si `name` = `plan_run` | Índice base 0 de la acción dentro del plan. |
| `label` | `ascii(64)` | no | Solo con `name` = `plan_run` **y** `action` = `Run`: la etiqueta fija de la acción `Run` (observación 13). Con otra acción es inválido. |

### 3.5 `crash` / `crash`

| Clave | Tipo | Oblig. | Nota |
|---|---|---|---|
| `code` | `u32` | sí | Código de excepción (por ejemplo `3221225477` = `0xC0000005`). |
| `offset` | `uint` | sí | Desplazamiento dentro del módulo. Si la dirección no está en la tabla de módulos: `module` = `unknown` y `offset` = la dirección cruda (en modo usuario cabe en 2^53 - 1). |
| `module` | `name(64)` | sí | |
| `dll` | `name(64)` | no | Opcional. El cliente la emite solo para fallos de carga diferida (`0xC06D007E` = 3228369022, `0xC06D007F` = 3228369023). |
| `proc` | `name(64)` | no | Opcional e independiente de `dll`: la validación NO exige `dll` para aceptar `proc` (ni al revés). El cliente los emite juntos solo en fallos de carga diferida; `""` si la importación fue por ordinal o el módulo no existe. |

### 3.6 `end` / `end` (`data` vacío)

`data` es `{}`. Es la marca de fin normal de la corrida.

## 4. Codificación canónica (lo que produce el cliente)

El JSON que producen el crate Rust y el script PowerShell es **byte a byte idéntico** a las muestras `samples\requests\valid\*.json` y a las líneas de `samples\trails\*.jsonl`. Reglas:

1. **Compacto**: ningún espacio, tabulador ni salto de línea fuera de los textos. Separadores `,` y `:` sin espacios.
2. **Orden de claves fijo por objeto**:
   - sobre: `v`, `key`, `run`, `product`, `version`, `events`;
   - evento: `seq`, `t_ms`, `kind`, `name`, `data`;
   - `data`: el de las tablas de la sección 3 (de arriba abajo);
   - cabecera del rastro: `fmt`, `run`, `product`, `version`, `mode`;
   - objetos de `adapters` y `controllers`: el de la tabla 3.3.
3. **Codificación**: UTF-8 sin marca de orden de bytes (BOM).
4. **Escape de textos**. Se escapa exactamente esto, y nada más:
   - `"` se escribe `\"` y `\` se escribe `\\`;
   - U+0008 `\b`, U+0009 `\t`, U+000A `\n`, U+000C `\f`, U+000D `\r`;
   - cualquier otro carácter de control U+0000 a U+001F se escribe `\u00XX` con **cuatro dígitos hexadecimales en minúsculas** (por ejemplo `\u0001`, `\u001f`).
   - NO se escapan `/`, `<`, `>`, `&`, `'`, U+007F, U+2028, U+2029 ni ningún carácter no ASCII: van tal cual en UTF-8. Un texto con un sustituto UTF-16 suelto (inválido) se sustituye antes por U+FFFD.
5. **Enteros**: decimal, sin signo, sin ceros a la izquierda, sin `+`, sin parte fraccionaria ni exponente. Máximo 9007199254740991.
6. **Nulos**: solo `zone_id`, escrito `null`.
7. **Booleanos**: `true` / `false`.
8. **Truncado**: los textos se cortan a su límite contando **puntos de código Unicode** (no bytes ni unidades UTF-16). Un par sustituto o un carácter multibyte nunca se parte: o cabe entero o se omite. Los signos combinantes cuentan como puntos de código aparte. No se agrega puntos suspensivos. Ver `truncate-vectors.json`.
9. Para datos válidos esta codificación coincide con `JSON.stringify(valor)` de JavaScript sin argumentos adicionales, con las claves insertadas en el orden indicado.
10. **Advertencia para el script**: `ConvertTo-Json` de PowerShell 5.1 escapa `<`, `>`, `&` y `'` como `\u003c`, etc., y los marcadores de la sección 7 llevan `<` y `>`. El script no puede usarlo si quiere reproducir las muestras byte a byte: debe serializar con su propio escritor.

## 5. Rastro en disco

- Nombre: `Awawa-Diag-<run>.jsonl`, con `<run>` = los 32 hexadecimales de la corrida.
- Tamaño máximo: **65536 bytes** (64 KB). El escritor no escribe una línea que haría pasar de ese tamaño (ni la escribe a medias). Un archivo mayor se descarta sin analizarlo.
- Texto UTF-8; un objeto JSON canónico por línea; cada línea termina en `\n` (nunca `\r\n` al escribir).
- **Primera línea, cabecera**: objeto con exactamente `fmt`, `run`, `product`, `version`, `mode` (en ese orden canónico).

  | Clave | Regla |
  |---|---|
  | `fmt` | entero `1` |
  | `run` | `hex32`; DEBE coincidir con el del nombre de archivo |
  | `product` | lista cerrada de la sección 8 |
  | `version` | como en el sobre (1.1) |
  | `mode` | `full` (envía cada etapa conforme ocurre) o `failure_only` (escribe el rastro local y solo envía si hay `fatal` o `crash`) |

- **Líneas siguientes**: un evento por línea, con la misma forma que en la petición (sección 1.4 y tabla 3). El registro `crash` es una línea más.
- **Última línea incompleta**: lo que haya tras el último `\n` se ignora, aunque sea un JSON válido. Si el archivo no tiene ningún `\n`, no hay cabecera y el rastro es inválido.
- La marca de fin es el evento `end`.

### 5.1 Qué hace el procesador de pendientes con un rastro

Se aplica a un rastro cuyo escritor ya no existe, después de las comprobaciones de apertura de la sección 4.3 del plan (reanálisis, enlaces, dueño; no son parte de este contrato).

1. Tamaño mayor de 65536 bytes: **inválido**.
2. Cabecera o cualquier línea de evento completa que incumpla el contrato (JSON mal formado, línea vacía, clave de más o de menos, valor fuera de rango, `kind`/`name` fuera de la tabla, cabecera con `run` distinto del nombre de archivo): el rastro es **inválido** y se descarta completo (no se sube nada). No se intenta rescatar los eventos buenos: un rastro ajeno o dañado no se acepta a medias.
3. Rastro válido sin eventos (solo cabecera): no hay nada que subir; se descarta.
4. Rastro válido, según el `mode` de la **cabecera**:

   | `mode` | Con `fatal` o `crash` | Sin `fatal` ni `crash`, con `end` | Sin `fatal` ni `crash`, sin `end` |
   |---|---|---|---|
   | `full` | **subir** | descartar (terminó bien) | **subir** (la corrida murió) |
   | `failure_only` | **subir** | descartar | descartar |

5. **Subir** significa enviar todos los eventos del rastro, en el orden del archivo (incluido `end` si está), en las peticiones de la sección 5.2. **Descartar** significa borrar sin enviar. Cuándo se borra tras subir, y los topes de antigüedad y cantidad de pendientes (observación 4), los fija la sección 4.3 del plan y el paso 1a; el contrato solo fija qué se sube.

### 5.2 De un rastro a peticiones

- Se arma un sobre por lote con `v`, `key` (la configurada), `run`, `product` y `version` de la **cabecera**.
- Los eventos se reparten en orden en lotes **voraces**: se agrega el evento siguiente al lote actual mientras el lote tenga como máximo 64 eventos y el cuerpo serializado (canónico, sección 4) no pase de 16384 bytes; si el siguiente evento no cabe, se cierra el lote y empieza otro con ese evento. Un evento que por sí solo no cabe en una petición se omite (con los límites de la sección 3 no puede ocurrir).
- Cada lote es una petición independiente; el servidor ignora duplicados, de modo que reintentar es seguro.
- `samples\index.json` indica, por rastro, las peticiones resultantes (`samples\trails\expected-requests\`), que se comparan byte a byte.

## 6. Código de diagnóstico

Son los **primeros 8 caracteres del `run`** (hexadecimal en minúsculas), sin separadores ni prefijo. No hay identificador persistente del equipo. El usuario lo dicta tal cual; en D1 se encuentra con `run LIKE '<código>%'`.

## 7. Depuración (privacidad)

### 7.1 Qué se depura

Solo los campos `text(N)`, `name(N)` y `ascii(N)`: `fatal.error`, `fatal.location`, `fatal.label`, `os_installation_type`, `os_edition`, `desc` (de `adapters` y `controllers`), `driver_version`, `provider`, `status`, `module` (de `crash` y `event`), `dll`, `proc`. El cliente depura antes de enviar y el Worker repite las reglas comunes antes de guardar. De la línea de comandos solo se registran nombres de opciones, nunca valores (eso lo hace el cliente al decidir qué texto emite; no hay regla textual que lo verifique). El recolector externo envía campos estructurados de cada evento de Windows, nunca el mensaje renderizado, y de la marca de descarga solo `ZoneId`.

### 7.2 Orden de aplicación

Cada paso recibe la salida del anterior. Todas las comparaciones de letras son ASCII sin distinguir mayúsculas (`A-Z` y `a-z` son iguales; un carácter no ASCII solo es igual a sí mismo). "Espacio en blanco" = cualquier carácter U+0000 a U+0020. "Alfanumérico" = `[A-Za-z0-9]` ASCII. Los textos se tratan como secuencias de puntos de código Unicode. Las reglas operan sobre el texto ya decodificado (con un solo `\` por barra invertida, no sobre su forma escapada en JSON).

| Paso | Regla | Quién |
|---|---|---|
| 0 | **Nombre de archivo** (solo `module`, `dll`, `proc`): queda solo lo que sigue a la última `\` o `/`; sin ninguna, el texto entero; si el texto termina en una barra, queda `""`. | cliente y Worker |
| 1 | **Usuario y equipo actuales** | solo cliente |
| 2 | **UNC** | cliente y Worker |
| 3 | **Perfil `\Users\<nombre>\`** | cliente y Worker |
| 4 | **Rutas con letra de unidad** | cliente y Worker |
| 5 | **`DOMINIO\usuario`** | cliente y Worker |
| 6 | **SID** | cliente y Worker |
| 7 | **IPv6** | cliente y Worker |
| 8 | **IPv4** | cliente y Worker |
| 9 | **Truncado** al límite del campo (sección 4, punto 8) | cliente y Worker |

El Worker aplica los pasos 0, 2 a 9. Las reglas de cliente (paso 1) no pueden aplicarse en el Worker, que no conoce el usuario ni el equipo. Las salidas de los pasos 2 a 8 son puntos fijos: aplicar otra vez esos pasos a un texto ya depurado no lo cambia (los marcadores no coinciden con ningún patrón). Una excepción deliberada: el truncado puede dejar un fragmento que antes no era un patrón y ahora sí (por ejemplo `1.2.3.4567` cortado a `1.2.3.45`); entonces el Worker produce un texto más depurado que el del cliente, nunca menos. Las muestras no contienen ese caso.

### 7.3 Marcadores (texto literal, ASCII)

| Marcador | Reemplaza a |
|---|---|
| `<user>` | nombre de usuario (actual o de un perfil ajeno) |
| `<host>` | nombre del equipo actual |
| `<unc>` | una ruta UNC completa |
| `<account>` | una cuenta `DOMINIO\usuario` |
| `<sid>` | un SID |
| `<ip>` | una dirección IPv4 o IPv6 |

### 7.4 Paso 1: usuario y equipo actuales (solo cliente)

`env_user` = valor de la variable de entorno `USERNAME`; `env_host` = valor de `COMPUTERNAME`. Un valor vacío o ausente desactiva su regla. Se reemplaza **de forma literal dondequiera que aparezca, incluso dentro de otra palabra** (`malice` con usuario `alice` da `m<user>`). El recorrido es de izquierda a derecha en una sola pasada sobre el texto original: en cada posición se prueban `env_host` y `env_user`; si coinciden los dos, gana el más largo, y si empatan, `<host>`. Al coincidir se emite el marcador y se salta la coincidencia; el texto que ya es un marcador no se vuelve a examinar (con usuario `host` y equipo `pc1`, `pc1 host` da `<host> <user>`). Un usuario o equipo de pocos caracteres reemplaza todas sus apariciones; es el costo de no filtrar nada.

**Excepción `SYSTEM`.** El servicio corre como SYSTEM y ahí `USERNAME` vale `SYSTEM`, que no es un dato personal y, aplicado de forma literal, convertiría `System32` en `<user>32`. Si `env_user` es `SYSTEM` (ASCII sin distinguir mayúsculas: `system`, `System`, `SYSTEM`) la regla de usuario del paso 1 se desactiva, igual que con un valor vacío. Solo es una igualdad exacta con todo el valor: `systemx` no la activa. La regla de equipo no cambia. Lo aplican las dos implementaciones de cliente (el crate Rust y el script), incluida la variante del filtro de excepciones.

### 7.5 Paso 2: UNC

Una ruta UNC empieza en `\\` (que no esté precedido por otra `\`), seguida de un primer carácter que no sea `\`, `?`, `.`, espacio en blanco, `"`, `'` ni `|` (así `\\?\` y `\\.\pipe\` no son UNC). Termina en el primer espacio en blanco, `"`, `'` o `|` (o al final del texto); luego se le quitan del final los caracteres `.`, `,`, `;`, `:`, `)`, `]`, `}` que haya (quedan en el texto) y todo lo anterior, desde `\\`, se reemplaza por `<unc>`. Si tras quitarlos no queda nada tras `\\`, no es UNC. Un espacio dentro de la ruta la corta (`\\srv\Mis Docs\a.txt` solo reemplaza hasta `Mis`).

### 7.6 Paso 3: perfil de usuario

Cada aparición de `\Users\` (sin distinguir mayúsculas) seguida de un nombre de perfil y de otra `\` reemplaza el nombre por `<user>`, conservando `\Users\` como estaba escrito. El nombre es la secuencia más larga, de al menos un carácter, que no contiene `\`, `/`, `"`, `'`, `|`, `*`, `?` ni caracteres de control; "control" es exactamente U+0000 a U+001F (el espacio y U+007F no lo son: `John Smith Jr` y un DEL dentro del nombre se admiten, un tabulador lo corta). Sin `\` final no hay coincidencia (`\Users\bob` queda igual). Sirve para cualquier perfil, no solo el actual.

Tras una coincidencia el examen se reanuda **en la `\` final** (no se consume), de modo que un `\Users\` pegado o repetido también se reemplaza: `\Users\a\Users\b\x` da `\Users\<user>\Users\<user>\x`. Sin coincidencia, el examen sigue en el carácter siguiente al `\` inicial. El texto reemplazado no se vuelve a examinar.

### 7.7 Paso 4: rutas con letra de unidad (observación 8)

- **Qué cuenta como ruta**: una letra ASCII, `:` y `\` (`C:\`), donde la letra no va precedida por una letra ni un dígito ASCII. Solo se reconoce la barra invertida; `C:/x` no es una ruta para estas reglas.
- **Extensión de la ruta**: desde la letra hasta el último carácter que precede al primer espacio en blanco, `"`, `'`, `|`, `*` o `?`, o a otra ruta que empiece más adelante (con la misma definición de inicio). Excepción: un prefijo conocido puede contener espacios (siguiente punto).
- **Carpetas conocidas** (sin distinguir mayúsculas, con cualquier letra de unidad): si justo después de `X:\` viene `Windows\`, `ProgramData\`, `Program Files\` o `Program Files (x86)\`, la ruta se **conserva sin cambios** (el prefijo, con sus espacios, forma parte de la ruta y esta se extiende hasta el siguiente espacio en blanco). Solo cuenta la carpeta que cuelga de la raíz: `C:\Users\bob\Windows\a.dll` no es conocida.
- **Cualquier otra ruta** se reemplaza por **solo el nombre de archivo**: lo que sigue a la última `\` de la ruta (puede ser vacío, como en `C:\`). Ejemplo: `C:\Users\bob\Downloads\Awawa-Setup.exe` pasa a `Awawa-Setup.exe`.
- Las rutas conocidas quedan protegidas de la regla del paso 5 (no se reinterpretan como `DOMINIO\usuario`). La parte que sigue a una ruta conocida tras un espacio no está protegida (`C:\Program Files\Foo Bar\x.dll` conserva `C:\Program Files\Foo` y el resto se trata como texto suelto; el vector `path_known_folder_space_in_subdir_collateral` lo documenta).

### 7.8 Pasos 5 a 8

**Paso 5, `DOMINIO\usuario`.** Se busca cada `\` que no tenga otra `\` inmediatamente antes ni después. Operando izquierdo: el marcador `<host>` o `<user>` pegado a la barra, o la secuencia más larga de caracteres de `[A-Za-z0-9._$-]` que termina en la barra; debe ser no vacía y contener un alfanumérico. Operando derecho: un marcador `<host>` o `<user>` justo después, o la secuencia más larga de `[A-Za-z0-9._$-]` (sin los `.` finales), no vacía y con un alfanumérico. Hay coincidencia si el carácter antes del operando izquierdo no es `\` y el siguiente al derecho no es `\` (así `crates\awawa-diag\src\lib.rs` queda igual pero `src\lib.rs` se reemplaza: es un efecto colateral aceptado). Se reemplaza todo el conjunto por `<account>`. Cubre también `NT AUTHORITY\SYSTEM` (da `NT <account>`) y las cuentas de equipo (`CORP\SRV01$`). No se aplica dentro de rutas conocidas protegidas (7.7).

**Paso 6, SID.** `S-1-` (la `S` puede ser minúscula) seguida de uno o más grupos de dígitos separados por un solo `-` (cada `-` debe ir entre dos dígitos), que no vaya precedida por un alfanumérico ni `_`. **Sin tope de grupos y sin retroceso**: se toman todos los grupos consecutivos, y si tras el último sigue un alfanumérico o `_` no hay SID (no se acepta un prefijo más corto). Se reemplaza por `<sid>`. Incluye los SID conocidos (`S-1-5-18`). Un `-` final que no va seguido de un dígito queda en el texto (`S-1-5-18-` da `<sid>-`).

**Paso 7, IPv6.** Se recorre el texto buscando **tramos** (secuencias máximas) de caracteres de `[0-9A-Fa-f:.]`. A cada tramo se le quitan los `.` del principio y del final y se prueba, en este orden, la cadena resultante, la misma sin un `:` inicial solitario (uno que no forma `::`), la misma sin un `:` final solitario, y sin ambos; se usa la primera que sea una dirección IPv6 válida. Una cadena es una dirección IPv6 válida si contiene al menos un dígito hexadecimal y cumple la sintaxis estándar: grupos de 1 a 4 hexadecimales separados por `:`; o bien exactamente 8 grupos, o bien un único `::` que representa uno o más grupos de ceros (como máximo 7 grupos explícitos); un sufijo con puntos (`::ffff:192.0.2.1`) es una dirección IPv4 válida de la sección siguiente y cuenta como 2 grupos. Para reemplazar, además, el carácter anterior a la dirección no puede ser un alfanumérico ni `_`, ni el siguiente (tras la dirección, sin contar la zona). Si inmediatamente después sigue `%` y uno o más caracteres de `[A-Za-z0-9_-]`, la zona entra en el reemplazo. Se reemplaza por `<ip>`. Lo que no cumple queda igual (`12:34:56`, `std::io::Error`, `Foo::bar`, `a :: b`, `2001:db8:::1`, `1:2:3:4:5:6:7:8:9`). Cualquier texto que cumpla la sintaxis se reemplaza aunque no sea una dirección real (`cafe::beef` da `<ip>`): es una ambigüedad aceptada.

**Paso 8, IPv4.** Se recorre el texto buscando **series** máximas de la forma dígitos(`.`dígitos)*, donde cada `.` va entre dos dígitos. Una serie se reemplaza por `<ip>` si y solo si tiene **exactamente cuatro partes**, cada una de 1 a 3 dígitos con valor 0 a 255 (se admiten ceros a la izquierda; `255.255.255.255` y `0.0.0.0` se reemplazan, y una sola parte `256` deja la serie intacta). **Criterio frente a números de versión**: `10.0.26100.1` (tercera parte 26100), `31.0.101.5333` y `10.0.19045.1` NO se reemplazan, porque una parte de más de tres dígitos o mayor de 255 no puede ser un octeto; `1.2.3.4.5` (cinco partes) y `10.0.26100` (tres) tampoco. Un número de versión con exactamente cuatro partes y todas ≤ 255 (`1.2.3.4`) no se puede distinguir de una IPv4: **se reemplaza**.

### 7.9 Truncado

Después de depurar, el texto se corta a su límite de la tabla de la sección 3 (puntos de código). Es el último paso; un texto cuyo recorte ya cabía no cambia.

### 7.10 Vectores

`scrub-vectors.json` es una lista de objetos `{ "name", "input", "expected", "scope" }`:

- `scope` = `client`: se ejecuta el proceso completo (pasos 0 a 8) con el usuario y el equipo del propio vector (`env_user`, `env_host`), que la prueba DEBE inyectar en lugar de leer las variables de entorno. Un `env_user` o `env_host` vacío desactiva esa regla.
- `scope` = `all`: se ejecutan los pasos comunes (los mismos que repite el Worker). Además el cliente, con `env_user` = `alice` y `env_host` = `DESKTOP-EXAMPLE`, DEBE dar el mismo resultado (ningún vector `all` contiene esos textos).
- `field` (opcional): `filename` indica que se aplica también el paso 0, como en `module`, `dll` y `proc`. Si falta, el campo es de texto libre.
- Los vectores no incluyen truncado; ese paso se prueba con `truncate-vectors.json`: lista de `{ "name", "input", "limit", "expected" }`.
- Dentro del JSON de los vectores cada `\` aparece escrita `\\`.
- `expected` de los vectores `all` es un punto fijo: aplicarle otra vez los pasos comunes no lo cambia (salvo `filename_field_trailing_separator_gives_empty`, de texto vacío).

## 8. Listas cerradas

### 8.1 `product`

`installer`, `host`, `operator`, `session-agent`, `service`, `script`

### 8.2 `kind`

`start`, `stage`, `probe`, `fatal`, `crash`, `end`

### 8.3 Nombres

- `stage`: `cli_parsed`, `probe_dxgi`, `gui_init`, `ui_ready`, `plan_start`, `plan_done`, `service_run`
- `probe`: `dxgi_adapters`, `exe_hash`, `os`, `signature`, `sac_state`, `launch`, `video`, `event`, `pending_runs`
- `fatal`: los siete nombres de `stage` más `plan_run`
- `start`: `start`; `crash`: `crash`; `end`: `end`

### 8.4 `action` (variantes de `plan::Action`)

Tomadas del enum `Action` de `rust-workspace\crates\awawa-installer\src\plan.rs` (18):

`Run`, `CreateInstallDir`, `Extract`, `ValidateProgramFiles`, `CreateRelayDataDir`, `CreateDir`, `WriteFile`, `RemoveFile`, `RemoveDir`, `RemoveDirIfEmpty`, `WaitForFile`, `CreateShortcut`, `RemoveService`, `StartService`, `RestartService`, `ConfigurePassword`, `ReadServiceIdentity`, `WriteConnectionFile`

Solo `Run` tiene etiqueta fija (`label`); las etiquetas actuales son textos ASCII cortos de hasta 61 caracteres, como `Registrar tarea del relay (inicio del sistema, LOCAL SERVICE)`.

## 9. `endpoint.txt`

Archivo público `diag-collector\endpoint.txt` que lee `package.ps1` (el crate lee las variables `AWAWA_DIAG_ENDPOINT` y `AWAWA_DIAG_KEY` que `package.ps1` fija a partir de él).

- Texto **ASCII**: solo bytes 0x09, 0x0A, 0x0D y 0x20 a 0x7E. Cualquier otro byte, aun en un comentario, desactiva el diagnóstico.
- Líneas separadas por `\n` o `\r\n`. A cada línea se le quitan los espacios y tabuladores de los extremos. Se ignoran las líneas vacías y las que empiezan por `#`.
- Cualquier otra línea DEBE ser `clave=valor` con clave en `[a-z_]+`, sin espacios alrededor del `=`; si no, el archivo es inválido. Las claves desconocidas se ignoran.
- `endpoint`: URL `https` completa del `POST`: `https://` + nombre de host (`[A-Za-z0-9]` en los extremos, `[A-Za-z0-9.-]` en medio) + `:puerto` opcional (1 a 5 dígitos) + cero o más segmentos `/[A-Za-z0-9._~-]+` + `/v1/events`. Máximo 256 caracteres; sin usuario, consulta ni fragmento.
- `key`: de 16 a 64 caracteres de `[A-Za-z0-9_-]`. Es pública: solo filtra ruido.
- Un archivo sin `endpoint` o sin `key`, con alguno inválido, repetido (dos líneas `endpoint=` o dos `key=`), o con una línea mal formada deja el diagnóstico **desactivado**. El archivo actual solo trae comentarios: desactivado hasta el despliegue.
- `samples\endpoint-cases.json`: lista de `{ "name", "content", "active", "endpoint", "key" }` con el texto de cada caso y el resultado esperado.

## 10. Lista de DLL diferidas

`delay-load-dlls.txt`: las 17 DLL de la constante `DELAY_LOAD` de `awawa-installer\build.rs`, en minúsculas, una por línea, con `\n` también tras la última, en el mismo orden que la constante. El crate la compara con `build.rs` (plan, sección 8) y el recolector la lee para comprobar su presencia en System32 y llenar `missing_dlls`.

## 11. Rastros de ejemplo

`samples\trails\Awawa-Diag-<run>.jsonl` están escritos como los produciría el cliente (cabecera y eventos canónicos, `\n`). `samples\index.json`, en `trails`, dice por rastro:

- `trail_valid`: si cumple el contrato (si no, se descarta completo);
- `mode`, `has_end`, `has_fatal_or_crash`, `last_stage`, `event_count`;
- `action`: `upload` o `discard` según 5.1, con la razón en `reason`;
- `upload_seq`: los `seq` que resultan en las peticiones;
- `requests`: las peticiones esperadas (relativas a `samples\`), byte a byte.

## 12. Muestras de peticiones

`samples\index.json`, en `requests`, dice por muestra: `accept` (si el sobre se acepta), `http` (204 o 400), `stored_seq` (los `seq` que deben quedar guardados), `dropped_index` (posiciones del arreglo `events` descartadas), `reasons` (por qué), `bytes` y, cuando aplica, `expect_stored_text` (texto o longitud que debe tener un campo guardado).

- `requests\valid\`: producidas por el cliente tal cual; cubren cada `kind`, cada `name` de `probe`, cada nombre de `stage`, cada valor de `product`, un `fatal` normal, `plan_run` con y sin etiqueta, un `crash` de carga diferida (módulo no encontrado y símbolo no encontrado) y uno de violación de acceso, lotes, textos con escapes, textos exactamente en su límite (con multibyte y un emoji en el límite), 64 eventos y 16384 bytes.
- `requests\invalid\`: sobres inválidos (400) y sobres válidos con eventos individuales inválidos (204; los que no se descartan quedan guardados). `body-over-16384.json` es idéntico a `max-size-16384.json` más un byte.
- `requests\non-canonical\`: peticiones que el Worker acepta pero que el cliente no produce (otro orden de claves, espacios, escapes `\u`, textos por encima de su límite, textos sin depurar, `seq` duplicado, `hr` sin validación cruzada con `adapters`).
- `worker-only\`: muestras que solo lee el Worker, listadas en la clave `worker_only` de `index.json` (no en `requests`); hoy un texto con sustitutos UTF-16 sueltos.
- La clave de ingesta de todas las muestras es `EXAMPLE-KEY-NOT-REAL-0000`: la prueba del Worker la configura como su clave. Los `run` son de ejemplo (`a1b2c3d4e5f60718293a4b5c6d7e00NN`). No hay datos reales: los nombres de ejemplo son `alice`, `bob` y `DESKTOP-EXAMPLE`; las direcciones son de los rangos de documentación `192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24` y `2001:db8::/32` (salvo los vectores adversarios de números de versión y de ambigüedad, como `1.2.3.4` o `10.0.26100.1`, que no son direcciones reales).
- Los archivos terminan sin salto de línea (las peticiones) y no se deben normalizar: `.gitattributes` de este directorio desactiva la conversión de finales de línea (`* -text`) porque el repositorio tiene `core.autocrlf`.

## 13. Decisiones de este contrato

Puntos donde el plan era ambiguo o no decía; se eligió la opción más simple.

1. **Respuesta de éxito**: `204` sin cuerpo. Errores de sobre: `400` sin cuerpo (también para tamaño; no se usa 413). Evento inválido o duplicado: `204`.
2. **Orden de claves**: el del sobre/evento/`data` de las tablas; el Worker no lo exige en la entrada.
3. **Truncado**: por puntos de código, después de depurar. Se depura antes de truncar para no dejar a medias un patrón.
4. **Enteros**: `u32` para códigos, HRESULT, versiones y posiciones; `uint` (hasta 2^53 - 1) para `t_ms`, `offset`, `exe_size`. Las excepciones de Windows se envían sin signo.
5. **`run`** en minúsculas; el código de diagnóstico son sus 8 primeros caracteres.
6. **Hora UTC**: clave `utc`, 20 caracteres fijos `AAAA-MM-DDTHH:MM:SSZ`, en `start` y en la sonda `os`.
7. **Sonda `os`**: lleva las claves `os_*`, `arch`, `elevated`, `rdp` de `start`, más `utc` (tras `rdp`) y `missing_dlls` (última); no lleva `zone_id` ni `exe_size`.
8. **`missing_dlls`** es obligatoria en `start` y en `os` (`[]` si no falta ninguna); sus elementos solo se validan por forma (`nombre.dll` en minúsculas, hasta 32), no contra la lista de 17.
9. **`fatal.label`** es opcional y solo existe con `plan_run` y la acción `Run`; es `ascii(64)` y se depura como cualquier texto. Las demás acciones con etiqueta en el código (`WriteFile`) no la reportan.
10. **`action` y `step`** son obligatorios en `plan_run` y no pueden estar en otro `fatal`. `step` es el índice base 0 de la acción en el plan.
11. **Nombre de un `fatal`** sin etapa previa: `cli_parsed` (la lista cerrada no tiene otra etapa anterior).
12. **`crash.dll` y `crash.proc`** son opcionales e independientes (la validación no exige una para aceptar la otra); el cliente los emite juntos solo en fallos de carga diferida. Con dirección fuera de la tabla de módulos: `module` = `unknown` y `offset` = dirección cruda.
13. **Sin validación cruzada** entre `product` y `kind`/`name`: cualquier fila de la tabla es válida con cualquier `product`.
14. **Rastro**: un evento fuera de contrato, una línea vacía o un `run` distinto del nombre de archivo invalidan el rastro completo. `full` sube sin `end` o con `fatal`/`crash`; `failure_only` solo con `fatal`/`crash`; un rastro con `end` sin fallo se descarta.
15. **Lotes de un rastro**: voraces, hasta 64 eventos y 16384 bytes, en el orden del archivo.
16. **Depuración**: la regla de rutas es una sola pasada por palabras (se corta en el primer espacio, salvo `Program Files` y `Program Files (x86)`); la de cuentas puede reemplazar texto inocuo del tipo `src\lib.rs`; el criterio de IPv4 frente a versiones es "cuatro partes de 1 a 3 dígitos ≤ 255". Son compromisos aceptados a cambio de reglas que tres implementaciones puedan repetir igual.
17. **Barras**: solo la barra invertida define rutas y cuentas; `C:/x` y `//srv/x` no se reconocen. Los campos `module`, `dll` y `proc` aceptan ambas barras en el paso 0.
18. **Fuera del contrato (no se depura)**: direcciones de correo, nombres propios en carpetas que no son perfiles, y dominios DNS sueltos. El plan no los lista.
19. **`sac_state` omitida** cuando Smart App Control no está disponible (no existe la clave de registro): no se emite el evento.
20. **`launch` con fallos**: proceso no creado = `attempted` `true`, `exit_code` `0`, `win32_error` = código de Windows; espera agotada = `exit_code` `0`, `win32_error` `258`.
21. **`dxgi_adapters.hr`** opcional, sin validación cruzada con `adapters` (vacío o no). `adapters` es siempre obligatoria.
22. **Controles** del paso 3 = U+0000 a U+001F. **`\Users\` repetido o pegado**: se reanuda en la `\` final. **SID**: sin tope de grupos y sin retroceso. **Sustituto UTF-16 suelto** en el Worker: se conserva, cuenta como un punto de código.
23. **Excepción `SYSTEM`** (paso 1): con `env_user` = `SYSTEM` la regla de usuario se desactiva (el servicio corre como SYSTEM y `System32` no es un dato personal). Se eligió la igualdad exacta con el valor completo, no una lista de cuentas de servicio.
24. **`.gitattributes`** en este directorio: las muestras son exactas al byte y el repositorio tiene `core.autocrlf` activo.

## 14. Qué prueba cada implementación con estos archivos

| Archivo | Quién lo consume | Cómo |
|---|---|---|
| `samples\requests\valid\*.json` | `awawa-diag`, recolector | Lee la muestra, reconstruye sus eventos con su API/escritor y compara byte a byte; el Worker las acepta con todos sus eventos. |
| `samples\requests\invalid\*.json`, `non-canonical\*.json` | Worker | Envía el cuerpo y compara `http` y los `seq` guardados con `index.json`. |
| `samples\worker-only\*.json` (clave `worker_only` del índice) | Worker | Igual que la fila anterior; solo el Worker (JavaScript) representa un sustituto suelto. |
| `samples\trails\*.jsonl` | `awawa-diag` (procesador de pendientes), recolector (sube rastros) | Compara la decisión (`upload`/`discard`) y las peticiones esperadas. |
| `scrub-vectors.json`, `truncate-vectors.json` | las tres | Cada vector, con el `scope` indicado. |
| `delay-load-dlls.txt` | `awawa-diag`, recolector | Igual a `DELAY_LOAD` de `build.rs`. |
| `samples\endpoint-cases.json` | `package.ps1`, crate (`build.rs`) | Resultado `active`, `endpoint`, `key`. |
