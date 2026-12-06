# Diagnóstico remoto de Awawa: operación

Esta guía es para quien da soporte y para quien administra el colector. El diseño completo está en [plan-diagnostico-remoto.md](plan-diagnostico-remoto.md) y el formato exacto de los datos en `diag-collector\contract\README.md` (contrato versión 1).

## Qué hace y sus dos mecanismos

El objetivo es saber por qué un ejecutable de Awawa no arranca en algunos equipos (Windows 11 o Windows Server) y, en general, enterarse de cualquier fallo de la aplicación sin depender de lo que describa el usuario. Hay dos mecanismos, porque hay dos clases de fallo:

1. **Instrumentación interna** (crate `awawa-diag`). Cuando el proceso sí arranca y falla después, el propio programa escribe sus etapas de arranque en un rastro local (`Awawa-Diag-<run>.jsonl` en la carpeta temporal de la cuenta; el servicio usa una subcarpeta `diag` de su carpeta de datos), y las envía al colector. Ya está integrada en los cinco programas: instalador, host y operador en modo `full` (envían arranque y etapas en cada corrida); agente de sesión y servicio en modo `failure_only` (no envían nada salvo que la corrida registre un `fatal`). Qué emite cada uno está en "Instrumentación interna: qué emite cada programa".
2. **Recolector externo** (`scripts\Awawa-Diagnostico.ps1`). Cuando el proceso nunca se crea o muere en el cargador de Windows (SmartScreen, Smart App Control, Defender, AppLocker, una DLL ausente en Server Core), ningún código dentro del `.exe` puede avisar. El recolector es un script que una persona ejecuta a mano en el equipo afectado: reúne la evidencia desde fuera, la envía y muestra un **código de diagnóstico**.

El código de diagnóstico son los 8 primeros caracteres del `run` (identificador aleatorio de la corrida). No hay ningún identificador persistente del equipo. El usuario dicta el código y se busca en el colector (ver "Consultas").

## Qué se envía y qué no

Solo datos técnicos. Nunca: nombre de usuario, nombre de equipo, dominio, SID, identificadores de sesión, contraseñas, códigos de verificación, claves, direcciones IP, contenido de pantalla ni de archivos del usuario. El colector no guarda la IP de origen (solo la usa como clave efímera del límite de tasa).

Lo que reúne el recolector (cada sonda es un evento `probe` del contrato; `product` = `script`):

| Sonda | Datos |
|---|---|
| `os` | Versión y compilación de Windows, tipo (`workstation`, `server`, `domain_controller`), tipo de instalación y edición, arquitectura, si el script corre elevado, si es una sesión de Escritorio remoto, hora UTC, y cuáles de las 17 DLL de carga diferida del Setup faltan en System32. |
| `signature` | Estado de la firma Authenticode del ejecutable, su SHA-256 y solo el `ZoneId` de su marca de descarga (nada más de ese flujo). |
| `sac_state` | Estado de Smart App Control (0 desactivado, 1 activo, 2 evaluación). Si Windows no tiene la clave, la sonda se omite y el resumen lo dice. |
| `video` | Hasta 8 controladores de video: nombre y versión del controlador. |
| `event` | Hasta 20 eventos de las últimas 24 horas, de AppLocker, integridad de código, Defender y errores de aplicación, **que mencionen el nombre del ejecutable diagnosticado**. Solo campos estructurados: proveedor, ID del evento, nivel, antigüedad en minutos, hasta 4 códigos numéricos (los que fija la tabla de abajo, según proveedor e ID), nombre del módulo (sin ruta) y desplazamiento. Nunca el mensaje renderizado ni propiedades de texto libre. |
| `launch` | Solo si el ejecutable es el Setup **y** el script corre elevado: lanza el Setup con `--list-relays` (no abre la interfaz), con espera de 15 segundos como máximo, y registra el código de salida (por ejemplo `3221225781` = `0xC0000135`, DLL no encontrada) o, si Windows no pudo crear el proceso, el código de error de Windows. Sin elevación registra `attempted` = `false`: el Setup pide elevación y el error 740 se confundiría con un bloqueo. |
| `pending_runs` | Los `run` de rastros de `awawa-diag` que el script subió en esa ejecución (hasta 8), para vincularlos al código de diagnóstico. |

**Códigos (`codes`) de la sonda `event`.** El script no toma "los primeros enteros" de un evento: para cada proveedor e ID consulta una tabla explícita (`$script:DiagEventCodes` en `Awawa-Diagnostico.ps1`) que dice qué propiedades de la plantilla del evento van a `codes` y en qué orden. Solo entran estado/NTSTATUS, códigos de error o de excepción, niveles de firma o de política y la acción; nunca longitudes, PID, GUID, rutas ni texto. Los valores se guardan sin signo y en decimal. Una propiedad ausente o que no sea numérica se omite sin romper la sonda.

| Proveedor | ID | `codes`, en este orden |
|---|---|---|
| `Microsoft-Windows-CodeIntegrity` | 3076, 3077, 3078, 3079, 3080, 3081, 3119 | `Status`, nivel de firma solicitado, nivel de firma validado |
| `Microsoft-Windows-CodeIntegrity` | 3033, 3034 | `Status`, política solicitada, política validada |
| `Microsoft-Windows-CodeIntegrity` | 3063, 3064 | `Status`, tipo de requisito |
| `Microsoft-Windows-CodeIntegrity` | 3118 (bloqueo de Smart App Control) | `DefenderStatusCode`, `DefenderCatDbFailure` |
| `Microsoft-Windows-Windows Defender` | 1116, 1117, 1118, 1119 | `Action ID` (decimal), `Error Code` (hexadecimal) |
| `Application Error` | 1000 | `ExceptionCode` (hexadecimal); además el módulo y el desplazamiento |
| AppLocker (por ejemplo 8004), CodeIntegrity 3002 y 3004, `Application Hang`, `Windows Error Reporting` y cualquier otro | cualquiera | vacío: en AppLocker las propiedades numéricas son longitudes y el PID, y el propio ID (8004, 8007...) ya dice que se bloqueó |

Las posiciones salen de la plantilla de cada evento (`(Get-WinEvent -ListProvider '<proveedor>').Events`, campo `Template`) en Windows 11, donde para CodeIntegrity 3076 a 3081 y 3119 son iguales en todas las versiones de la plantilla; no se verificaron en Windows Server. En Defender todos los campos son texto: `Action ID` es un número decimal y `Error Code` un valor `0x...`, y solo se aceptan si cumplen esa forma. Los `codes` de CodeIntegrity y Defender se interpretan con la documentación de Windows (por ejemplo `3221226536` = `0xC0000428`, hash de imagen no válido).

Depuración: todo campo de texto pasa por las reglas de la sección 7 del contrato antes de enviarse (usuario y equipo actuales leídos de `USERNAME` y `COMPUTERNAME`, perfiles `\Users\<nombre>\`, rutas UNC, rutas con letra de unidad reducidas al nombre de archivo salvo `Windows`, `ProgramData` y `Program Files`, cuentas `DOMINIO\usuario`, SID, IPv6 e IPv4). El Worker repite las reglas comunes al recibir.

El recolector no captura pantalla, no lee contenido de archivos del usuario, no enumera procesos ni software instalado, no descarga ni ejecuta nada y no compila código. Es texto legible, sin ofuscación.

## Instrumentación interna: qué emite cada programa

Cada corrida instrumentada tiene un `run` aleatorio (su código de diagnóstico son sus 8 primeros caracteres), escribe un rastro y, si el destino está activado, lo envía con WinHTTP en un hilo aparte. En todos los casos la instrumentación nunca detiene al programa: sus fallos se descartan en silencio y toda espera de red está acotada (3 s; 1 s en el agente de sesión).

| Programa | Modo | Cuándo se inicia | Etapas que emite | Fallos (`fatal`) |
|---|---|---|---|---|
| Instalador (`Awawa-Setup`) | `full` | Solo en la ruta de interfaz, tras interpretar los argumentos: `--dry-run`, `--list-relays` y el error de uso no crean rastro ni envían nada. | `cli_parsed`, `probe_dxgi`, `gui_init`, `ui_ready`, `plan_start`, `plan_done`; además las sondas `dxgi_adapters` y `exe_hash`. | `gui_init` si la interfaz no inicia (con diálogo). `plan_run` si falla el plan de instalación, con la acción, el índice del paso y, solo si es la acción de ejecutar, su etiqueta fija (sin diálogo: la interfaz ya muestra el fallo). |
| Host (`awawa-host`) | `full` | Al inicio de `main`, en todas las ejecuciones. | `gui_init`, `ui_ready`. | `gui_init` si la interfaz no inicia (con diálogo). |
| Operador (`awawa-operator`) | `full` | Tras interpretar los argumentos: el error de uso (código 2) no crea rastro. | `gui_init`, `ui_ready`. | `gui_init` si la interfaz no inicia (con diálogo). |
| Agente de sesión (`awawa-session-agent`) | `failure_only` | Tras validar `--pipe`; nunca con `--once`. | `gui_init`, `ui_ready` (quedan en el rastro; solo salen a la red si hay un `fatal`). | Ver abajo. Nunca hay diálogo. |
| Servicio (`awawa-service`) | `failure_only` | Al correr como servicio, después de reportar `RUNNING` y solo si la carpeta de datos ya está creada y validada (sin ella no hay rastro); el rastro vive en la subcarpeta `diag` de esa carpeta. | `service_run`. | Ver abajo. Nunca hay diálogo. |

Además, cada programa instrumentado escribe un `start` (versión y compilación de Windows, tipo de instalación, arquitectura, elevación, DLL de sistema que faltan, `ZoneId` del ejecutable, tamaño del ejecutable y hora UTC) y un `end` al terminar, y registra los pánicos (`fatal`) y los cierres abruptos (`crash`, con código de excepción, módulo y desplazamiento). Un `crash` no se envía en la corrida que muere: lo sube como pendiente la corrida siguiente.

**Diálogo.** Solo el instalador, el host y el operador muestran un diálogo nativo con el texto del fallo y el código de diagnóstico, y solo cuando falla `gui_init` o hay un pánico en el hilo principal. El agente de sesión y el servicio no muestran nada.

**`fatal` del servicio.** Son dos degradaciones de arranque, con texto fijo, y excluyentes entre sí; en ambos casos el servicio sigue en ejecución:

- `service_run` con `sin destino de auditoria; acceso desatendido deshabilitado`.
- `service_run` con `pipe de administracion no disponible`.

**`fatal` del agente de sesión.** Texto fijo salvo el error de apertura de la pipe y el error de la interfaz, que pasan por la depuración:

- `cli_parsed`: no se pudo abrir la pipe del servicio (texto del error del sistema), no se pudo adoptar la pipe, no se pudo crear el entorno asíncrono o no se pudo crear el hilo de la pipe.
- `ui_ready`: `el agente de sesion termino con fallo (detalle omitido)`, el fallo genérico del hilo de la pipe (ver el siguiente apartado).
- `gui_init`: la interfaz (el banner) no pudo iniciar.

### Qué significa `ui_ready` en cada programa

El nombre de etapa es el mismo, pero el momento no:

- **Instalador:** se emite cuando la interfaz ya pintó su primer cuadro (en el segundo llamado a `ui`; el primero solo pide otro cuadro).
- **Host, operador y agente de sesión:** se emite cuando la ventana y el motor gráfico ya se crearon, **antes del primer cuadro**.
- **Agente de sesión, además:** `ui_ready` es el nombre de etapa del `fatal` genérico del hilo de la pipe. Ese `fatal` no prueba que la interfaz haya llegado a `ui_ready`: hay que mirar si existe el evento `stage` con ese nombre.

Consecuencia al leer los eventos: en host y operador (y en el agente) un `crash` posterior a `ui_ready` puede ser del primer cuadro (por ejemplo, el controlador gráfico al dibujar), no necesariamente de la operación normal; en el instalador, un `crash` posterior a `ui_ready` ya no es del primer cuadro.

### Retención en disco, pendientes y reintentos

- **Ubicación y tamaño.** `Awawa-Diag-<run>.jsonl`, de hasta 65536 bytes, en la carpeta temporal de la cuenta (el servicio, en su `diag`).
- **Cuándo se borra.** Al terminar, `finish` borra el rastro. Si la corrida tuvo un `fatal` cuya entrega no se confirmó (respuesta 204), el rastro queda en disco hasta que una corrida posterior lo suba. Un cierre abrupto (`crash`) deja el rastro sin `end` y lo sube la corrida siguiente. Un proceso terminado a la fuerza, sin `fatal` ni `crash`, también deja el rastro sin `end`: en modo `full` (instalador, host y operador) lo sube la corrida siguiente; en modo `failure_only` (agente de sesión y servicio) se descarta sin enviar.
- **Pendientes al arrancar.** Se suben los rastros de corridas anteriores que tienen un `fatal` o un `crash` y, solo en modo `full`, los que no terminaron (sin `end`). Como mucho se procesan 8 por arranque; los rastros no confiables (punto de reanálisis, más de un enlace o de otro dueño) y los que tienen un escritor vivo no cuentan para ese tope, para que no puedan ocuparlo, y se examinan como mucho 64 por arranque. Uno con más de 30 días se borra sin subir. Se borran solo tras la entrega confirmada. Si hay algo que subir, la primera etapa de riesgo (`probe_dxgi` o `gui_init`) espera esa subida con el presupuesto de red.
- **Reintentos.** Si un envío falla, el hilo reintenta con espera creciente a partir de 30 s (30, 60, 120, 240 s) y, tras 5 fallos consecutivos, deja de reintentar por su cuenta hasta la siguiente ejecución del programa; el rastro sigue en disco. Un 204 reinicia la cuenta. `fatal` y `finish` conservan su intento forzado, acotado por el presupuesto de red.

## Ejecutar el recolector en un equipo afectado

Se copia `Awawa-Diagnostico.ps1` (viene en `dist\` junto al Setup) a la carpeta donde está el ejecutable, por ejemplo `Awawa-Setup-<versión>.exe`. Si el equipo bloquea la ejecución de scripts, la política se relaja solo para ese proceso, sin cambiar la configuración del equipo:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\Awawa-Diagnostico.ps1
```

- Para probar también el arranque del Setup (sonda `launch`), abrir PowerShell con **Ejecutar como administrador**. Sin elevación el resto de las sondas funciona igual.
- Para diagnosticar otro ejecutable (host, operador, agente de sesión), indicar su ruta: `-ExePath C:\ruta\awawa-host.exe`. Sin `-ExePath` busca `Awawa-Setup-*.exe` junto al script.
- Basta Windows PowerShell 5.1. Está pensado para Windows 11 y Windows Server (incluido Server Core); la prueba automática se ejecutó en Windows 11, no en Server.
- Al terminar muestra un resumen legible y el código: `CODIGO DE DIAGNOSTICO: xxxxxxxx`. Hay que dictarlo a quien da soporte. El resumen sirve también como respaldo si no hay red.
- Si la copia **no trae endpoint** (el script tal como está en `scripts\`, o un paquete armado con `endpoint.txt` desactivado), no envía nada: guarda junto al script `Awawa-Diagnostico-<código>.jsonl` con las peticiones que habría enviado (una por línea) y lo dice. Si trae endpoint pero el envío no se confirma, guarda ese mismo archivo. Ese archivo contiene solo los datos técnicos descritos arriba.
- Exige TLS 1.2 o superior de forma explícita. Si el modo restringido de lenguaje no permite fijarlo, continúa con el valor del sistema y lo dice en la salida. No sigue redirecciones, no usa credenciales por defecto, descarta la respuesta y limita cada espera a 10 segundos.

### Rastros pendientes de `awawa-diag`

El recolector también sube los rastros `Awawa-Diag-<32 hex>.jsonl` que haya en la carpeta temporal **de la cuenta que lo ejecuta** (un administrador distinto del usuario afectado tiene otra carpeta temporal). No puede aplicar las mismas reglas de apertura que el crate, porque PowerShell 5.1 no puede hacerlo sin compilar código, que el modo restringido bloquea. Sus reglas propias son:

- Se salta el archivo si tiene atributo de punto de reanálisis, si pesa más de 65536 bytes o si no se puede abrir en exclusiva (hay un escritor vivo o no hay acceso). Un rastro saltado se conserva.
- Valida el contenido contra el contrato (sección 5.1): cabecera con `fmt` 1, `run` igual al del nombre de archivo, cada línea completa con un evento válido; una última línea sin salto de línea se ignora. Un rastro inválido no se sube.
- Decide por el `mode` de la cabecera: con `fatal` o `crash` se sube siempre; en modo `full` sin `end` se sube (la corrida murió); con `end` y sin fallo, o en `failure_only` sin fallo, no se sube.
- Arma las peticiones de la sección 5.2 (lotes de hasta 64 eventos y 16384 bytes, en el orden del archivo) y vuelve a depurar los textos antes de enviar.
- **Borra el archivo solo tras la subida confirmada** (estado 204 de todas sus peticiones). Los rastros que no se suben por decisión o por inválidos no se borran. Si no hay conexión con el colector, deja de intentarlo tras el primer fallo y conserva todo.
- Lista en `pending_runs` los `run` subidos (hasta 8, del más reciente al más antiguo).

Diferencia con el crate: el script no verifica el dueño del archivo ni los enlaces duros, y borra por ruta y no por manejador. Como solo envía contenido que cumple el contrato (nunca ejecuta nada del archivo), el riesgo se limita a subir un rastro ajeno bien formado a la carpeta temporal de la misma cuenta.

## Respaldo manual (cuando el recolector no puede ejecutarse)

Si AppLocker, el modo restringido de lenguaje o un antivirus bloquean el propio script, hay tres comprobaciones manuales en el equipo afectado (plan, sección 12). Se anotan los resultados y se envían a quien da soporte.

1. **¿El proceso arranca?** Desde una consola elevada, en la carpeta del Setup:

   ```powershell
   & .\Awawa-Setup-<versión>.exe --list-relays | Out-Host
   '{0} (0x{0:X8})' -f $LASTEXITCODE
   ```

   Si imprime el catálogo de relays con código 0, el proceso sí arranca y el fallo está en la interfaz gráfica (el adaptador de video). Un Setup anterior al catálogo responde con el error de uso (código 2): también arranca. `0xC0000135` (DLL no encontrada) o un error de Windows al lanzarlo indican otra causa.
2. **Visor de eventos**, registro *Aplicación* (`eventvwr.msc`): buscar un "Error de aplicación" (Application Error) a nombre del Setup. El código de excepción distingue una DLL diferida ausente (`0xc06d007e` y `0xc06d007f`, o `0xc0000135`) de un cierre dentro del controlador gráfico (`0xc0000005`, con el nombre de la DLL del controlador). Anotar código de excepción, nombre del módulo con errores y desplazamiento.
3. **Si no hay proceso ni evento de error:** en Seguridad de Windows revisar *Protección antivirus y contra amenazas* > *Historial de protección* y el estado de *Smart App Control* (Control de aplicaciones y del navegador). En el Visor de eventos revisar `Aplicaciones y servicios > Microsoft > Windows > AppLocker` y `CodeIntegrity > Operational`. SmartScreen no deja evento por defecto: su bloqueo se infiere de la marca de descarga (propiedades del archivo: "Desbloquear"), la falta de firma y la ausencia del proceso.

## Activar y apagar

**Activar.** El destino sale del archivo público `diag-collector\endpoint.txt` (ASCII, líneas `clave=valor`, formato en la sección 9 del contrato):

```
endpoint=https://<host del Worker>/v1/events
key=<clave pública de ingesta, de 16 a 64 caracteres [A-Za-z0-9_-]>
```

`scripts\package.ps1` lo lee, fija `AWAWA_DIAG_ENDPOINT` y `AWAWA_DIAG_KEY` para **sus dos compilaciones** (las dos deben ser idénticas) e imprime `Diagnostico remoto: ACTIVO (...)` o `Diagnostico remoto: DESACTIVADO (motivo)`. Además copia `Awawa-Diagnostico.ps1` a `dist\` con el endpoint y la clave ya inyectados. Un archivo sin `endpoint` o sin `key`, con alguno inválido o repetido, o con una línea mal formada deja el diagnóstico **desactivado**. La clave es pública (va embebida en los binarios): solo filtra ruido.

**Apagar (reversibilidad, plan sección 10).**

- Para los paquetes que se armen en adelante: vaciar `endpoint.txt` (dejar solo comentarios) y volver a empaquetar. Sin las variables no sale tráfico de las compilaciones nuevas, y el recolector se copia con el envío desactivado.
- Los binarios ya distribuidos **no se pueden apagar a distancia**. Para ellos el corte es eliminar el Worker; sus envíos fallan en silencio y la aplicación se comporta igual. Mientras existan binarios que llamen al colector, el nombre de host (el subdominio del Worker o el dominio propio) debe seguir bajo control de Ernesto.
- No hay opción para desactivar el envío en tiempo de ejecución, ni tablero, ni endpoint de lectura.
- Ningún dato existente se migra ni se modifica al activar o apagar.

## Retención y borrado manual

Los eventos se guardan en D1 sin purga automática. El borrado es manual, con las consultas de la sección siguiente (por ejemplo `DELETE`); conviene hacer antes el `SELECT COUNT(*)` equivalente. La tabla `daily` solo guarda un contador por día.

## Despliegue del colector

El Worker y la base D1 los despliega Ernesto con su cuenta de Cloudflare. Los pasos están en `C:\wrk\Personales\Awawa\diag-collector\README.md`. Después de desplegar, se llena `diag-collector\endpoint.txt` con la URL y la clave y se vuelve a empaquetar.

## Consultas de operación

No hay endpoint de lectura: se consulta con `wrangler`, desde `C:\wrk\Personales\Awawa\diag-collector`, con la base `awawa-diag`. El esquema es fijo:

```sql
CREATE TABLE events (run TEXT NOT NULL, seq INTEGER NOT NULL, received_at TEXT NOT NULL /* UTC 'AAAA-MM-DDTHH:MM:SSZ' */, product TEXT NOT NULL, version TEXT NOT NULL, t_ms INTEGER NOT NULL, kind TEXT NOT NULL, name TEXT NOT NULL, data TEXT NOT NULL /* JSON */, PRIMARY KEY (run, seq));
CREATE TABLE daily (day TEXT PRIMARY KEY, count INTEGER NOT NULL);
```

Forma general (las rutas JSON como `'$.code'` no se interpolan en PowerShell porque tras el `$` va un punto):

```powershell
cd C:\wrk\Personales\Awawa\diag-collector
npx wrangler d1 execute awawa-diag --remote --command "SELECT ..."
```

`t_ms` son milisegundos desde el inicio de la corrida; la hora de pared de cada corrida está en `data.utc` del evento `start` (o de la sonda `os`) y `received_at` es la hora del Worker. Los códigos numéricos de Windows se guardan sin signo y en decimal: `3221225477` = `0xC0000005` (violación de acceso), `3221225781` = `0xC0000135` (DLL no encontrada), `3221226505` = `0xC0000409` (fallo rápido), `3228369022` = `0xC06D007E` y `3228369023` = `0xC06D007F` (módulo o símbolo no encontrado en una carga diferida).

**Todo lo de un código de diagnóstico** (el que dictó el usuario; el `run` empieza por ese código):

```sql
SELECT run, seq, received_at, product, version, t_ms, kind, name, data FROM events WHERE run LIKE 'a1b2c3d4%' ORDER BY run, seq;
```

Si el usuario ejecutó el recolector, el código es el del script (`product` = `script`); las corridas de los programas que subió el script aparecen en su evento `pending_runs` (`data` trae sus `run`).

**Últimos fallos** (`fatal` y `crash`):

```sql
SELECT received_at, run, product, version, kind, name, substr(data, 1, 300) AS data FROM events WHERE kind IN ('fatal', 'crash') ORDER BY received_at DESC, run, seq LIMIT 30;
```

**Corridas que no terminaron** (con `start` y sin `end`; la última etapa que alcanzaron):

```sql
SELECT s.run, s.received_at, s.product, s.version, (SELECT e.name FROM events e WHERE e.run = s.run AND e.kind = 'stage' ORDER BY e.seq DESC LIMIT 1) AS ultima_etapa FROM events s WHERE s.kind = 'start' AND NOT EXISTS (SELECT 1 FROM events e WHERE e.run = s.run AND e.kind = 'end') ORDER BY s.received_at DESC LIMIT 50;
```

Una corrida en curso también aparece sin `end` hasta que termina. El agente de sesión y el servicio, en modo `failure_only`, solo envían si hubo fallo.

**Fallos por etapa** (`fatal` por etapa; y `crash` agrupados por la etapa previa y el código de excepción):

```sql
SELECT name AS etapa, COUNT(*) AS fallos FROM events WHERE kind = 'fatal' GROUP BY name ORDER BY fallos DESC;
```

```sql
SELECT (SELECT s.name FROM events s WHERE s.run = c.run AND s.kind = 'stage' AND s.seq < c.seq ORDER BY s.seq DESC LIMIT 1) AS etapa_previa, json_extract(c.data, '$.code') AS codigo, json_extract(c.data, '$.module') AS modulo, COUNT(*) AS veces FROM events c WHERE c.kind = 'crash' GROUP BY etapa_previa, codigo, modulo ORDER BY veces DESC;
```

**Adaptadores DXGI de las corridas que fallaron en `gui_init`** (para confirmar o descartar que falte un adaptador utilizable):

```sql
SELECT p.run, p.received_at, p.product, json_extract(a.value, '$.desc') AS adaptador, json_extract(a.value, '$.vendor') AS proveedor, json_extract(a.value, '$.vram_mb') AS vram_mb, json_extract(a.value, '$.software') AS por_software FROM events p, json_each(p.data, '$.adapters') AS a WHERE p.kind = 'probe' AND p.name = 'dxgi_adapters' AND p.run IN (SELECT run FROM events WHERE kind = 'fatal' AND name = 'gui_init') ORDER BY p.received_at DESC, p.run;
```

Si en esas corridas la sonda no pudo ejecutarse, no hay adaptadores y sí un HRESULT (`hr`, sin signo):

```sql
SELECT run, received_at, json_extract(data, '$.hr') AS hr FROM events WHERE kind = 'probe' AND name = 'dxgi_adapters' AND json_extract(data, '$.hr') IS NOT NULL ORDER BY received_at DESC LIMIT 30;
```

**Uso diario** (eventos guardados por día UTC; el tope diario está en `DAILY_EVENT_CAP` de `wrangler.toml`):

```sql
SELECT day, count FROM daily ORDER BY day DESC LIMIT 30;
```

**Otras consultas útiles.** DLL ausentes reportadas por el arranque de un programa o por el recolector:

```sql
SELECT run, received_at, product, json_extract(data, '$.os_build') AS compilacion, json_extract(data, '$.os_installation_type') AS instalacion, json_extract(data, '$.missing_dlls') AS dll_ausentes FROM events WHERE kind IN ('start', 'probe') AND name IN ('start', 'os') AND json_extract(data, '$.missing_dlls') <> '[]' ORDER BY received_at DESC LIMIT 30;
```

Resultado del lanzamiento de prueba del recolector:

```sql
SELECT run, received_at, data FROM events WHERE kind = 'probe' AND name = 'launch' ORDER BY received_at DESC LIMIT 30;
```

**Borrado manual.** Primero contar, luego borrar (la fecha es un ejemplo; `received_at` es UTC):

```sql
SELECT COUNT(*) FROM events WHERE received_at < '2027-01-01T00:00:00Z';
DELETE FROM events WHERE received_at < '2027-01-01T00:00:00Z';
```

Para borrar una sola corrida: `DELETE FROM events WHERE run = '<run completo de 32 caracteres>';`.
