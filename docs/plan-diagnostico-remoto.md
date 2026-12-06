# Plan de implementación: diagnóstico y registro remoto de eventos en Awawa

Fecha: 2026-12-05. Estado: plan (revisión 3), sin código escrito.
Repositorio: `C:\wrk\Personales\Awawa` (rama `main`, HEAD `642f1e3c33bd96f1a219cadc72a29331370bb5cf`).

## 1. Intención

Saber por qué `Awawa-Setup` no arranca en algunos equipos con Windows 11 y en Windows Server, y, en general, enterarse de cualquier fallo de la aplicación, sin depender de que el usuario describa lo que vio. Los eventos llegan a un colector remoto que Ernesto consulta.

Decisiones ya tomadas por Ernesto (2026-12-05):

- Destino: endpoint HTTPS en un Cloudflare Worker con almacenamiento D1.
- Consentimiento: envío automático con aviso visible; solo datos técnicos.

Precondición: el trabajo del catálogo de relays, hoy sin confirmar en el árbol, queda en un commit antes de implementar. El plan lo toma como línea base (la opción `--list-relays` solo existe ahí).

## 2. Hallazgos de la investigación

Evidencia del repositorio. H1 a H4 son causas probables del síntoma; ninguna está confirmada en un equipo afectado, y confirmarlas es justo lo que este plan habilita.

| # | Hallazgo | Evidencia |
|---|---|---|
| H1 | Si la interfaz no puede iniciar, el Setup termina en silencio: el error de `eframe::run_native` se descarta y el binario no tiene consola. | `rust-workspace\crates\awawa-installer\src\main.rs` líneas 410-413 y línea 25 |
| H2 | La interfaz depende de que `wgpu` encuentre un adaptador (DX12, Vulkan u OpenGL); no hay renderizador alterno (`glow` desactivado). `wgpu` no descarta los adaptadores por software, así que el fallo en Server, máquinas virtuales o RDP es una hipótesis, no un hecho. | `rust-workspace\Cargo.toml`; `egui-wgpu 0.37.0`, `setup.rs` línea 245 |
| H3 | El Setup de `dist\` no está firmado, pesa 42 MB y pide elevación. En Windows 11, SmartScreen, Smart App Control, Defender o una política AppLocker/WDAC pueden impedir que el proceso llegue a crearse. | `Get-AuthenticodeSignature` devuelve `NotSigned`; manifiesto `requireAdministrator`; `scripts\package.ps1` solo firma con `-CertThumbprint` |
| H4 | El Setup carga 17 DLL de forma diferida. Si alguna falta (posible en Server Core), el proceso muere con una excepción estructurada que hoy nadie registra. | `rust-workspace\crates\awawa-installer\build.rs`, constante `DELAY_LOAD` |
| H5 | Ningún binario instala un gancho de pánico ni un filtro de excepciones. El instalador y el host son de subsistema Windows (sin consola); el operador, el agente de sesión y el servicio son de consola, y el operador ya imprime el error de `run_native`. | Búsqueda de `panic::set_hook` sin resultados; `awawa-operator\src\main.rs` líneas 155-157 |
| H6 | El registro actual del instalador solo existe cuando ya se ejecuta un plan de instalación, y el resultado de `run_plan` solo llega a la interfaz y a ese archivo local. | `awawa-installer\src\app.rs` líneas 233 y 261-263, `paths.rs` línea 90 |
| H7 | El workspace usa una lista cerrada de crates con versión exacta y `cargo deny`; `package.ps1` compila dos veces con `--locked`. | `rust-workspace\Cargo.toml`, `rust-workspace\deny.toml`, `scripts\package.ps1` líneas 64 y 157 |
| H8 | El Setup garantiza que al arrancar solo importa de `ntdll`, `kernel32` y `bcryptprimitives`; todo lo demás es diferido y se busca solo en System32. | `awawa-installer\build.rs` líneas 25-30 y 97-99 |
| H9 | El servicio ya tiene una carpeta de datos endurecida, `%ProgramData%\Awawa`. | `awawa-service\src\bin\awawa-service.rs` líneas 265-267 |

Consecuencia de diseño: hay dos clases de fallo y cada una necesita un mecanismo distinto.

- El proceso arranca y falla después (H1, H2, H4, H5, H6): se instrumenta por dentro.
- El proceso nunca se crea, o muere en el cargador antes de ejecutar código propio (H3, importación estática ausente): ningún código dentro del `.exe` puede reportarlo. Hace falta un recolector externo.

## 3. Criterios de aceptación

1. Con `WGPU_BACKEND=metal` (deja a `wgpu` sin backends en Windows), el Setup muestra un diálogo nativo con la causa y un código de diagnóstico y sale con código distinto de cero. En el colector quedan, bajo ese código, el arranque y un evento `fatal` con la etapa `gui_init`.
2. El evento `start` incluye los campos de la sección 4.4, y las sondas `dxgi_adapters` y `exe_hash` llegan como eventos `probe`.
3. Un cierre abrupto (violación de acceso o DLL diferida ausente) deja en disco un registro `crash` con código de excepción, módulo y desplazamiento, y el nombre de la DLL si es un fallo de carga diferida. El evento "Application Error" de Windows se sigue generando igual que hoy.
4. Cada etapa queda escrita en disco de forma síncrona antes de continuar; el envío de etapas es de mejor esfuerzo. Si el proceso muere sin pasar por ningún manejador (prueba: `TerminateProcess` sobre un proceso hijo), el rastro en disco conserva la última etapa.
5. Bucle de cierres: si la corrida N muere al arrancar y la corrida N+1 muere igual, el colector recibe el rastro de N. Lo garantiza la subida síncrona y acotada de pendientes antes de la primera etapa de riesgo (sección 4.3).
6. Sin red o con el colector caído, la aplicación se comporta igual que hoy. Toda espera de red es acotada: 3 segundos como máximo, 1 segundo en el agente de sesión. En una corrida sin fallo previo el arranque no espera a la red.
7. Ningún evento contiene nombre de usuario, nombre de equipo, dominio, SID, IDs de sesión, contraseñas, códigos de verificación, claves ni direcciones IP. Lo garantizan las reglas de la sección 4.5, aplicadas en el cliente y repetidas en el Worker, con pruebas adversarias por patrón. El colector no guarda la IP de origen.
8. Si el plan de instalación falla, el colector recibe un evento `fatal` de nombre `plan_run` con el tipo de acción que falló, su posición en el plan y el error depurado.
9. En un equipo donde Windows bloquea o impide cargar un ejecutable de Awawa, el recolector externo sube la evidencia disponible (estado de Smart App Control, firma y marca de descarga, código de error del intento de lanzamiento, eventos estructurados de AppLocker, integridad de código, Defender y errores de aplicación que mencionen ese ejecutable, y DLL ausentes en System32) y muestra un código de diagnóstico. SmartScreen no deja evento por defecto: su bloqueo se infiere de la marca de descarga, la falta de firma y la ausencia de proceso.
10. El aviso de envío de diagnóstico se ve en la primera pantalla del instalador y está documentado en `README.md`.
11. `--dry-run`, `--list-relays` y el error de uso producen la misma salida que hoy y no crean rastros ni tráfico. La restricción de búsqueda de DLL sigue siendo la primera instrucción de `main`.
12. La tabla de importaciones estáticas del Setup empaquetado es idéntica a la de la línea base (`dumpbin /dependents` antes y después). `awawa-service.exe` no gana importaciones de `dxgi` ni de `user32`.
13. El gancho de pánico solo registra y encadena al gancho anterior. Un pánico en un hilo secundario o en una tarea de tokio no muestra diálogos ni cambia el comportamiento actual. El servicio y el agente de sesión nunca muestran diálogos. En el agente, la revocación (`kill.trigger`) no se retrasa. Los códigos de salida de todos los binarios, incluido el de pánico, no cambian.
14. `scripts\validate.ps1` termina en `VALIDACION OK`.

## 4. Arquitectura

### 4.1 Principio rector

La instrumentación nunca puede ser la causa de que algo no arranque ni debilitar el endurecimiento existente:

- El crate `awawa-diag` solo importa estáticamente de `kernel32`, `ntdll` y `bcryptprimitives`, que ya son las importaciones de arranque del Setup (H8). Todo lo demás (`winhttp`, `user32`, `dxgi`, `advapi32`) se carga con `LoadLibraryExW` restringido a System32 y `GetProcAddress`. No se usa ninguna función de `std` que agregue importaciones.
- Todo error de la instrumentación se descarta en silencio.
- El envío corre en un hilo aparte con tiempos de espera explícitos.
- Cero crates nuevos de terceros. La única dependencia es `sha2`, que ya está en la lista cerrada, para el hash del ejecutable, calculado fuera del hilo principal.
- No existe ninguna anulación del endpoint en tiempo de ejecución. La única costura es la característica de compilación `test-support`, que ya es el patrón del repo y solo activan las pruebas: permite apuntar a un servidor HTTP local.

### 4.2 Capas

| Capa | Qué resuelve | Dónde vive |
|---|---|---|
| A. Rastro de etapas | Cada etapa se escribe en disco de forma síncrona y se encola para envío. | `awawa-diag` |
| B. Fallos controlados | Error de `run_native`, fallo del plan de instalación y pánicos: evento `fatal`, vaciado acotado y, solo donde aplica, diálogo nativo con el código de diagnóstico. | `awawa-diag` más cada `main` |
| C. Cierres abruptos | Filtro de excepciones no controladas que escribe el registro `crash` en un manejador ya abierto. | `awawa-diag` |
| D. Pendientes | Al iniciar, sube y borra rastros propios de corridas anteriores que no terminaron. | `awawa-diag` |
| E. Recolector externo | Para cuando el proceso no se crea o muere en el cargador. | `scripts\Awawa-Diagnostico.ps1` |
| F. Colector | Recibe, valida, depura y guarda. | `diag-collector\` |

### 4.3 Crate `awawa-diag`

API:

- `init(producto, versión, modo)`: genera el identificador aleatorio de la corrida (32 hex, de `ProcessPrng`), abre el rastro, instala el gancho de pánico y el filtro de excepciones, arranca el hilo de envío, emite `start` y procesa los pendientes. Modos: `completo` (envía cada etapa) y `solo_fallo` (escribe el rastro local y solo envía si hay `fatal` o `crash`).
- `stage(nombre)`: escribe la etapa en disco y la encola.
- `fatal(etapa, error)`: registra, vacía con espera acotada y devuelve el código de diagnóstico.
- `finish()`: escribe la marca `end`, vacía con espera acotada y borra el rastro por su manejador. Es idempotente y segura desde varios hilos.
- `show_fatal_dialog(texto, código)`: `MessageBoxW` cargado dinámicamente. Solo se llama desde el `main` del instalador, el host y el operador.

Ubicación del rastro:

- Instalador, host, operador y agente de sesión: carpeta temporal de la cuenta, obtenida con `kernel32`.
- Servicio: subcarpeta `diag` de su carpeta de datos ya endurecida (H9). No usa la carpeta temporal de SYSTEM.

Ciclo de vida:

- Creación con `create_new`. El escritor comparte solo lectura: mientras vive, nadie puede borrar ni escribir el archivo.
- Un rastro sin marca `end` cuyo escritor ya no existe es una corrida que no terminó. En modo `completo` se sube tal cual; en modo `solo_fallo` se sube solo si contiene `fatal` o `crash`, y si no, se borra.
- Reenviar es idempotente: los eventos conservan su `run` y su `seq` y el colector ignora duplicados.

Procesamiento de pendientes (frontera de seguridad: un proceso elevado lee de una carpeta donde otros pueden escribir):

- Abrir pidiendo acceso de borrado y con `FILE_FLAG_OPEN_REPARSE_POINT`. Si da violación de uso compartido, el escritor vive y el archivo se salta.
- Validar sobre el manejador: archivo regular, un solo enlace, tamaño máximo 64 KB, y dueño igual al dueño por defecto del token del proceso (`TokenOwner`). Un proceso elevado no acepta rastros cuyo dueño sea un usuario sin privilegios.
- Analizar el contenido contra el contrato de la sección 4.4; lo que no cumple se descarta.
- Borrar por manejador, nunca por ruta.
- Si hay algún pendiente que contenga `crash` o `fatal`, o que no tenga `end`, se sube de forma síncrona con espera máxima de 3 segundos antes de la primera etapa de riesgo (`probe_dxgi` o `gui_init`). Sin pendientes de ese tipo, el arranque no espera.

Gancho de pánico:

- Solo registra un `fatal` y encadena al gancho anterior. No vacía de forma bloqueante, no muestra diálogos.
- Registra la ubicación (`archivo:línea`) y el mensaje solo cuando la carga es `&'static str`. Los mensajes con formato no se envían.

Filtro de excepciones no controladas:

- Escribe en el manejador ya abierto con un búfer reservado de antemano; sin reservas de memoria, sin bloqueos, sin red, con guardia de reentrada.
- No toma el bloqueo del cargador: la tabla de módulos (base, tamaño, nombre) se captura en `init` y de nuevo tras `gui_init`; el filtro solo busca en esa tabla y, si la dirección no está, registra la dirección cruda.
- Devuelve `EXCEPTION_CONTINUE_SEARCH` y encadena al filtro anterior, para que Windows siga generando su evento de error de aplicación y el código de salida no cambie.
- En fallos de carga diferida (códigos `0xC06D007E` y `0xC06D007F`) registra el nombre de la DLL y del símbolo.

Envío (WinHTTP):

- HTTPS con validación de certificado del sistema, nunca desactivada en binarios de entrega.
- Sin redirecciones, sin autenticación automática, sin cookies, agente de usuario genérico, tiempos de espera explícitos.
- La respuesta se descarta: nunca se descarga ni ejecuta nada.

Configuración:

- La URL y la clave de ingesta no viven en el código fuente. `awawa-diag\build.rs` las lee de las variables `AWAWA_DIAG_ENDPOINT` y `AWAWA_DIAG_KEY`, igual que `AWAWA_INSTALLER_PAYLOAD`. `package.ps1` las toma del archivo público `diag-collector\endpoint.txt`, las fija en sus dos compilaciones e imprime si el diagnóstico quedó activo o desactivado.
- Sin esas variables (compilaciones de desarrollo y `cargo test`) el envío queda desactivado y solo se escribe el rastro local.
- Código de diagnóstico: los primeros 8 caracteres del `run`. No hay identificador persistente del equipo.
- La lista de DLL diferidas es una constante de `awawa-diag`; una prueba la compara con el texto de `awawa-installer\build.rs`.

### 4.4 Contrato (versión 1)

El paso 1.0 fija en `diag-collector\contract\` las dos mitades del contrato, con muestras canónicas (válidas e inválidas) que consumen las pruebas de `awawa-diag`, del recolector y del Worker.

**Petición.** `POST /v1/events`, JSON de 16 KB como máximo, hasta 64 eventos:

```json
{
  "v": 1,
  "key": "<clave pública de ingesta>",
  "run": "<32 hex>",
  "product": "installer | host | operator | session-agent | service | script",
  "version": "0.1.0",
  "events": [ { "seq": 0, "t_ms": 0, "kind": "stage", "name": "gui_init", "data": {} } ]
}
```

- Un sobre inválido (versión, clave, `run`, tamaño) se rechaza con 400.
- Un evento inválido (clave, tipo o nombre fuera de la tabla) se descarta de forma individual; el resto del lote se guarda.
- El cliente trunca los textos a su límite antes de enviar; el Worker vuelve a truncar.

**Claves de `data` por `kind`:**

| `kind` | `name` | Claves de `data` |
|---|---|---|
| `start` | `start` | `os_major`, `os_minor`, `os_build` (enteros); `os_product_type` (`workstation`, `server`, `domain_controller`); `os_installation_type` (texto, 32); `os_edition` (texto, 48); `arch` (`x64`, `arm64`, `x86`); `elevated`, `rdp` (booleanos); `zone_id` (entero o nulo); `exe_size` (entero); `missing_dlls` (hasta 17 nombres con forma `nombre.dll`, 32) |
| `stage` | Lista cerrada: `cli_parsed`, `probe_dxgi`, `gui_init`, `ui_ready`, `plan_start`, `plan_done`, `service_run` | Vacío |
| `probe` | `dxgi_adapters` | `adapters`: hasta 8 de { `desc` (texto, 128), `vendor`, `device`, `vram_mb` (enteros), `software` (booleano) }; `hr` (entero) si la sonda falló |
| `probe` | `exe_hash` | `sha256` (64 hex) |
| `probe` | `os` (script) | Las claves `os_*`, `arch`, `elevated` y `rdp` de `start` |
| `probe` | `signature` (script) | `status` (texto, 32), `sha256` (64 hex), `zone_id` (entero o nulo) |
| `probe` | `sac_state` (script) | `state` (entero) |
| `probe` | `launch` (script) | `attempted` (booleano), `exit_code`, `win32_error` (enteros) |
| `probe` | `video` (script) | `controllers`: hasta 8 de { `desc` (texto, 128), `driver_version` (texto, 32) } |
| `probe` | `event` (script) | `provider` (texto, 64), `event_id`, `level`, `age_min` (enteros), `codes` (hasta 4 enteros), `module` (nombre de archivo, 64), `offset` (entero) |
| `probe` | `pending_runs` (script) | `runs`: hasta 8 identificadores de corrida (32 hex) que el script subió en esa ejecución |
| `fatal` | Etapa en la que ocurrió, o `plan_run` | `error` (texto, 512), `location` (texto, 128), `thread_main` (booleano); para `plan_run` además `action` (nombre de una variante de `plan::Action`) y `step` (entero) |
| `crash` | `crash` | `code`, `offset` (enteros), `module` (nombre de archivo, 64), `dll`, `proc` (texto, 64) |
| `end` | `end` | Vacío |

La versión de Windows se lee con `RtlGetVersion`: el manifiesto no declara `supportedOS`.

**Rastro en disco.**

- Nombre: `Awawa-Diag-<run>.jsonl`, donde `<run>` son los 32 hex aleatorios de la corrida.
- Texto UTF-8, un objeto JSON por línea, terminada en salto de línea. Una última línea incompleta se ignora.
- Primera línea, cabecera: `fmt` (1), `run`, `product`, `version`, `mode`.
- Cada línea siguiente es un evento con la misma forma que en la petición.
- El registro `crash` es una línea de evento más, escrita desde el búfer fijo.
- La marca de fin es el evento `end`.
- Lectores (el procesador de pendientes de cualquier binario y el recolector): abren como indica la sección 4.3 y nunca leen un rastro cuyo escritor vive.

**Colector.**

- Clave primaria `(run, seq)` con `INSERT OR IGNORE`.
- La clave de ingesta va embebida en los binarios y no es un secreto: solo filtra ruido.
- Límite de tasa por IP con el mecanismo de límite de tasa de Workers: la IP es clave efímera del limitador y nunca se escribe en D1.
- Tope diario global de eventos, con contador en D1.
- Registros del Worker desactivados; no se registra el cuerpo ni las cabeceras.
- No hay endpoint de lectura. Ernesto consulta con `wrangler d1 execute`; las consultas quedan en `docs\diagnostico.md`.
- Sin purga automática (sección 14).

### 4.5 Privacidad: reglas de depuración

Campos de texto libre, y son los únicos: `fatal.error`, `fatal.location`, `os_installation_type`, `os_edition`, `desc`, `driver_version`, `provider`, `status`, `module`, `dll`, `proc`.

Reglas, aplicadas en el cliente y otra vez en el Worker (salvo las dos primeras, que solo puede aplicar el cliente):

- El nombre de usuario y el nombre de equipo actuales, leídos de las variables de entorno, se reemplazan de forma literal dondequiera que aparezcan.
- De la línea de comandos solo se registran nombres de opciones, nunca valores.
- `\Users\<nombre>\` se reemplaza de forma genérica, sin distinguir mayúsculas y para cualquier perfil. El Setup puede vivir en la carpeta de descargas de un usuario distinto del administrador que eleva.
- Rutas UNC, `DOMINIO\usuario`, SID, IPv4 e IPv6 se reemplazan por marcadores.
- `module`, `dll` y `proc` son nombres de archivo o de símbolo, nunca rutas.
- El recolector externo envía campos estructurados de cada evento de Windows (proveedor, ID, nivel, códigos, módulo). Nunca envía el mensaje renderizado.
- De la marca de descarga solo se envía `ZoneId`.

### 4.6 Integración por binario

| Binario | Modo | Etapas | Diálogo |
|---|---|---|---|
| `awawa-installer` (solo ruta de interfaz) | `completo` | `start`, `cli_parsed`, `probe_dxgi`, `gui_init`, `ui_ready`, `plan_start`, `plan_done` o `fatal plan_run`, `end` | Sí, desde `main` |
| `awawa-host` | `completo` | `start`, `gui_init`, `ui_ready`, `end` | Sí, desde `main` |
| `awawa-operator` | `completo` | `start`, `gui_init`, `ui_ready`, `end` | Sí, desde `main`; conserva el mensaje que ya imprime |
| `awawa-session-agent` | `solo_fallo` | `start`, `gui_init`, `ui_ready`, `end` | Nunca |
| `awawa-service` (solo al correr como servicio) | `solo_fallo` | `start`, `service_run`, `end` | Nunca |

Reglas:

- En el instalador, `win32::restrict_dll_search_to_system32()` sigue siendo la primera instrucción. `init` se llama solo en la ruta de interfaz, después de interpretar los argumentos: `--dry-run`, `--list-relays` y el error de uso no crean rastros ni tráfico.
- `awawa-service install`, `uninstall` y sus demás subcomandos de consola no llaman a `init`. Tampoco `awawa-session-agent --once`. En el agente, `init` va después de validar los argumentos: la salida con código 2 ocurre antes; la de código 3 (no pudo abrir la pipe) ya queda registrada.
- El diálogo se muestra tras el error de `run_native`. Para un pánico del hilo principal, `main` lo captura con `catch_unwind`, muestra el diálogo y lo relanza con `resume_unwind`: el código de salida no cambia.
- El fallo del plan de instalación ya se muestra en la interfaz; solo se agrega el evento `fatal plan_run`, sin diálogo adicional.
- El agente de sesión y el servicio no envían nada en una corrida sana. En el agente todas las esperas de red se acotan a 1 segundo, para no acercarse al plazo de 5 segundos tras el cual el servicio lo termina, y todas sus salidas por `process::exit` llaman antes a `finish()` o a `fatal()`.
- La fotografía del entorno es por producto: el servicio no ejecuta la sonda DXGI ni carga `user32`.
- Durante una sesión de soporte ningún binario emite eventos.

### 4.7 Recolector externo

`scripts\Awawa-Diagnostico.ps1`, compatible con PowerShell 5.1 y en ASCII, copiado por `package.ps1` a `dist\` con el endpoint ya inyectado. Recibe la ruta del ejecutable a diagnosticar (por defecto el Setup; sirve también para el host, el operador y el agente, cuyos fallos de importación estática solo este recolector puede ver). Reúne las sondas `os`, `signature`, `sac_state`, `video`, `event`, `launch` y `pending_runs` del contrato, más la presencia en System32 de las DLL de la lista diferida.

- Sonda `event`: solo eventos de las últimas 24 horas que mencionen el nombre del ejecutable diagnosticado, 20 como máximo.
- Sonda `launch`: solo si el script corre elevado, porque el Setup pide elevación y sin ella el error 740 se confundiría con un bloqueo. Sin elevación registra `attempted` en falso. Con elevación lanza el Setup con `--list-relays` (no abre la interfaz) y registra el código, incluido `0xC0000135` (DLL no encontrada).
- Pendientes: sube los rastros de `awawa-diag` de la cuenta que lo ejecuta, con las mismas reglas de apertura, y lista sus identificadores en `pending_runs` para vincularlos al código que el usuario dicta.

Aplica las reglas de la sección 4.5, envía y muestra el código de diagnóstico. No captura pantalla ni contenido de archivos del usuario.

`docs\diagnostico.md` documenta el comando exacto para ejecutarlo con la política de ejecución relajada solo para ese proceso, y el respaldo manual (sección 12) para equipos donde AppLocker o el modo restringido de lenguaje bloqueen el propio script.

### 4.8 Aviso

Una línea en la primera pantalla del instalador y una sección en `README.md` con qué se envía, qué no, desde qué programas y a dónde.

## 5. Alcance por archivo

| Archivo | Cambio | Paso |
|---|---|---|
| `diag-collector\contract\` (nuevo) | Contrato y muestras canónicas | 1.0 |
| `diag-collector\endpoint.txt` (nuevo) | URL y clave pública; vacío hasta el despliegue | 1.0 |
| `rust-workspace\Cargo.toml`, `rust-workspace\Cargo.lock` | Miembro `crates/awawa-diag` | 1a |
| `rust-workspace\crates\awawa-diag\` (nuevo) | Crate, `build.rs` y pruebas | 1a |
| `Cargo.toml` de `awawa-installer`, `awawa-host`, `awawa-operator`, `awawa-service` | Dependencia `awawa-diag` | 1a |
| `diag-collector\` (resto, nuevo) | Worker, migración D1, pruebas, `wrangler.toml`, `.gitignore` propio | 1b |
| `scripts\Awawa-Diagnostico.ps1` y `scripts\Test-AwawaDiagnostico.ps1` (nuevos), `scripts\package.ps1`, `README.md`, `docs\diagnostico.md` (nuevo) | Recolector y su prueba, inyección del endpoint, copia a `dist\`, aviso y operación | 1d |
| `awawa-installer\src\main.rs`, `src\app.rs` | `init`, etapas, error de `run_native`, fallo del plan, aviso | 1c |
| `awawa-host\src\main.rs`, `awawa-operator\src\main.rs`, `awawa-service\src\bin\awawa-service.rs`, `awawa-service\src\bin\awawa-session-agent.rs` | `init`, etapas, fatal, `finish` | 2 |

`awawa-installer\build.rs` no se toca: `awawa-diag` no agrega importaciones estáticas (criterio 12).

## 6. No-objetivos

- No se corrige ninguna de las causas probables (renderizador alterno, firma del Setup, nivel de elevación). El plan solo las hace visibles.
- No se cambia el protocolo del relay ni `awawa-relay`. No se instrumentan `awawa-admin` (consola: ya muestra sus errores) ni el relay, público o local (sección 14).
- No hay analítica de uso, ni eventos durante las sesiones, ni identificador persistente de equipo.
- No hay tablero, ni endpoint de lectura, ni opción para desactivar el envío, ni purga automática.
- No cambia el comportamiento visible del camino feliz, salvo la línea de aviso.
- No se agrega ninguna guardia nueva a `validate.ps1`.

## 7. Seguridad

- El instalador corre elevado y el servicio es privilegiado: el canal nuevo solo emite, con WinHTTP endurecido (sección 4.3).
- Archivos temporales: creación con `create_new` y nombre aleatorio; lectura de pendientes validada por manejador; el servicio no usa carpetas compartidas (sección 4.3).
- Se preserva H8: sin importaciones estáticas nuevas (criterio 12).
- El filtro de excepciones no altera el flujo de terminación ni el evento de Windows.
- Lección aplicable (2026-11-19): el contenido literal de scripts que Defender puede clasificar como malware no se copia al plan, a pruebas ni a documentos; se describe en prosa. El recolector no captura pantalla.

## 8. Pruebas

`awawa-diag`:

- Codificación JSON y escape; las muestras canónicas válidas se producen byte a byte, tanto de la petición como del rastro en disco.
- Depuración adversaria, una prueba por patrón: usuario y equipo actuales, perfil ajeno, mayúsculas, UNC, `DOMINIO\usuario`, SID, IPv4, IPv6; un pánico con mensaje con formato no se envía.
- Envío contra un servidor HTTP local (característica `test-support`): éxito, espera agotada, servidor caído, redirección ignorada.
- Proceso hijo que falla a propósito: registro `crash` con el código esperado y terminación con el mismo código que sin filtro.
- Proceso hijo terminado con `TerminateProcess`: el rastro conserva la última etapa (criterio 4).
- Bucle de cierres: la corrida N+1 falla igual que la N y el servidor de prueba recibe N antes de la etapa de riesgo (criterio 5).
- Pendientes: subida y borrado; rechazo de punto de reanálisis, enlace duro, dueño ajeno, archivo sobredimensionado y contenido fuera de contrato; rastro de escritor vivo saltado.
- `finish()` borra el rastro y es idempotente desde dos hilos; el modo `solo_fallo` descarta rastros sin `fatal` ni `crash`.
- Pánico en hilo secundario: se registra, no hay diálogo y el gancho anterior se ejecuta (criterio 13).
- Sin variables de compilación, el envío está desactivado.
- La lista de DLL diferidas coincide con `awawa-installer\build.rs`.

`awawa-installer`: las pruebas existentes de `--dry-run` y `--list-relays` siguen pasando; texto del diálogo de fallo; el fallo de `run_plan` produce el evento `plan_run` con acción y posición (criterio 8).

`diag-collector`: muestras válidas aceptadas; evento inválido descartado sin perder el lote; sobre inválido rechazado; depuración repetida en servidor; duplicado `(run, seq)` ignorado; la IP no se persiste; límite de tasa y tope diario.

Recolector (`scripts\Test-AwawaDiagnostico.ps1`): las sondas que arma coinciden con las muestras canónicas, sin enviar nada.

Manual, en equipo real: criterios 1, 3, 9 y 12; tras ejecutar `--list-relays` y `--dry-run` no aparece ningún `Awawa-Diag-*` nuevo en la carpeta temporal (criterio 11); escaneo de Defender del Setup empaquetado antes y después del cambio.

## 9. Validación

```powershell
powershell -ExecutionPolicy Bypass -File C:\wrk\Personales\Awawa\scripts\validate.ps1
powershell -ExecutionPolicy Bypass -File C:\wrk\Personales\Awawa\scripts\Test-AwawaDiagnostico.ps1
powershell -ExecutionPolicy Bypass -File C:\wrk\Personales\Awawa\scripts\package.ps1
dumpbin /dependents C:\wrk\Personales\Awawa\dist\Awawa-Setup-0.1.0.exe
```

Más `npm test` dentro de `C:\wrk\Personales\Awawa\diag-collector`.

## 10. Fases y orden

| Paso | Contenido | Corre |
|---|---|---|
| 0 | Triage manual en un equipo afectado (sección 12) | Ya, sin código |
| Línea base | Commit del catálogo de relays (Ernesto); captura de `dumpbin /dependents` del Setup actual y escaneo de Defender (quien coordina) | Antes de la primera edición |
| 1.0 | Contrato (petición y rastro en disco), muestras y `endpoint.txt` vacío | Primero, solo |
| 1a, 1b, 1d | `awawa-diag`, colector, recolector y documentación | En paralelo: archivos disjuntos, mismo contrato |
| 1c | Integración en `awawa-installer` | Después de 1a |
| 2 | Integración en host, operador, agente y servicio | Después de 1c, en serie: el instalador depende de `awawa-service` y comparten compilación |
| Despliegue | Ernesto publica el Worker con su cuenta; se llena `endpoint.txt`; se empaqueta | Después de 1b |

`Cargo.lock` y todos los `Cargo.toml` se tocan en un solo paso (1a). La validación del workspace se ejecuta en serie, nunca dos a la vez.

Reversibilidad: con `endpoint.txt` vacío no sale tráfico de compilaciones nuevas. Los binarios ya distribuidos no se pueden apagar a distancia: para ellos el corte es eliminar el Worker, y sus envíos fallan en silencio. El nombre de host del colector debe seguir bajo control de Ernesto mientras existan binarios que lo llamen. Ningún dato existente se migra ni se modifica.

## 11. Riesgos y supuestos

Supuestos:

- El síntoma "no arranca" incluye proceso que muere y proceso que no se crea. Por eso existe la capa E.
- "La aplicación" abarca los binarios con interfaz y el servicio.
- La decisión de envío automático con aviso cubre también al host y al operador, que emiten arranque y etapas en cada corrida (sección 14).
- La cuenta de Cloudflare es la de Ernesto y el despliegue lo hace él.

Riesgos:

- La propia instrumentación puede empeorar H3: un instalador elevado y sin firma que carga WinHTTP y envía datos puede subir su puntuación en antivirus. Mitigación: escaneo de Defender antes y después, y el respaldo manual.
- Un antivirus, AppLocker o el modo restringido de lenguaje pueden bloquear el recolector externo justo en el caso H3. Mitigación: script legible y sin ofuscación, comando documentado y respaldo manual.
- El filtro de excepciones no ve `abort`, `__fastfail`, las terminaciones de Control Flow Guard ni la corrupción de montículo. Las cubren el rastro en disco y el evento de Windows que recoge la capa E.
- Detrás de un proxy con autenticación no sale ningún evento; queda el rastro local, que sube el recolector desde otra red o se revisa a mano.
- La clave de ingesta es pública: un tercero puede agotar el tope diario. El efecto es perder eventos de ese día, no exponer datos.
- La depuración existe en tres implementaciones (Rust, Worker, PowerShell) que pueden divergir. Mitigación: las muestras canónicas compartidas.

## 12. Fase 0: triage manual inmediato

Tres comprobaciones en un equipo afectado, sin esperar a la implementación. Son también el respaldo cuando el recolector no puede ejecutarse.

1. Desde una consola elevada, ejecutar el Setup con `--list-relays` y revisar el código de salida. Si imprime el catálogo, o si un Setup anterior responde con el error de uso (código 2), el proceso sí arranca y el fallo está en la interfaz gráfica (H1 y H2).
2. En el Visor de eventos, registro de aplicación: buscar un error de aplicación a nombre del Setup. El código de excepción distingue un fallo de DLL diferida (H4) de un cierre en el controlador gráfico.
3. Si no hay proceso ni evento de error: revisar en Seguridad de Windows el historial de protección y el estado de Smart App Control, y los registros de AppLocker e integridad de código (H3).

## 13. Observaciones menores a resolver durante la implementación

Salieron de la última revisión del plan. Ninguna cambia el diseño; cada una se resuelve en el paso indicado.

| # | Observación | Paso |
|---|---|---|
| 1 | El contrato no tiene dónde reportar las DLL ausentes que detecta el recolector, y el recolector no tiene de dónde tomar la lista. Agregar `missing_dlls` a la sonda `os` y publicar la lista en `diag-collector\contract\`. | 1.0 |
| 2 | Fijar en el contrato los vectores de depuración (entrada y salida esperada, con el texto literal de los marcadores) y el formato de `endpoint.txt`. | 1.0 |
| 3 | `run_plan` devuelve solo un texto de error, sin posición ni acción. Para el evento `plan_run` hay que tocar `awawa-installer\src\system.rs` (hoy fuera de la lista de archivos y con cambios sin confirmar) o deducirlo en `app.rs`. Declarar la vía antes de empezar. | 1c |
| 4 | `finish()` no debe borrar un rastro que contenga `fatal` o `crash` sin entrega confirmada; fijar un tope de antigüedad o de cantidad de pendientes. | 1a |
| 5 | Exigir TLS 1.2 o superior de forma explícita en `awawa-diag` y en el recolector: los Windows Server antiguos pueden negociar menos. | 1a, 1d |
| 6 | El recolector no puede aplicar las mismas reglas de apertura que el crate (PowerShell 5.1 no puede sin compilar código, que el modo restringido bloquea). Definir sus reglas propias: atributo de reanálisis, tamaño, contrato y borrar solo tras subir. | 1d |
| 7 | Escanear con Defender también el recolector y su copia en `dist\`. Si lo marca, se rediseña la sonda y su contenido no se copia a ningún otro archivo. | 1d |
| 8 | La depuración de rutas solo cubre el perfil de usuario. En rutas fuera de Windows, Program Files y ProgramData, conservar solo el nombre de archivo. | 1.0, 1a |
| 9 | La sonda `launch` solo aplica al Setup: el host abre ventana aunque reciba argumentos desconocidos. | 1d |
| 10 | "Durante una sesión ningún binario emite eventos" se acota a etapas: un pánico sí se registra. | 2 |
| 11 | Agregar la hora UTC al evento `start`: un pendiente subido días después no dice cuándo falló. | 1.0 |
| 12 | La tabla de módulos que recaptura el filtro tras `gui_init` se publica con intercambio atómico. | 1a |
| 13 | Para la acción `Run`, agregar su etiqueta fija al evento `plan_run`. | 1c |

## 14. Decisiones pendientes y fuera de alcance

Decisiones de Ernesto que no bloquean la implementación; el plan trae un valor por defecto para cada una:

- Retención de los eventos en D1. Por defecto no hay purga automática y el borrado manual queda documentado.
- Host y operador en modo `completo`. Por defecto envían arranque y etapas en cada corrida, lo que permite ver cierres sin manejador. La alternativa es `solo_fallo`, que no envía nada en corridas sanas pero pierde esos casos.
- Relay local. Por defecto no se instrumenta: corre como tarea en equipos de clientes y hoy sus fallos de ejecución no se reportan a ningún lado.

Detectado, no incluido:

- Renderizador alterno por software para equipos sin GPU. Si los eventos confirman H2, es el arreglo de fondo.
- Firmar el Setup con Authenticode. Reduce los bloqueos de H3.
- Opción para desactivar el envío de diagnóstico.
- Tablero o consulta web de los eventos.
- Guardia automática de importaciones en `validate.ps1`.
