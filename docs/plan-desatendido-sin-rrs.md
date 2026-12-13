# Plan: desatendido solo con ID y contraseña, y acceso al relay con contraseña

Estado: plan pendiente de aprobación. No se ha modificado código.
Fecha: 2026-12-12. Línea base: `e5094420fe73ac90d819d2212d4e6dc20b03d6d2` (rama `main`).
Revisión 4: incorpora las correcciones de las tres revisiones independientes del plan y el cambio añadido el 2026-12-12 (dirección del relay capturada a mano, contraseña de relay, retiro del catálogo). La tercera revisión no encontró defecto criptográfico ni de protocolo; rechazó por un cambio visible no declarado y por huecos de especificación, corregidos aquí. La cuarta revisión independiente aprobó esta revisión con observaciones menores, ya incorporadas.

Este documento es un artefacto de planeación sin seguimiento en git. No forma parte del cambio de código.

## 1. Pedido literal

Pedido original:

> Analiza en coordinacion con Gemini y Codex un plan de implementacion para modificar el comportamiento de Awawa en modo desatendido. El operador no debe de tener que cargar ni instalar ningun archivo rrs de ningun host en el cliente operador. Todo debe ser mediante el id de host, el cual, cuando la sesion se ejecute en modo desatendido, no debera cambiar y la contraseña de host quedara fija tal como la proporciono el usuario que instalo Awawa en el host. El comportamiento del modo asistencia remota bajo demanda esta perfecto y ha sido validado y aprobado, ese no se debe modificar pero tal como funciona el modo bajo demanda donde no es necesario intercambiar ningun archivo, asi necesito que opere el modo desatendido.
> Yo propondria que el servidor de relay reciba el contenido del archivo rrs automaticamente y lo registre en un listado de estaciones desatendidas y el operador al conectarse al relay reciba ese listado y seleccione cual estacion desea conectar, seleccione la estacion y entonces le sea solicitado el password fijado y posteriormente se proceda a la conexion.

Cambio añadido:

> Agrega un cambio mas, durante la instalacion de Awawa en la terminal, sea host u operador de soporte, el usuario debera capturar la IP y puerto del servidor de Relay que desea utilizar para las conexiones, de este modo, agregamos un parametro de seguridad mas a la configuracion de las sesiones pues el operario tiene que conocer con anticipacion esos datos. Sugiero tambien que el relay pida una contraseña fija de relay que aplique para todas las conexiones de ese servidor, la cual en combinacion con la contraseña fija de la estacion desatendida y el hecho de que el operario debe conocer la ip, puerto y contraseña del relay mas el id y contraseña fija de la estacion, eleva el nivel de complejidad para lograr una conexion no deseada.

Decisiones de Ernesto ya tomadas (2026-12-12):

1. Selección de estación: **ID + libreta local** en el operador (alias e ID, nunca la contraseña). No se implementa el listado en el relay.
2. Legado: **se conservan** el archivo `.rrs`, `--host-key` y el protocolo desatendido v1 como opción avanzada.
3. **Aceptado** que, con solo ID + contraseña, conocer el ID baste para probar contraseñas y provocar bloqueos. El texto completo de esa concesión se amplía en 4.2 y se vuelve a presentar en la sección 12.
4. La contraseña del relay aplica a **todas** las conexiones, incluido bajo demanda. El intercambio de ID + código temporal entre host y operador no cambia.
5. Se **retira el catálogo** embebido de relays. Siempre se captura IP y puerto a mano. Se conserva el relay local en el propio host.
6. La terminal verifica al relay **con la contraseña del relay** (autenticación mutua ligada a la conexión cifrada; la contraseña no viaja), sin cargar ningún archivo de certificado.
7. En el equipo del técnico la contraseña del relay se captura **en la instalación** y queda guardada cifrada. En cada conexión solo se escribe ID y contraseña de la estación.

8. **Aceptadas** las dos concesiones de seguridad de la sección 12.1 (texto ampliado del desatendido y contraseña del relay como secreto compartido recuperable por cualquier usuario local).

Las decisiones que se confirman al aprobar el plan están en la sección 12.2.

## 2. Intención

- Que un técnico se conecte a un equipo desatendido escribiendo solo su ID permanente y la contraseña fijada en la instalación, sin intercambiar ningún archivo entre host y operador.
- Que ninguna terminal pueda usar un relay sin conocer su dirección y su contraseña, y que ninguna terminal entregue un ID a un relay que no demuestre conocer esa contraseña.

## 3. Hallazgos de investigación (verificados en el repo)

Base de rutas de esta tabla: `C:\wrk\Personales\Awawa\rust-workspace\crates\`. H1 a H14 fueron confirmados de forma independiente en las dos revisiones previas del plan.

| # | Hecho | Evidencia |
|---|---|---|
| H1 | El operador solo permite el modo desatendido si arrancó con `--host-key`; la clave solo viaja en el `.rrs`. | `awawa-operator\src\app.rs` 121 y 207-216; `awawa-operator\src\relay_transport.rs` 315-326 |
| H2 | El operador elige la rama de handshake con `let unattended = host_key.is_some();`. La rama bajo demanda ocupa 329-380 de la misma función `run()`. | `awawa-operator\src\net.rs` 317 |
| H3 | En v1 la respuesta del servicio no incluye su clave pública y la contraseña viaja en claro dentro del canal cifrado tras verificar la firma. | `awawa-protocol\src\unattended_channel.rs` 58-89 y 544-582 |
| H4 | `UnattendedHello` ya lleva `protocol_version`; un servicio v1 responde `UnsupportedProtocolVersion { supported: 1 }` sin contar intento. Una prueba fija ese comportamiento. | `awawa-protocol\src\unattended_channel.rs` 477-495 y 881-905 |
| H5 | El ID del servicio (9 dígitos) y su clave se generan una sola vez en `service.identity` y nunca se sobrescriben. | `awawa-service\src\service_identity.rs`; `awawa-service\src\bin\awawa-service.rs` 558-560 |
| H6 | El verificador guarda `salt` (16 B), parámetros KDF y `dk` (32 B), privados al módulo: Argon2id (19456 KiB, t=2, p=1) y PBKDF2 legado. `VerifierKdfParams` no es serializable. | `awawa-protocol\src\unattended.rs` 25-58, 103-113, 232-238 |
| H7 | El relay solo conoce `Register`/`Lookup` por ID, sin autenticar a la terminal, y tras emparejar copia bytes. `Register` lo gana el primero que registra un ID. | `awawa-relay\src\protocol.rs` 42-49; `awawa-relay\src\server.rs` 313-425 |
| H8 | Bajo demanda usa SPAKE2 (`spake2 = 0.4.0`, `Ed25519Group`) con confirmaciones HMAC; es el patrón a imitar, en código separado. | `awawa-protocol\src\handshake.rs` 25-47, 220-226, 258, 353 |
| H9 | El servicio tiene KDF de producción reutilizable (`ServiceKdf`, `CngPbkdf2Sha256`). El instalador ya depende de `awawa-service`; host y operador no. | `awawa-service\src\kdf_argon2.rs` 70-90; `awawa-service\src\kdf_cng.rs` 94; `Cargo.toml` de cada crate |
| H10 | El instalador fuerza generar `.rrs` cuando el host es desatendido, en sus dos interfaces. | `awawa-installer\src\app.rs` 465-466 y 763-765; `awawa-installer\src\native\model.rs` 278 y 327-328 |
| H11 | El límite de intentos del servicio usa una fuente única (`"relay"`): 3 fallos seguidos bloquean 30 s (duplicando hasta 15 min) y 10 fallos en 10 min bloquean 15 min a todos. | `awawa-service\src\unattended_net.rs` 70; `awawa-protocol\src\unattended.rs` 66-71, 638-730 |
| H12 | Las pruebas e2e compilan por `#[path]` archivos de otros crates: `awawa-host\src\gate.rs`, `awawa-host\src\net.rs` y `awawa-operator\src\net.rs`. Esos archivos solo pueden depender de `awawa-protocol`, `awawa-relay` y `tokio`. | `awawa-relay\tests\e2e.rs` 13-18; `awawa-service\tests\unattended_e2e.rs` 13-19 |
| H13 | En v1 el verificador se recarga del disco al verificar. `serve` atiende un operador a la vez. | `awawa-service\src\unattended_auth.rs` 87-92; `awawa-service\src\unattended_net.rs` 403, 604-631 |
| H14 | Reinstalar un host siempre retira el servicio; con "desatendido" marcado pide la contraseña y ejecuta `Change`: rota generación y salt, conserva el ID. | `awawa-installer\src\plan.rs` 397; `awawa-installer\src\system.rs` 321-338 |
| H15 | Relay actual: ALPN `support-relay/1`, TLS 1.3, servidor sin autenticación de cliente. El cliente solo acepta el certificado fijado (`RelayPin`, `PinnedCertVerifier`). Tras conectar, el cliente abre un único flujo bidireccional y envía `Register` o `Lookup`. | `awawa-relay\src\protocol.rs` 35; `awawa-relay\src\client.rs` 89-119 y 170-188; `awawa-relay\src\server.rs` 255-281 y 313-339 |
| H16 | `quinn::Connection::export_keying_material` existe en la versión fijada (`quinn = 0.11.12`, `rustls = 0.23.46`) y delega en el exportador de TLS 1.3. | `C:\Users\Ernesto\.cargo\registry\src\index.crates.io-1949cf8c6b5b557f\quinn-0.11.12\src\connection.rs` 625 |
| H17 | Límites actuales del relay por IP: 5 `Lookup` y 30 `Register` por minuto; 10 000 registros en espera; plazo de petición 10 s. No hay límite previo a la petición. | `awawa-relay\src\server.rs` 95-108 |
| H18 | El binario del relay acepta `--bind` y `--dir`, persiste `relay-cert.der` y `relay-key.der` y rechaza una clave con permisos amplios. También se compila para Linux. | `awawa-relay\src\bin\awawa-relay.rs` 21-74; `awawa-relay\src\bin\awawa-relay\keyfile.rs`; `C:\wrk\Personales\Awawa\scripts\build-relay-linux.ps1` |
| H19 | El pin del relay (`RelayPin`, `--relay-pin`, `relay-cert.der`) aparece en 25 archivos de código (124 apariciones con el patrón `RelayPin|--relay-pin|relay-cert\.der`) de `awawa-host`, `awawa-installer`, `awawa-operator`, `awawa-relay` y `awawa-service`. | búsqueda en `C:\wrk\Personales\Awawa\rust-workspace\crates` |
| H20 | El catálogo aparece en: `C:\wrk\Personales\Awawa\relays\catalog.txt`; `awawa-protocol\src\relay_catalog.rs` y `awawa-protocol\src\lib.rs`; `awawa-installer\build.rs`, `src\main.rs`, `src\app.rs`, `src\native\model.rs`, `src\native\win.rs`; `awawa-operator\src\form.rs` (prefijo `A1/`); `C:\wrk\Personales\Awawa\scripts\package.ps1` y `C:\wrk\Personales\Awawa\scripts\Awawa-Diagnostico.ps1` (usa `--list-relays` como sonda de arranque); `C:\wrk\Personales\Awawa\docs\diagnostico.md`; diagramas de `C:\wrk\Personales\Awawa\docs\diagrams`. | búsqueda en `C:\wrk\Personales\Awawa` |
| H21 | Cuentas: `awawa-host.exe` y `awawa-operator.exe` corren como usuario estándar; el servicio como LocalSystem; el relay local como LOCAL SERVICE; el instalador elevado. `C:\Program Files\Awawa\conexion` es legible por Usuarios; `C:\ProgramData\Awawa` solo por SYSTEM y Administradores. | `awawa-installer\src\plan.rs` 17-31; `awawa-service\src\dpapi_store.rs` 32-34 |
| H22 | `awawa_service::dpapi_store::protect` y `unprotect` son públicas y cifran por máquina. | `awawa-service\src\dpapi_store.rs` 485 y 523 |
| H23 | El contrato de diagnóstico fija 18 nombres de acción del instalador, validados también por el colector desplegado. | `awawa-diag\src\contract.rs` 32-51; `awawa-diag\src\lib.rs` 267-286; `C:\wrk\Personales\Awawa\diag-collector\src\validate.js` |
| H24 | La línea de comandos del instalador solo admite la interfaz, `--list-relays` y `--dry-run`. `--dry-run` nunca recibe contraseñas. | `awawa-installer\src\main.rs` 47-173 |
| H25 | Vista bajo demanda del operador hoy, sin `--host-key`: selector "Equipo desatendido" deshabilitado y la línea "Para el modo desatendido inicie con --host-key <archivo>.". | `awawa-operator\src\app.rs` 207-229 |
| H26 | `C:\wrk\Personales\Awawa\scripts\validate.ps1` se detiene en el primer fallo. En la línea base, según la revisión independiente del 2026-12-12: `cargo deny check` falla por el aviso RUSTSEC-2026-0620 (curve25519-dalek 4.1.3 y 5.0.0) y `cargo test --workspace` falla con "os error 740" en una consola sin elevar. Con `__COMPAT_LAYER=RunAsInvoker` pasan todas las pruebas. | `C:\wrk\Personales\Awawa\scripts\validate.ps1` 26-32 |
| H27 | El relay del VPS corre bajo systemd con `DynamicUser=yes` y `StateDirectory=awawa-relay`. | `C:\wrk\Personales\Awawa\deploy\linux\awawa-relay.service` 22-26 |

### Archivos preexistentes (cambios sin commitear ajenos a este requerimiento)

Modificados: `rust-workspace/Cargo.lock`, `rust-workspace/Cargo.toml`, `awawa-host/{Cargo.toml,src/app.rs,src/main.rs,src/win.rs}`, `awawa-installer/src/{app.rs,main.rs}`, `awawa-operator/src/app.rs`, `awawa-service/{Cargo.toml,src/bin/awawa-session-agent.rs,src/bin/awawa-session-agent/banner.rs}`. Sin seguimiento: `awawa-host/src/native/`, `awawa-installer/src/native/`, `awawa-service/src/bin/awawa-session-agent/native.rs`, `docs/diagrams/`, `docs/linkedin_post_awawa.md` y este plan.

Dentro del alcance de este plan: `rust-workspace/Cargo.lock`, `awawa-service/Cargo.toml`, `awawa-host/src/main.rs`, `awawa-installer/src/app.rs`, `awawa-installer/src/main.rs`, `awawa-installer/src/native/` y `awawa-operator/src/app.rs`.

**Condición previa obligatoria (T0).** Antes de la primera edición:

1. Línea base recuperable. Una de dos: Ernesto commitea el trabajo pendiente (el diff del requerimiento queda limpio), o se guarda fuera del repo la salida de `git diff HEAD` y una copia de los archivos sin seguimiento del alcance. En ambos casos se registra el SHA-256 de **todos** los archivos sin seguimiento, también los que no deben cambiar (`awawa-host\src\native\`, `awawa-service\src\bin\awawa-session-agent\native.rs`), para poder comprobar el criterio 18.
2. Validación de línea base registrada: resultado de cada paso de `validate.ps1` ejecutado por separado, con `__COMPAT_LAYER=RunAsInvoker` (H26).
3. Lectura del texto del aviso RUSTSEC-2026-0620 en la base local de `cargo deny`. Este plan amplía el uso de SPAKE2 a un servicio expuesto a Internet. Si el aviso aplica al backend que compila el repo, la implementación no inicia y se consulta a Ernesto. La revisión independiente previa indicó que solo afecta al backend AVX-512, que la compilación estable no habilita; ese dato se confirma en este paso.

Sin T0 no se inicia la implementación.

## 4. Diseño

### 4.1 Acceso al relay con contraseña (`support-relay/2`)

El relay deja de identificarse con un certificado fijado por archivo. Terminal y relay se autentican mutuamente con la contraseña del relay mediante SPAKE2, y esa autenticación queda atada a la conexión cifrada concreta.

Conexión:

- ALPN nuevo `support-relay/2`. Un binario anterior falla en el handshake TLS.
- El cliente ya no fija certificado: acepta el certificado que presente el servidor y conserva la verificación de la firma TLS 1.3. La identidad del relay la demuestra el intercambio de contraseña.
- Los datos anticipados (0-RTT) quedan desactivados de forma explícita en cliente y servidor, y la reanudación de sesiones TLS en el cliente. La autenticación nunca se hereda entre conexiones: cada conexión QUIC hace su propio intercambio.
- Ambos extremos obtienen 32 bytes del exportador de TLS de esa conexión (etiqueta y contexto fijos del protocolo). Dos conexiones distintas dan valores distintos: un intermediario que termine TLS a cada lado no puede retransmitir el intercambio.

Intercambio, en el único flujo bidireccional y antes de cualquier `Register` o `Lookup`:

| Vuelo | Dirección | Mensaje |
|---|---|---|
| 1 | Terminal → Relay | `RelayAuthHello { client_nonce }` (32 bytes aleatorios). No revela ID ni rol. |
| 2 | Relay → Terminal | `RelayAuthChallenge { kdf, salt, spake_msg }` o `RateLimited { retry_after_secs }`. El relay usa la clave derivada que guarda; no ejecuta el KDF. |
| 3 | Terminal → Relay | `RelayAuthConfirm { spake_msg, client_confirmation }`. La terminal valida `kdf`, deriva la clave, completa SPAKE2 y confirma primero. |
| 4 | Relay → Terminal | `Authenticated { server_confirmation }` o `Rejected`. |

Reglas:

- La terminal envía `Register` o `Lookup` solo después de verificar `server_confirmation`. Un relay falso nunca recibe el ID.
- El relay no lee `Register` ni `Lookup`, no crea registros y no acepta flujos de video hasta validar el vuelo 3.
- Toda terminal (host, servicio u operador) usa el rol A de SPAKE2; el relay, el rol B. Identidades SPAKE2 propias del relay, distintas de las de bajo demanda y de las del desatendido.
- Transcript: `SHA-256(etiqueta || exportador TLS || client_nonce || lp(postcard(kdf)) || salt || lp(spake_msg del relay) || lp(spake_msg de la terminal))`. Codificación, longitudes y orden quedan fijados en el código con vectores de prueba.
- Claves de confirmación por HKDF-SHA256 con una etiqueta por dirección; confirmación = HMAC-SHA256 del transcript. Ambas se comparan en tiempo constante.
- Perfil KDF único: Argon2id con m=19456 KiB, t=2, p=1. La terminal rechaza cualquier otro perfil antes de reservar memoria. Una sola derivación a la vez por cliente, fuera del hilo de red.
- La terminal conserva en memoria la última clave derivada confirmada, asociada al `salt`, para no recalcular Argon2id en cada re-registro. Acota localmente `retry_after_secs`.
- Política de contraseña del relay: 12 a 128 caracteres, la misma del desatendido.

Límites en el relay (valores iniciales, configurables en `RelayConfig`):

- Intercambios en curso: 8 por origen (IPv4 exacta o IPv6 /64) y 128 en total; plazo total de 10 s. Un intercambio abandonado solo consume capacidad y plazo. Con el tope total alcanzado, el relay responde `RateLimited` a los intercambios nuevos hasta que se libere capacidad. Limitación declarada: unos 16 orígenes que abran y abandonen intercambios de forma sostenida pueden ocupar el tope total; es una denegación temporal nueva, sin relación con los fallos de contraseña.
- Fallos: cada vuelo 3 inválido cuenta una vez. Tras 10 fallos en un minuto, ese origen queda limitado a un intercambio cada 5 s durante un minuto.
- No hay bloqueo global por fallos: un atacante no deja sin relay a los demás orígenes.
- Los límites actuales de `Register` y `Lookup` (H17) no cambian.

Relay (servidor):

- Guarda un verificador en `relay-auth.bin`, dentro de `--dir` o en la ruta de `--auth-file`: versión, perfil KDF, `salt` y clave derivada. Nunca la contraseña.
- Subcomando `awawa-relay set-password [--dir CARPETA | --auth-file RUTA]`: lee la contraseña por la entrada estándar, aplica la política, genera `salt` nuevo y escribe el archivo de forma atómica con permisos restringidos.
- Fallo cerrado: sin verificador válido, o con permisos más amplios de lo permitido, el relay no arranca. El verificador se valida **antes** de crear o cargar la identidad TLS. Unix: archivo regular, sin enlace simbólico, sin ningún bit de "otros" y sin escritura de grupo (acepta 0600, 0400 y 0440: la credencial que entrega systemd puede mostrarse con lectura de grupo). Windows: DACL protegida con control total solo para dueño, SYSTEM y Administradores, y lectura opcional únicamente para LOCAL SERVICE.
- El verificador se lee al arrancar. Rotar la contraseña es ejecutar `set-password` y reiniciar el relay; el reinicio corta las conexiones y obliga a todas las terminales a autenticarse de nuevo.
- La identidad TLS (`relay-cert.der` y `relay-key.der`) se sigue generando y guardando como hoy. Ya nadie fija el certificado.

Terminales:

- Guardan la **contraseña** del relay, no la clave derivada: así se instala sin red y un cambio de `salt` en el relay no las invalida.
- Archivo de secreto: la contraseña cifrada con DPAPI por máquina. Su escritura y lectura viven en un módulo solo para Windows de `awawa-relay`, que usan host, operador, servicio e instalador. **`awawa-host` no añade la dependencia de `awawa-service`**: así el binario del host no ve los constructores de sesión del agente que `awawa-protocol\src\consent_fsm.rs` 478-486 reserva al servicio. Host bajo demanda: `C:\Program Files\Awawa\conexion\host-relay.secret`. Operador: `C:\Program Files\Awawa\conexion\relay.secret`. Servicio: `C:\ProgramData\Awawa\relay.secret` (solo SYSTEM y Administradores), en sustitución de `relay.pin`.
- Línea de comandos: `--relay <ip:puerto> --relay-secret <archivo>` sustituye a `--relay-pin` en `awawa-host`, `awawa-operator` y `awawa-service install`. La contraseña nunca va en argumentos, accesos directos, registros ni en el texto del plan del instalador.
- `awawa-host` y `awawa-operator` leen el archivo en `main.rs` (o `relay_transport.rs`) y pasan la credencial en su configuración de red. `net.rs` de ambos conserva sus dependencias actuales (H12).
- La reinstalación retira los archivos obsoletos: `C:\ProgramData\Awawa\relay.pin`, `C:\Program Files\Awawa\conexion\relay-cert.der` y `C:\Program Files\Awawa\conexion\host-relay-cert.der`.
- El host no tiene mensaje propio para el fallo de acceso al relay: `controller.rs`, `app.rs` y `native\` no cambian, así que una contraseña de relay incorrecta se muestra como "sin conexión con el relay" y el host reintenta cada 30 s como hoy. Esos reintentos suman fallos al origen que comparte con otros equipos tras el mismo NAT.

Concesiones de seguridad de la contraseña del relay:

- Es un secreto **compartido por todas las terminales** de ese relay. Acredita pertenencia al grupo; no acredita una estación, un técnico ni la propiedad de un ID.
- En host y operador el archivo es legible por Usuarios y el cifrado es por máquina: **cualquier usuario local de cualquier equipo con Awawa instalado puede recuperar la contraseña**. Protege frente a lectura en claro, copias del disco y traslado del archivo a otro equipo.
- Quien obtenga la contraseña, o la clave derivada guardada en el relay, puede actuar como terminal y también hacerse pasar por el relay. Aun así no ve el contenido de las sesiones: el cifrado entre host y operador no depende del relay.
- La dirección IP y el puerto no son un secreto: se observan en la red. El control real es la contraseña.
- `salt` y perfil KDF son visibles para cualquiera que conecte al puerto: permite precalcular candidatos para ese `salt`, no comprobarlos sin el relay (una conjetura por intercambio, sujeta a los límites).
- Se recomienda que la contraseña del relay y la de cada estación sean distintas; el producto no lo impone.

### 4.2 Protocolo desatendido v2: SPAKE2 sobre la clave derivada

Operador y servicio se autentican mutuamente con la contraseña de la estación, sin que viaje por la red. El secreto del SPAKE2 es `dk`, la clave derivada que el servicio ya guarda; el operador la recalcula con la contraseña, el `salt` y los parámetros que el servicio le envía.

| Vuelo | Dirección | Mensaje |
|---|---|---|
| 1 | Operador → Servicio | `UnattendedHello { protocol_version: 2, target_id, operator_display_name, operator_ephemeral }`. Misma estructura que v1; en v2 `operator_ephemeral` es un nonce aleatorio de 32 bytes. |
| 2 | Servicio → Operador | Variante nueva al final de `UnattendedHelloReply`: `DerivedKeyChallenge { kdf, salt, spake_msg }`. El servicio no ejecuta el KDF. |
| 3 | Operador → Servicio | `UnattendedPakeConfirm { spake_msg, operator_confirmation }`. El operador valida `kdf`, deriva `dk` y confirma primero. |
| 4 | Servicio → Operador | `UnattendedPakeReply::Granted { host_confirmation }` o `Rejected { retry_after_secs }`, en claro y genérico. |

Reglas:

- **Transcript**: `SHA-256(etiqueta v2 || lp(postcard(hello)) || lp(postcard(kdf)) || salt || lp(spake_msg del servicio) || lp(spake_msg del operador))`.
- **Claves**: HKDF-SHA256 con etiquetas propias para confirmación en cada dirección, canal en cada dirección, video, SAS y huella. Confirmaciones por HMAC-SHA256 del transcript en tiempo constante.
- **Separación de dominio**: identidades SPAKE2 `unattended-operator/{id:09}` y `unattended-service/{id:09}`.
- **Validación del KDF en el operador**: los parámetros recibidos pasan por una función compartida con los mismos mínimos y topes que `PasswordVerifierRecord::from_bytes`. Fuera de rango, el operador aborta sin derivar.
- **Respuestas inesperadas**: un operador v2 que reciba `Accepted` o una variante desconocida aborta.
- **Sin caída automática a v1**: el operador usa v1 únicamente cuando se inició con `--host-key`. Sin `--host-key` usa v2 y, si el servicio no lo soporta, muestra que el equipo remoto debe actualizarse.
- **Servicio dual**: el despacho por `hello.protocol_version` se hace en el servicio, fuera de `ServiceAwaitingPassword::respond`, que queda intacta con su prueba. `1` → v1 sin cambios; `2` → v2; otro valor → `UnsupportedProtocolVersion { supported: 2 }`.
- **API de dos fases**: iniciar un intento devuelve un estado pendiente (material SPAKE2 y registro fijado); concluir lo consume por valor. Límite, registro de fallo o éxito y auditoría ocurren en concluir, una sola vez. `salt` y `dk` no salen de `awawa-protocol`.
- **Revalidación al concluir**: bajo el mismo bloqueo, el servicio recarga el verificador y rechaza (genérico, sin contar intento) si el acceso ya no está habilitado con la misma generación, `salt` y `dk` fijados en el desafío.
- **Límite de intentos**: cuenta como fallo, una sola vez, una confirmación inválida. No cuentan: abandonar tras el vuelo 2, tramas malformadas ni la falta de sesión de usuario. Con la fuente bloqueada se responde `Rejected { retry_after_secs }` sin verificar.
- **Sin sesión de usuario**: comportamiento actual (rechazo genérico auditado como `AuthFailed`, sin contar intento).
- **Acceso no configurado o revocado**: desafío ficticio estable (`salt` y `dk` ficticios derivados por HKDF de la semilla de `service.identity`, perfil Argon2id de producción, SPAKE2 real), siempre `Rejected`; cuenta en el límite igual que una contraseña incorrecta. Limitación aceptada: quien consulte antes y después de una rotación ve que el `salt` cambió.
- **Auditoría**: mismos eventos que v1 (`AuthSucceeded`, `AuthFailed`, `AuthThrottled`, `VerifierRejected` para almacén rechazado). El rechazo por verificador cambiado entre desafío y confirmación se audita como `AuthFailed`.

Concesiones de seguridad (texto corregido):

- **Conocer el ID basta para probar contraseñas.** En v1, sin la clave pública del host no se podía ni formular un intento. En v2, quien conozca el ID y tenga acceso al relay puede probar una contraseña por intercambio (sujeto al límite) y provocar el bloqueo de los operadores legítimos; ese bloqueo puede sostenerse con un intento cada 15 minutos (H11).
- **Suplantación por registro.** Quien tenga acceso al relay puede registrar el ID de un host antes que él (H7) y presentarse como ese host ante el operador. No obtiene la contraseña ni la sesión, pero sí una conjetura por cada intento de conexión del operador, sin límite ni auditoría del servicio, y deja al host real sin registro mientras tanto. En v1 el suplantador no obtenía nada. Fijar la clave del host tras el primer contacto eliminaría esas conjeturas; no se implementa (sección 10).
- **Efecto de la contraseña del relay.** Con 4.1, "tener acceso al relay" exige la contraseña del relay: las dos concesiones anteriores dejan de estar al alcance de cualquiera en Internet y quedan limitadas a quien posea esa credencial (cualquier usuario de cualquier terminal instalada).
- **Enumeración de IDs** por `Register` (30 por minuto e IP): también limitada a quien posea la credencial del relay.
- **`dk` equivale a la contraseña** para autenticarse: robar el verificador exige ser SYSTEM o administrador del host.
- **`salt` y parámetros KDF visibles** para quien conozca el ID y tenga acceso al relay.
- `spake2` 0.4.0 no borra su estado interno: quedan copias de la clave derivada en memoria mientras dura el intercambio.

### 4.3 Núcleo compartido

Las primitivas (SPAKE2, transcript, HKDF, HMAC, tipo de cable del perfil KDF y su validación) viven en un módulo interno de `awawa-protocol`. Sobre él hay dos interfaces públicas tipadas y separadas: la del relay exige los 32 bytes del exportador; la del desatendido exige su `UnattendedHello`. Tipos de mensaje, identidades SPAKE2, etiquetas de transcript y de HKDF son distintos y no intercambiables. No hay una interfaz genérica con etiquetas libres.

`awawa-protocol` sigue sin depender de `argon2`: el KDF se inyecta como hoy (`PasswordKdf`). El Argon2id de la contraseña del relay vive en `awawa-relay` (portable a Linux).

### 4.4 Operador

- El modo "Equipo desatendido" queda siempre habilitado. Campos en ese modo: ID del equipo, contraseña, nombre del agente y alias opcional.
- `OperatorNetConfig` recibe el modo de forma explícita, un KDF inyectado (`Box<dyn PasswordKdf + Send>`) y la credencial del relay. Desaparece la inferencia `host_key.is_some()`. `awawa-service` (solo para `ServiceKdf`) se usa únicamente desde `relay_transport.rs` o `main.rs`. La rama bajo demanda de `net.rs` queda textualmente idéntica.
- Con `--host-key` el operador sigue usando v1 y mostrando la huella fijada. Sin `--host-key`, v2.
- Libreta local de estaciones: archivo de texto por usuario en `%APPDATA%\Awawa\`, con formato versionado. Guarda **ID y alias**; nunca contraseñas ni claves. Una estación se guarda o actualiza al autenticarse con éxito en modo desatendido. La lista solo se muestra en modo desatendido: elegir una estación rellena el ID y enfoca la contraseña; un botón permite quitarla. Alias saneado con la regla del nombre del agente; tope de entradas (al llenarse no se guarda la nueva y se avisa); escritura atómica; un archivo ilegible se ignora sin impedir conectar. La libreta no se retira al desinstalar.
- El formulario sigue aceptando e ignorando un prefijo opcional de relay en el ID (`A1/...`), con un análisis local en `form.rs` que no depende del catálogo. La validación de bajo demanda no cambia y la prueba `accepts_optional_relay_prefix_in_session_id` se conserva.
- Errores nuevos de acceso al relay, solo en el operador: contraseña del relay incorrecta, relay que no demuestra conocerla, relay de versión anterior y límite de intentos.

### 4.5 Instalador (dos interfaces y `--dry-run`)

Host:

- Fuente del relay: **servidor de relay** (IP y puerto capturados a mano) o **relay en este equipo**. Desaparece "Servidor de la lista" y la carga de `relay-cert.der`.
- Contraseña del relay obligatoria en ambos casos, con el mismo patrón de captura enmascarada de la contraseña desatendida. Con relay en este equipo, es la contraseña que tendrá ese relay.
- Relay en este equipo: el instalador escribe `C:\ProgramData\Awawa-Relay\relay-auth.bin` con la función de la biblioteca del relay y una DACL que solo permite leer a LOCAL SERVICE además de SYSTEM y Administradores. La espera de `relay-cert.der` se conserva como señal de arranque: como el relay valida el verificador antes de crear la identidad, en una instalación nueva el archivo solo aparece si el relay arrancó. En una reinstalación el archivo ya existe y la señal no detecta un relay que no arrancó (igual que hoy).
- Escribe `host-relay.secret`, crea el acceso directo con `--relay-secret` e instala el servicio con `awawa-service.exe install --relay <dirección> --relay-secret "<ruta>"`.
- El `.rrs` deja de ser obligatorio en todos los casos: solo se genera si se marca "Exportar archivo de conexion".
- Pantalla final: dirección del relay, ID permanente con formato `XXX-XXX-XXX` cuando hay desatendido, y la indicación de compartir con el técnico dirección, contraseña del relay, ID y contraseña de la estación por un canal seguro.

Operador:

- Captura obligatoria de IP y puerto y de la contraseña del relay. Escribe `relay.secret` y el acceso directo con `--relay-secret`.
- Opciones avanzadas conservadas: importar `.rrs` (rellena la dirección y, si la trae, la clave del host) y clave del host manual. La contraseña del relay se teclea siempre.

Común:

- Formato `.rrs` nuevo `Awawa-Conexion 2`: `relay`, y opcionales `host-id` y `host-key`. Sin pin y nunca con contraseñas. El lector acepta también la versión 1 ignorando su pin.
- `--dry-run`: `--host [--unattended] [--autostart] (--relay <ip:puerto> | --ip <IPv4|nombre>) [--out <archivo.rrs>]` y `--operator (--relay <ip:puerto> [--host-key <archivo>] | --connection <archivo.rrs>)`. Se conserva `--uninstall [--remove-data]`. Se retiran `--list-relays`, `--relay-id` y `--relay-pin`.
- Dirección del relay: se valida con la regla actual (`validate_addr`), que acepta IP o nombre con puerto. No se restringe ni se amplía.
- La contraseña del relay llega al ejecutor aparte, como hoy la desatendida (`system::Secrets`); ninguna acción del plan la contiene.
- El contrato de diagnóstico no cambia (H23): las acciones nuevas se informan con nombres ya existentes del contrato.
- La desinstalación retira los archivos nuevos con las mismas reglas actuales.

### 4.6 Retiro del catálogo

Se eliminan `C:\wrk\Personales\Awawa\relays\catalog.txt`, `relay_catalog.rs` y sus exportaciones, la comprobación de `build.rs` y de `package.ps1`, y las opciones de catálogo en las dos interfaces y en la línea de comandos. El formulario del operador sigue tolerando e ignorando el prefijo de relay en el ID, como hoy (4.4). `Awawa-Diagnostico.ps1` pasa a usar `--dry-run --uninstall` como sonda de arranque sin interfaz. Los documentos históricos de planes anteriores no se editan.

### 4.7 Lo que cambia y lo que no cambia en bajo demanda

No cambia:

- `awawa-protocol\src\handshake.rs` y `awawa-protocol\src\consent_fsm.rs`.
- En `awawa-host`: `gate.rs`, `controller.rs`, `app.rs`, `win.rs`, la carpeta `native\` y la lógica de sesión, consentimiento, video y entrada.
- La rama bajo demanda de `awawa-operator\src\net.rs` (textualmente idéntica) y los campos, etiquetas, validación y flujo del formulario bajo demanda.
- El intercambio de ID efímero + código temporal y todo lo que ocurre después de emparejar.

Cambia (consecuencia directa de las decisiones 4 a 7 y del pedido original):

1. El acceso al relay de host y operador: `support-relay/2` con contraseña, `--relay-secret` en lugar de `--relay-pin`.
2. En la vista del operador, el selector "Equipo desatendido" pasa a estar siempre habilitado.
3. En la vista del operador desaparece la línea "Para el modo desatendido inicie con --host-key <archivo>.", que dejaría de ser cierta.
4. Mensajes de error nuevos en el operador cuando falla el acceso al relay. El host no tiene mensajes nuevos (4.1).
5. Las pantallas del instalador (4.5).

### 4.8 Otros elementos que no cambian

- Protocolo desatendido v1 y `--host-key`. Formato del verificador y de `service.identity`.
- Contrato de diagnóstico y colector desplegado.
- Límites de `Register` y `Lookup` del relay, tabla de registros y puente de bytes.

## 5. Criterios de aceptación

1. Un operador instalado con dirección y contraseña del relay, sin `.rrs` ni `--host-key`, establece una sesión desatendida con solo ID + contraseña contra un host actualizado.
2. Un verificador existente (Argon2id o PBKDF2) autentica por v2 sin cambio de formato, comprobado con el KDF real.
3. El ID del host no cambia entre reinicios ni al reinstalar. Lo cubre la prueba existente de `service_identity.rs`; ningún paso toca ese archivo.
4. La contraseña de la estación y `dk` nunca aparecen en el cable en v2; una contraseña incorrecta produce un rechazo genérico y cuenta un intento; tres fallos devuelven `retry_after`.
5. Alterar `salt`, parámetros, mensajes SPAKE2, ID o nombre hace fallar la confirmación del desatendido.
6. Operador con `--host-key` conecta por v1 contra servicio nuevo. Operador sin `--host-key` contra servicio v1 recibe un mensaje claro de actualización, sin intentar v1.
7. Una rotación o revocación de la contraseña entre el desafío y la confirmación produce rechazo, no sesión.
8. La estación (ID y alias) se guarda en la libreta tras la primera autenticación y puede elegirse después; el archivo no contiene contraseñas.
9. El instalador no exige `.rrs` en ningún caso y muestra el ID permanente al terminar.
10. El relay rechaza a toda terminal sin la contraseña correcta antes de leer `Register` o `Lookup` y sin crear registros. Un cliente con ALPN `support-relay/1` falla en el handshake.
11. Una terminal no envía su ID a un relay que no demuestre conocer la contraseña. Un intermediario que termine TLS a ambos lados y retransmita el intercambio hace fallar las dos confirmaciones.
12. La contraseña del relay y su clave derivada nunca aparecen en el cable, en argumentos, en accesos directos, en el texto de `--dry-run`, en registros ni en el `.rrs`.
13. El relay no arranca sin verificador válido o con permisos amplios. `set-password` lee de la entrada estándar y rechaza contraseñas fuera de 12 a 128 caracteres.
14. Los fallos de un origen limitan solo a ese origen; otro origen autentica con normalidad. No hay bloqueo global.
15. Instalador, en sus dos interfaces y en `--dry-run`: sin catálogo; dirección y contraseña del relay obligatorias en host (externo o local) y operador; paridad entre interfaces.
16. Catálogo retirado: sin referencias en código ni scripts a `relay_catalog`, `embedded_catalog`, `parse_routed_session_id`, `--list-relays`, `--relay-id` ni `catalog.txt`.
17. Pin retirado: sin referencias en código a `RelayPin`, `PinnedCertVerifier` ni `--relay-pin`.
18. Bajo demanda: los archivos de la lista "No cambia" de 4.7 sin diferencias respecto a la línea base (más allá de los cambios preexistentes); las aserciones de los casos bajo demanda existentes en `awawa-relay\tests\e2e.rs` no cambian (solo los ayudantes compartidos); las únicas diferencias visibles son las cinco de 4.7.
19. El contrato de diagnóstico conserva sus 18 nombres y la sonda de `Awawa-Diagnostico.ps1` funciona con `--dry-run --uninstall`.
20. `awawa-host` no depende de `awawa-service`: su `Cargo.toml` no cambia por este requerimiento.
21. El perfil KDF reducido de pruebas solo existe bajo `#[cfg(any(test, feature = "test-support"))]`; `cargo build --workspace` no lo compila.

## 6. Pasos de implementación

Los pasos van **en secuencia**. Comparten `Cargo.lock` y carpeta `target`, y varios se compilan entre sí (H12). Cada paso valida solo sus crates; un fallo en un crate ajeno aún no migrado se reporta, no se corrige.

**T0. Línea base** (sección 3). Fuera del repo.

**T1. Protocolo** — depende de T0.

```
C:\wrk\Personales\Awawa\rust-workspace\crates\awawa-protocol\src\pake_core.rs        (nuevo, interno)
C:\wrk\Personales\Awawa\rust-workspace\crates\awawa-protocol\src\relay_auth.rs       (nuevo)
C:\wrk\Personales\Awawa\rust-workspace\crates\awawa-protocol\src\unattended_pake.rs  (nuevo)
C:\wrk\Personales\Awawa\rust-workspace\crates\awawa-protocol\src\unattended.rs
C:\wrk\Personales\Awawa\rust-workspace\crates\awawa-protocol\src\unattended_channel.rs
C:\wrk\Personales\Awawa\rust-workspace\crates\awawa-protocol\src\lib.rs
```

Núcleo compartido; máquinas de estado del acceso al relay (terminal y relay) y del desatendido v2 (operador y servicio); variante `DerivedKeyChallenge`; tipo de cable del perfil KDF y validación; API de dos fases en `UnattendedAuthenticator`; desafío ficticio. Los módulos nuevos exponen la generación del `salt` y del nonce que necesita el relay (`fill_os_random` de `credentials.rs` es interno al crate y ese archivo no se toca). No toca `relay_catalog.rs`. Validación: `cargo test -p awawa-protocol`.

**T2. Relay** — depende de T1.

```
C:\wrk\Personales\Awawa\rust-workspace\crates\awawa-relay\Cargo.toml
C:\wrk\Personales\Awawa\rust-workspace\crates\awawa-relay\src\auth.rs                (nuevo)
C:\wrk\Personales\Awawa\rust-workspace\crates\awawa-relay\src\secret_file.rs         (nuevo, solo Windows)
C:\wrk\Personales\Awawa\rust-workspace\crates\awawa-relay\src\protocol.rs
C:\wrk\Personales\Awawa\rust-workspace\crates\awawa-relay\src\server.rs
C:\wrk\Personales\Awawa\rust-workspace\crates\awawa-relay\src\client.rs
C:\wrk\Personales\Awawa\rust-workspace\crates\awawa-relay\src\identity.rs
C:\wrk\Personales\Awawa\rust-workspace\crates\awawa-relay\src\limiter.rs
C:\wrk\Personales\Awawa\rust-workspace\crates\awawa-relay\src\lib.rs
C:\wrk\Personales\Awawa\rust-workspace\crates\awawa-relay\src\bin\awawa-relay.rs
C:\wrk\Personales\Awawa\rust-workspace\crates\awawa-relay\src\bin\awawa-relay\keyfile.rs
C:\wrk\Personales\Awawa\rust-workspace\crates\awawa-relay\tests\relay_integration.rs
C:\wrk\Personales\Awawa\rust-workspace\Cargo.lock
```

ALPN `support-relay/2`; cliente sin pin; exportador TLS; intercambio antes de `Register`/`Lookup`; límites; formato y lectura del verificador; Argon2id de la contraseña del relay; `set-password`; `--auth-file`; fallo cerrado; credencial en `RelayClient::new`; archivo de secreto de las terminales (DPAPI por máquina, con el mismo patrón de llamadas que `awawa-service\src\dpapi_store.rs` 485-540). En pruebas, un perfil KDF reducido que solo existe bajo `#[cfg(any(test, feature = "test-support"))]`. Validación: `cargo test -p awawa-relay --lib --bins --test relay_integration` y `cargo clippy -p awawa-relay --lib --bins --test relay_integration -- -D warnings`. El archivo `e2e.rs` se adapta en T4; desde T4 la validación de `awawa-relay` usa `--all-targets`.

**T3. Servicio y host** — depende de T2.

```
C:\wrk\Personales\Awawa\rust-workspace\crates\awawa-service\Cargo.toml               (solo dev-dependencies)
C:\wrk\Personales\Awawa\rust-workspace\crates\awawa-service\src\lib.rs               (solo el comentario de la línea 19, que menciona el certificado fijado)
C:\wrk\Personales\Awawa\rust-workspace\crates\awawa-service\src\relay_config.rs
C:\wrk\Personales\Awawa\rust-workspace\crates\awawa-service\src\unattended_net.rs
C:\wrk\Personales\Awawa\rust-workspace\crates\awawa-service\src\unattended_auth.rs
C:\wrk\Personales\Awawa\rust-workspace\crates\awawa-service\src\bin\awawa-service.rs
C:\wrk\Personales\Awawa\rust-workspace\crates\awawa-service\tests\unattended_e2e.rs
C:\wrk\Personales\Awawa\rust-workspace\crates\awawa-host\src\main.rs
C:\wrk\Personales\Awawa\rust-workspace\crates\awawa-host\src\net.rs
C:\wrk\Personales\Awawa\rust-workspace\crates\awawa-host\src\transport.rs            (solo comentarios de uso)
C:\wrk\Personales\Awawa\rust-workspace\Cargo.lock
```

Servicio: almacén `relay.addr` + `relay.secret` usando el archivo de secreto de `awawa-relay`; retiro de `relay.pin`; `install --relay --relay-secret`; arranque de red con credencial; despacho por versión en `serve`; operaciones v2 con recarga, revalidación y auditoría. En `Cargo.toml` solo se añade `awawa-relay` con la feature `test-support` en dev-dependencies, para que `unattended_e2e.rs` (22 pruebas que crean `RelayClient`) use el perfil KDF reducido. Host: `--relay-secret` leído en `main.rs` con el módulo de `awawa-relay`, credencial en `HostNetConfig`. Validación: `cargo test -p awawa-service -p awawa-host` y `cargo clippy -p awawa-service -p awawa-host --all-targets -- -D warnings`.

**T4. Operador y pruebas e2e del relay** — depende de T3.

```
C:\wrk\Personales\Awawa\rust-workspace\crates\awawa-operator\Cargo.toml
C:\wrk\Personales\Awawa\rust-workspace\crates\awawa-operator\src\main.rs
C:\wrk\Personales\Awawa\rust-workspace\crates\awawa-operator\src\net.rs
C:\wrk\Personales\Awawa\rust-workspace\crates\awawa-operator\src\relay_transport.rs
C:\wrk\Personales\Awawa\rust-workspace\crates\awawa-operator\src\app.rs
C:\wrk\Personales\Awawa\rust-workspace\crates\awawa-operator\src\form.rs
C:\wrk\Personales\Awawa\rust-workspace\crates\awawa-operator\src\stations.rs         (nuevo)
C:\wrk\Personales\Awawa\rust-workspace\crates\awawa-relay\tests\e2e.rs
C:\wrk\Personales\Awawa\rust-workspace\Cargo.lock
```

Modo explícito, KDF inyectado y credencial del relay; handshake v2; modo desatendido siempre habilitado; libreta; `--relay-secret`; análisis local del prefijo opcional del ID en `form.rs` (se acepta e ignora, sin catálogo, con la misma regla de `validate_relay_id` de `relay_catalog.rs` 346-357 y sus casos de prueba 514-528 trasladados a `form.rs`: `a1 / 987 654 321` se acepta; `/123-456-789`, `A1/12345` y `A1/123/456-789` se rechazan); adaptación de los ayudantes de `e2e.rs` y casos nuevos. Validación: `cargo test -p awawa-operator -p awawa-relay` y `cargo clippy -p awawa-operator -p awawa-relay --all-targets -- -D warnings`.

**T5. Instalador** — depende de T3.

```
C:\wrk\Personales\Awawa\rust-workspace\crates\awawa-installer\Cargo.toml
C:\wrk\Personales\Awawa\rust-workspace\crates\awawa-installer\build.rs
C:\wrk\Personales\Awawa\rust-workspace\crates\awawa-installer\src\main.rs
C:\wrk\Personales\Awawa\rust-workspace\crates\awawa-installer\src\app.rs
C:\wrk\Personales\Awawa\rust-workspace\crates\awawa-installer\src\native\model.rs
C:\wrk\Personales\Awawa\rust-workspace\crates\awawa-installer\src\native\win.rs
C:\wrk\Personales\Awawa\rust-workspace\crates\awawa-installer\src\native\worker.rs
C:\wrk\Personales\Awawa\rust-workspace\crates\awawa-installer\src\plan.rs
C:\wrk\Personales\Awawa\rust-workspace\crates\awawa-installer\src\system.rs
C:\wrk\Personales\Awawa\rust-workspace\crates\awawa-installer\src\real.rs
C:\wrk\Personales\Awawa\rust-workspace\crates\awawa-installer\src\cmdline.rs
C:\wrk\Personales\Awawa\rust-workspace\crates\awawa-installer\src\connection.rs
C:\wrk\Personales\Awawa\rust-workspace\crates\awawa-installer\src\paths.rs
C:\wrk\Personales\Awawa\rust-workspace\Cargo.lock
```

Todo 4.5. El instalador añade `awawa-relay` como dependencia (verificador del relay local y archivo de secreto). `relay-auth.bin` se crea ya con su DACL protegida, nunca se escribe primero y se restringe después: la carpeta hereda lectura para Usuarios. Validación: `cargo test -p awawa-installer` con `__COMPAT_LAYER=RunAsInvoker` y `cargo clippy -p awawa-installer --all-targets -- -D warnings`.

**T6. Retiro final, scripts, despliegue y documentación** — depende de T4 y T5.

```
C:\wrk\Personales\Awawa\relays\catalog.txt                                            (eliminar)
C:\wrk\Personales\Awawa\rust-workspace\crates\awawa-protocol\src\relay_catalog.rs    (eliminar)
C:\wrk\Personales\Awawa\rust-workspace\crates\awawa-protocol\src\lib.rs
C:\wrk\Personales\Awawa\scripts\package.ps1
C:\wrk\Personales\Awawa\scripts\Awawa-Diagnostico.ps1
C:\wrk\Personales\Awawa\deploy\linux\awawa-relay.service
C:\wrk\Personales\Awawa\docs\relay-publico.md
C:\wrk\Personales\Awawa\docs\diagnostico.md
C:\wrk\Personales\Awawa\README.md
```

Unidad systemd: `LoadCredential=relay-auth:/etc/awawa-relay/relay-auth.bin` y `ExecStart=/usr/local/bin/awawa-relay --dir /var/lib/awawa-relay --auth-file %d/relay-auth`. La guía documenta además la unidad de respaldo: `User=` fijo en lugar de `DynamicUser` y el verificador con modo 0600 de ese usuario dentro de `--dir`. Guía del relay reescrita (contraseña en lugar de pin; rotación; ensayo y corte). Validación: la completa de la sección 8.

## 7. Pruebas

- **T1**: vectores fijos de transcript de ambos protocolos; ida y vuelta del acceso al relay; exportador distinto en cada extremo → fallan las dos confirmaciones; perfil KDF distinto del de producción rechazado antes de derivar; confirmaciones falsificadas, intercambiadas entre direcciones y repetidas; tramas fuera de orden; mensajes de un protocolo presentados al otro no validan. Desatendido v2: ida y vuelta con Argon2id y PBKDF2; contraseñas UTF-8 no ASCII; parámetros fuera de rango; manipulación de cada campo; operador que recibe `Accepted` o una variante desconocida aborta; desafío ficticio con la misma forma y el mismo patrón de `retry_after`; límite de intentos; ni contraseña ni `dk` en los bytes; regresión de v1 y de `handshake.rs`, incluida la prueba de `unattended_channel.rs` 881-905.
- **T2**: autenticación correcta permite `Register`/`Lookup` y el puente; contraseña incorrecta → `Rejected`, sin registro creado y contado una vez; cliente que envía `Register` sin autenticarse → rechazado; ALPN `support-relay/1` → falla el handshake; intermediario que termina TLS y retransmite → fallo y el cliente no envía el ID; relay falso sin la contraseña → el cliente aborta sin enviar el ID; límites con reloj manual (un origen limitado, otro no; abandonos no cuentan como fallo; recuperación al avanzar el reloj); muchas conexiones legítimas del mismo origen no disparan el límite de fallos; ni contraseña ni clave derivada en los bytes observados; binario: fallo cerrado sin verificador, con verificador corrupto y con permisos amplios (Unix y Windows); en Unix se aceptan 0600, 0400 y 0440 y se rechazan escritura de grupo, cualquier bit de "otros" y enlaces simbólicos; aceptación de lectura para LOCAL SERVICE; el verificador se valida antes de crear la identidad; `set-password` por entrada estándar y política de longitud; tope total de intercambios alcanzado → `RateLimited`; archivo de secreto de las terminales (ida y vuelta, archivo corrupto, sin la contraseña en claro en el disco).
- **T3**: almacén del servicio con `relay.secret` (cifrado, permisos, rechazo de ACL insegura) sin afectar `unattended.verifier` ni `service.identity`; `install` con y sin relay; flujo v2 completo con agente; contraseña cambiada o revocada entre desafío y confirmación → rechazo sin sesión y sin contar intento; cambio durante la sesión → la revalidación la termina; sin sesión de usuario; coexistencia v1 y v2; versión desconocida; interoperabilidad con `ServiceKdf` real (vector PBKDF2 heredado y un registro Argon2id); host: `--relay` y `--relay-secret`, archivo ilegible o corrupto.
- **T4**: desatendido sin `--host-key` inicia v2 y con `--host-key` sigue v1; libreta (alta, actualización de alias, quitar, tope, archivo corrupto, sin secretos); lista visible solo en modo desatendido; formulario bajo demanda con los mismos campos, etiquetas y validación, incluida la prueba existente del prefijo opcional del ID. `e2e.rs`: sesión v2 completa con KDF falso; contraseña incorrecta; `retry_after`; servicio v1 con operador sin `--host-key`; credencial de relay errónea en host y en operador; los casos v1 y bajo demanda existentes con sus aserciones intactas.
- **T5**: plan de host con relay externo y con relay local (verificador con su DACL, secreto, acceso directo, servicio); plan de operador; `.rrs` versión 2 y lectura de versión 1; ningún secreto en acciones, accesos directos ni texto de `--dry-run`; sin `.rrs` forzado; pantalla final con ID; paridad entre las dos interfaces; línea de comandos sin opciones de catálogo; contrato de diagnóstico con 18 nombres.
- **T6**: `C:\wrk\Personales\Awawa\scripts\Test-AwawaDiagnostico.ps1` y la sonda nueva; compilación Linux del relay.

## 8. Validación

Precondición: consola elevada o variable `__COMPAT_LAYER=RunAsInvoker` (H26).

Por paso, desde `C:\wrk\Personales\Awawa\rust-workspace`: los comandos exactos de `cargo test` y `cargo clippy` escritos en cada paso de la sección 6. En T2 no se usa `--all-targets` porque `e2e.rs` todavía compila archivos sin migrar.

Tras T6, validación completa:

```powershell
$env:__COMPAT_LAYER = 'RunAsInvoker'; powershell -NoProfile -ExecutionPolicy Bypass -File C:\wrk\Personales\Awawa\scripts\validate.ps1
```

`validate.ps1` se detiene en `cargo deny check` por el aviso preexistente (H26). Por eso cada paso del script se ejecuta además por separado y el criterio es: **ningún fallo nuevo respecto a la línea base registrada en T0**. No se modifica `deny.toml` ni la dependencia afectada (sección 12).

Además:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File C:\wrk\Personales\Awawa\scripts\build-relay-linux.ps1
```

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File C:\wrk\Personales\Awawa\scripts\package.ps1
```

Pruebas Unix del relay (permisos del verificador y de la clave): `build-relay-linux.ps1` solo compila, así que se ejecutan una vez en la misma imagen Docker, con el workspace montado en solo lectura: `cargo test -p awawa-relay --lib --bins --locked --target-dir /tmp/target`.

- `Cargo.lock` debe quedar actualizado: `package.ps1` compila con `--locked`.
- No-regresión de bajo demanda: los archivos de la lista "No cambia" de 4.7 no aparecen en `git diff --stat` más allá de los cambios preexistentes.
- Búsquedas de los criterios 16 y 17 sin resultados en código y scripts.

Prueba manual en equipos reales, antes de dar por cerrado el despliegue: relay del VPS con contraseña; host bajo demanda y operador actualizados entre sí; host desatendido con ID + contraseña; relay local en un host; terminal con contraseña de relay incorrecta.

## 9. Despliegue y reversión

Es un **día de corte**: al actualizar el relay, toda terminal anterior deja de conectar hasta reinstalarse.

**La reinstalación es presencial.** Tras el corte ningún equipo anterior es alcanzable por Awawa, y aun con un relay paralelo no se puede reinstalar por una sesión de Awawa: la reinstalación retira el servicio y pide elevación. Cada host, incluidos los desatendidos, se reinstala en persona o con otra herramienta.

1. Respaldar en el VPS `relay-cert.der`, `relay-key.der` y el binario actual. Comprobar la versión de systemd: la unidad principal usa `LoadCredential` y el especificador `%d`, que requieren systemd 250 o superior; con una versión menor (por ejemplo Ubuntu 22.04, systemd 249) se usa directamente la unidad de respaldo.
2. **Ensayo previo en el VPS, en un puerto paralelo**, sin tocar el relay en uso: arrancar el binario nuevo con la unidad nueva y el verificador creado con `set-password`, y confirmar en el registro que arranca y autentica una terminal de prueba. Si el relay rechaza los permisos de la credencial de systemd o la versión no alcanza, usar la unidad de respaldo (`User=` fijo, verificador 0600).
3. Corte: instalar el binario y la unidad en el puerto definitivo; reiniciar y revisar el registro del servicio.
4. Reinstalar cada host capturando dirección y contraseña del relay. En hosts desatendidos el instalador pide de nuevo la contraseña de la estación (H14): puede ser la misma; el ID se conserva.
5. Reinstalar cada operador capturando dirección y contraseña del relay.

Alternativa sin corte: levantar el relay nuevo en otro puerto, migrar terminales y apagar el anterior. No hay caída automática a `support-relay/1`.

Consecuencias que se declaran:

- Un operador instalado con clave de host (`.rrs` con clave o `--host-key`) queda en v1 y fijado a ese host. Para usar ID + contraseña con cualquier host se instala sin clave.
- Cambiar después la dirección o la contraseña del relay en una terminal exige reinstalarla.
- Rotar la contraseña del relay exige reinstalar todas las terminales, también en persona.

Reversión: no cambia ningún formato persistido del host (`unattended.verifier`, `service.identity`). Volver al relay anterior (binario y unidad respaldados; la identidad TLS no se toca) y reinstalar los paquetes anteriores restaura el comportamiento previo. Los archivos `relay.secret` y `relay-auth.bin` quedan sin uso y la desinstalación los retira.

## 10. Fuera de alcance (detectado, no se implementa)

- Fijar la clave del host tras el primer contacto y avisar si cambia.
- Directorio de estaciones en el relay.
- Credenciales de relay por terminal o por técnico, y revocación individual.
- Probar la conexión al relay desde el instalador.
- Impedir que la contraseña del relay y la de la estación sean iguales.
- Cambiar dirección o contraseña del relay sin reinstalar.
- Rechazo indistinguible cuando no hay usuario con sesión iniciada.
- `start_network` de un solo intento y silencioso en el servicio.
- Errores del agente de sesión colapsados en un único mensaje.
- Límite de intentos del servicio con fuente única.
- Disposición del aviso RUSTSEC-2026-0620.
- Diagramas de `C:\wrk\Personales\Awawa\docs\diagrams` y `C:\wrk\Personales\Awawa\docs\linkedin_post_awawa.md`: quedarán desactualizados.
- Planes históricos en `C:\wrk\Personales\Awawa\docs\plan-diagnostico-remoto.md`.

## 11. Riesgos y supuestos

- Supuesto: el VPS tiene systemd 250 o superior; si no, se usa la unidad de respaldo. Se comprueba en el paso 1 del despliegue. La versión exacta en que systemd añadió `%d` se confirma en la guía al escribirla.
- Supuesto: el archivo de credencial que entrega systemd cumple la comprobación de permisos del relay (0400 del usuario del servicio, o 0440 con ACL según la versión). Solo se puede verificar en el VPS: lo cubre el ensayo previo del despliegue, con la unidad de respaldo como alternativa.
- Supuesto: añadir `awawa-service` como dependencia del operador (por `ServiceKdf`) es aceptable en tamaño de binario, como ya ocurre en el instalador. Activa en el operador la feature `session-agent` de `awawa-protocol`; el host no la recibe.
- Riesgo: el archivo de secreto añade en `awawa-relay` llamadas directas a DPAPI, duplicando el patrón de `awawa-service\src\dpapi_store.rs`. Se acepta para no acoplar el host al servicio.
- Riesgo: el cambio toca siete crates, scripts y despliegue; el paso T5 es el más extenso (dos interfaces).
- Riesgo: la seguridad del desatendido depende de la contraseña de la estación, del límite de intentos y de la contraseña compartida del relay (concesiones de 4.1 y 4.2).
- Riesgo: Argon2id en compilación de depuración es lento; las pruebas de `awawa-relay` y de `awawa-service` usan el perfil reducido de `test-support`.
- Riesgo: el aviso RUSTSEC-2026-0620 afecta a la curva de SPAKE2; T0 confirma su aplicabilidad antes de iniciar.
- Aprobar este plan no certifica el código resultante: la revisión final se hace sobre el diff.

## 12. Decisiones de Ernesto

### 12.1 Concesiones de seguridad aceptadas por Ernesto (2026-12-12)

A. **Concesiones ampliadas del desatendido (4.2): aceptadas.** Quien tenga la contraseña del relay y conozca un ID puede probar contraseñas de esa estación, sostener el bloqueo de los operadores legítimos y registrar ese ID antes que el host para obtener una conjetura por cada intento de conexión del técnico. No se añade la fijación de la clave del host.

B. **Contraseña del relay como secreto compartido (4.1): aceptada.** Cualquier usuario local de cualquier equipo con Awawa instalado, incluidos los equipos asistidos, puede recuperarla. Se guarda cifrada por máquina.

### 12.2 Se confirman al aprobar el plan

Aprobar el plan equivale a aceptar estas opciones. Cualquiera puede cambiarse antes de implementar.

1. **Cambios visibles en bajo demanda (4.7).** Los cinco enumerados; el intercambio, la validación del formulario y la sesión no cambian.
2. **Día de corte y reinstalación presencial (sección 9).** Todos los equipos se reinstalan en persona o con otra herramienta; en hosts desatendidos se vuelve a teclear la contraseña de la estación.
3. **Rotar o cambiar la contraseña o la dirección del relay exige reinstalar todas las terminales (sección 9).**
4. **Operador con clave de host queda en v1 y fijado a ese host (sección 9).**
5. **Formato `.rrs` versión 2 sin pin (4.5).**
6. **Relay en este equipo: su contraseña se captura en la misma pantalla de instalación (4.5).**
7. **Política de la contraseña del relay: 12 a 128 caracteres,** la misma del desatendido. No se pidió de forma expresa.
8. **El host no distingue "contraseña del relay incorrecta" de "sin conexión con el relay" (4.1),** porque su interfaz no cambia.
9. **Validación con el criterio "sin fallos nuevos respecto a la línea base" (sección 8),** sin tocar `deny.toml` ni la dependencia del aviso.
10. **T0:** respaldo fuera del repo, salvo que Ernesto prefiera commitear antes el trabajo pendiente.
11. **Botón para quitar una estación de la libreta (4.4).** Adición menor no citada en el pedido.
12. **Estrategia de corte:** directa sobre el puerto actual, o puerto paralelo durante la migración. En ambos casos con ensayo previo en un puerto paralelo.
