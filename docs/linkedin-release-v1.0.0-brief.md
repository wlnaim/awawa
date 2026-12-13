# Brief para Claude — Publicación de LinkedIn: Lanzamiento de Awawa v1.0.0

Este documento reúne todo el contexto técnico, de negocio, diferenciadores, enlaces y guía visual de capturas para que Claude redacte una publicación de alto impacto en LinkedIn anunciando el **primer release oficial (`v1.0.0`) de Awawa**.

---

## 1. Qué estamos anunciando

- **Producto:** **Awawa v1.0.0** — herramienta de soporte remoto para Windows escrita **100% en Rust**, open source (Apache-2.0), con cifrado de extremo a extremo y relay ciego autoalojado.
- **Hito:** Primer release público oficial (`v1.0.0`) listo para descargar y usar:
  - Repositorio: `https://github.com/wlnaim/awawa`
  - Release `v1.0.0`: `https://github.com/wlnaim/awawa/releases/tag/v1.0.0`
  - Incluye instalador gráfico todo-en-uno (`Awawa-Setup-1.0.0.exe`), paquete portable Windows x64, binario Linux x86_64 del relay (`awawa-relay`) y scripts de aprovisionamiento en 1 comando para Google Cloud.

---

## 2. Gran avance de la versión 1.0.0 (lo nuevo frente a versiones anteriores)

1. **Acceso desatendido sin fricción (Protocolo v2, sin archivos `.rrs` ni intercambio de claves):**
   - Antes, conectar a un equipo desatendido exigía exportar e importar archivos de conexión (`.rrs`) y claves públicas Ed25519 por cada equipo.
   - Ahora, el servicio de Windows (`awawa-service`) genera un **ID permanente de 9 dígitos (`XXX-XXX-XXX`)** y una contraseña persistente (verificador **Argon2id** protegido con **DPAPI** de máquina). El técnico solo necesita el ID y la contraseña para establecer un canal E2E **SPAKE2 v2** sin mover archivos.
   - **Libreta local de estaciones:** el agente guarda alias e IDs en `%APPDATA%\Awawa\stations.txt` (sin contraseñas ni secretos) para reconectar en un clic.
2. **Relay autenticado por contraseña (`support-relay/2`, sin certificados fijados `.der`):**
   - Se eliminó la gestión manual de pines de certificado (`relay-cert.der`) y catálogos embebidos.
   - Ahora clientes y relay se autentican mutuamente mediante **SPAKE2 ligado a TLS 1.3 (`export_keying_material`)**, con 0-RTT y reanudación TLS deshabilitados. El servidor solo guarda un verificador Argon2id (`0600`, inyectado con `LoadCredential=` en systemd) y los clientes Windows protegen la contraseña con **DPAPI por máquina**.
3. **Aprovisionamiento de relay propio en 1 comando (`gcloud`):**
   - Cualquier usuario o empresa puede levantar su propio relay en Google Cloud (capa gratuita `e2-micro` en `us-east1`, costo ~\$0/mes) ejecutando `scripts/provision-relay-gcp.sh` (Cloud Shell / Linux / macOS) o `scripts/provision-relay-gcp.ps1` (Windows).
4. **Preparado para redes corporativas (`docs/relay-corporativo.md`):**
   - Documentación dedicada para administradores de sistemas cubriendo: relay 100% interno sin salida a Internet, equipos detrás de proxy corporativo (consideraciones de QUIC/UDP 4433) y relay en nube restringido por `--source-ranges` exclusivamente a IPs corporativas.

---

## 3. Beneficios clave por audiencia

### A. Para el público general, técnicos independientes y PyMEs
- **Sin licencias por asiento ni suscripciones abusivas:** open source y ejecutable con infraestructura propia desde ~\$0/mes en la capa gratuita de GCP (o en cualquier VPS/red local).
- **Instalación en minutos:** un único `Awawa-Setup-1.0.0.exe` (con interfaz gráfica y respaldo nativo Win32 si no hay GPU) instala tanto el rol *Host* como *Agente de soporte*.
- **Control y privacidad real:** en soporte bajo demanda, **nadie puede ver tu pantalla ni mover tu mouse sin tu aprobación explícita**, y un banner rojo siempre visible permite cortar la sesión al instante.
- **Acceso desatendido simple:** administra tus propios servidores o equipos familiares/de oficina con ID permanente + contraseña y libreta de estaciones, sin depender de terceros.

### B. Para empresas, mesas de ayuda y equipos de TI / Ciberseguridad
- **Soberanía total de datos y cero terceros:** el tráfico nunca pasa por servidores de un proveedor comercial; el relay es propio, ciego (no puede descifrar nada) y puede vivir **100% dentro de la red corporativa** sin salida a Internet o en la nube limitado a las IPs públicas de la empresa.
- **Seguridad verificable por construcción:**
  - Máquina de estados *Type-State* en Rust (`WaitingForRequest -> PendingLocalConsent -> ApprovedActiveSession`).
  - Doble cifrado: TLS 1.3 + SPAKE2 en el relay (`support-relay/2`) y SPAKE2 + HKDF + ChaCha20-Poly1305 extremo a extremo entre host y agente.
  - Secretos protegidos con **Argon2id + DPAPI de máquina**, sin contraseñas en línea de comandos ni en disco en claro.
  - Binarios endurecidos (`/DELAYLOAD` con restricción de búsqueda a `System32` contra *DLL hijacking*, Control Flow Guard, CRT estático, compilación reproducible con SHA-256).
- **Funciona donde otras herramientas fallan:** captura adaptativa (DXGI / WGC / GDI) probada en **servidores Windows sin GPU y dentro de sesiones RDP**, con suspensión automática ante pantallas UAC/bloqueo y *Dead-Man Switch* para liberar teclas/botones si cae la red.
- **Operación transparente:** systemd endurecido (`DynamicUser=yes`, `ProtectSystem=strict`, `LoadCredential=`), throttling por IP sin bloqueo global y auditoría sin secretos.

---

## 4. Inventario de screenshots y recursos visuales disponibles

Todos los screenshots están en el repositorio bajo `screenshots/` (capturas reales de Awawa `v1.0.0` con datos de demostración, sin exponer IPs ni contraseñas reales):

| Orden sugerido | Archivo en el repo | Qué muestra | Pie de foto sugerido |
| :---: | :--- | :--- | :--- |
| 1 | `screenshots/v1-instalador-rol.png` | Pantalla inicial de `Awawa-Setup-1.0.0.exe` (elección de rol: Recibir soporte / Dar soporte / Mantenimiento). | **Instalación guiada:** un solo ejecutable para instalar Host, Agente de soporte o reconfigurar. |
| 2 | `screenshots/v1-instalador-host.png` | Configuración del Host en `Awawa-Setup-1.0.0.exe` con dirección/contraseña del relay y **Opciones avanzadas** abiertas mostrando **Acceso desatendido** (y `.rrs` opcional). | **Configuración del Host:** relay por contraseña (sin `.der`) y servicio de acceso desatendido opcional en el mismo asistente. |
| 3 | `screenshots/v1-instalador-agente.png` | Configuración del Agente de soporte en `Awawa-Setup-1.0.0.exe` (solo dirección y contraseña del relay). | **Configuración del Agente:** listo en segundos, guardando la contraseña del relay cifrada con DPAPI. |
| 4 | `screenshots/v1-agente-conexion.png` | Consola **Awawa - Agente de Soporte** en modo **Bajo demanda** (ID, contraseña temporal, nombre del agente). | **Soporte bajo demanda:** conexión directa por ID y contraseña efímera con aprobación local obligatoria. |
| 5 | `screenshots/v1-agente-desatendido.png` | Consola **Awawa - Agente de Soporte** en modo **Equipo desatendido** con campo de **Alias** y **libreta local de estaciones guardadas**. | **Acceso desatendido v2:** conéctate solo con ID permanente y contraseña, y guarda tus estaciones en tu libreta local (sin secretos). |
| 6 | `screenshots/equipo.png` *(o `v1-host-equipo.png`)* | Ventana **Awawa - Este equipo** mostrando ID de sesión y contraseña temporal. | **Equipo asistido:** credenciales efímeras generadas con CSPRNG del sistema operativo. |
| 7 | `screenshots/aprobacion.png` | Diálogo de aprobación local con código de verificación SAS y permisos solicitados. | **Consentimiento obligatorio:** el usuario aprueba cada sesión y verifica el código SAS. |
| 8 | `screenshots/banner.png` | Banner rojo de control activo con botón de revocación inmediata. | **Control siempre visible:** revocación instantánea con exclusión geométrica. |

*(Adicionalmente existen los 4 diagramas de arquitectura en `docs/diagrams/` y la evidencia real Caribe ↔ Las Vegas en `docs/diagrams/evidencia_caribe_las_vegas.jpg`).*

---

## 5. Instrucciones sugeridas para Claude al redactar el post

- **Objetivo:** Generar una publicación de LinkedIn (y opcionalmente un guion de carrusel de 6–8 láminas usando las imágenes de la tabla anterior) que celebre el lanzamiento oficial de **Awawa v1.0.0**.
- **Tono:** Técnico pero accesible, auténtico, orientado a valor real (ingeniería aplicada, seguridad sin fricción, independencia de SaaS costosos). Evitar exageraciones vacías; respaldar cada beneficio con hechos concretos de la sección 2 y 3.
- **Estructura sugerida del post:**
  1. **Gancho (2–3 líneas):** El lanzamiento oficial de Awawa v1.0.0 — soporte remoto open source en Rust con relay propio en 1 comando y acceso desatendido sin archivos ni licencias.
  2. **Qué trae v1.0.0:** Los 3–4 hitos principales (desatendido v2 + libreta de estaciones, relay `support-relay/2` autenticado por contraseña sin pines, script GCP en 1 comando, guía corporativa).
  3. **Por qué importa para todos y para empresas:** Dos bloques cortos contrastando beneficios para usuarios/técnicos independientes vs. administradores de TI/empresas (soberanía, redes internas, proxies, RDP/sin GPU).
  4. **Llamado a la acción (CTA):** Enlace al release `https://github.com/wlnaim/awawa/releases/tag/v1.0.0`, invitación a probarlo, dar estrella en GitHub y comentar casos de uso o feedback.
- **Hashtags sugeridos:** `#RustLang #OpenSource #RemoteSupport #CyberSecurity #SysAdmin #DevOps #QUIC #GoogleCloud #WindowsInternals #InfoSec`
