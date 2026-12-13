# Publicación de LinkedIn — Awawa (Soporte Remoto en Rust)

> **Sugerencia de orden de imágenes para el carrusel de LinkedIn:**
> 1. `docs/diagrams/evidencia_caribe_las_vegas.jpg` *(Portada / prueba real funcionando Caribe ↔ Las Vegas)*
> 2. `docs/diagrams/Awawa_Installer_Flow.png` *(Cómo se instala en 2–3 clics)*
> 3. `docs/diagrams/Awawa_Host_Flow.png` *(Equipo asistido + captura adaptativa RDP/sin GPU + consentimiento)*
> 4. `docs/diagrams/Awawa_Relay_Flow.png` *(Relay ciego QUIC en Linux/GCP)*
> 5. `docs/diagrams/Awawa_Operator_Flow.png` *(Consola y visor del agente de soporte)*

---

## Texto listo para publicar en LinkedIn

¿Cómo construir una herramienta de soporte remoto segura desde cero en **Rust** y controlar un servidor Windows en **Las Vegas** desde una estación en el **Caribe**, atravesando NAT, Remote Desktop y máquinas sin GPU… con un costo de infraestructura cercano a **\$0/mes**?

Les comparto el recorrido técnico detrás de **Awawa**, un sistema de soporte remoto para Windows escrito 100% en Rust, junto con los 4 *Technical Service Blueprints* que documentan su arquitectura extremo a extremo (Instalador, Host, Relay Público y Frente de Soporte).

### El objetivo: seguridad de nivel ingeniería con fricción cero para el usuario
Muchas herramientas de soporte remoto obligan a elegir entre simplicidad o control real sobre la seguridad. En Awawa queríamos ambas:
- **2–3 clics para empezar:** el usuario ejecuta `Awawa-Setup`, elige si va a **Recibir soporte** o **Dar soporte**, selecciona el servidor relay activo y pulsa **Instalar**. Sin pasarse archivos de configuración, sin capturar IPs ni certificados a mano. Solo comparten un **ID** y una **contraseña temporal** por mensajería.
- **Cifrado de extremo a extremo real:** handshake autenticado por contraseña (**SPAKE2**) + HKDF + **ChaCha20-Poly1305** con código de verificación SAS. El relay jamás puede ver la contraseña, la pantalla ni las teclas.
- **Aprobación local obligatoria por diseño:** la máquina de estados usa *Type-State* en Rust (`WaitingForRequest → PendingLocalConsent → ApprovedActiveSession`), de modo que **el propio compilador impide** capturar un solo cuadro o inyectar teclado/ratón sin que la persona frente al equipo haya aprobado la sesión. Mientras dura el control, un banner rojo siempre visible permite revocarlo al instante (con exclusión geométrica para que el agente remoto nunca pueda interactuar con él).

### Los 4 retos técnicos más interesantes que tuvimos que resolver

1️⃣ **Funcionar dentro y fuera de la red local (sin abrir puertos en el cliente):**
Desplegamos `awawa-relay` en Linux (Debian 12, `systemd` endurecido con usuario dinámico sin privilegios, sistema de archivos de solo lectura y clave TLS `0600` *fail-closed*) sobre una VM micro en la capa gratuita de Google Cloud (red Standard con 200 GiB/mes incluidos). Tanto el equipo asistido como el agente **salen** por **QUIC/UDP** con certificado fijado (*pinning* exacto, sin TOFU). El binario consume **<1 MB de RAM en reposo** y solo actúa como puente ciego de bytes con contrapresión y límite de tasa por IP.

2️⃣ **Capturar pantalla atravesando Remote Desktop (RDP) y servidores sin GPU:**
En el mundo real, muchos servidores Windows y PCs corporativas corren dentro de sesiones RDP o sin aceleración gráfica dedicada, donde **DXGI Desktop Duplication** falla o entrega fotogramas completamente negros.
Construimos una **cascada adaptativa** en `capture-win`:
- Detecta sesiones remotas (`is_remote_session()`) y usa **GDI `BitBlt`** directamente.
- Fuera de RDP intenta DXGI, pero somete el **primer fotograma a una prueba automática de pantalla negra**; si DXGI devuelve negro y GDI entrega imagen real, conmuta de forma permanente a GDI.
- Los cambios (`dirty_rects`) se dividen en mosaicos comprimidos con **zstd** y viajan cifrados en hasta 8 streams QUIC unidireccionales.
- Nunca hace fallback ante escritorio seguro (**UAC**) o bloqueo: en esos casos pausa captura e entrada al instante.

3️⃣ **Inyección de teclado/ratón segura y *Dead-Man Switch*:**
Las coordenadas multimonitor se normalizan a `[0..65535]` (`MOUSEEVENTF_VIRTUALDESK`) y el teclado viaja como scancodes físicos. Si cae el *heartbeat*, se pierde el foco o el usuario revoca el control, `ActiveInputTracker` libera automáticamente cualquier tecla o botón presionado para evitar estados pegados.

4️⃣ **Instalador endurecido contra ataques comunes en Windows:**
`Awawa-Setup` restringe desde la primera instrucción de `main()` la búsqueda de DLLs a `System32` (`/DELAYLOAD` en 17 DLLs) para evitar *DLL hijacking* al ejecutarse desde Descargas, verifica el **SHA-256** de cada ejecutable embebido al extraerlo, guarda el perfil del relay y su pin en un almacén protegido del sistema (sin exponer parámetros en accesos directos), blinda las DACLs de la carpeta de instalación y lanza la aplicación vía `explorer.exe` para no heredar elevación UAC.

### La prueba real 📸
La primera imagen del carrusel es una captura en vivo controlando un **Windows Server en Las Vegas** (en sesión remota y sin GPU dedicada) desde una estación en el **Caribe**: **~160 ms de RTT, 14 FPS estables**, banner rojo de control activo y revocación inmediata funcionando a través de nuestro relay ciego en GCP.

En las siguientes láminas dejo los 4 *Service Blueprints* detallando paso a paso qué ocurre, qué módulos de Rust intervienen y qué recursos de Windows/Linux se tocan en cada capa.

¿Qué retos han encontrado ustedes al diseñar herramientas de acceso remoto o streaming sobre QUIC/Windows? Los leo en los comentarios 👇

#RustLang #SystemsProgramming #QUIC #CyberSecurity #SoftwareArchitecture #RemoteSupport #GoogleCloud #WindowsInternals #DevOps #Engineering
