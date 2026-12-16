<p align="center">
  <img src="rust-workspace/assets/awawa-hacker.png" alt="Awawa" width="220">
</p>

<h1 align="center">Awawa</h1>

<p align="center">Soporte remoto para Windows escrito en Rust, con aprobación local obligatoria y cifrado de extremo a extremo.</p>

---

## ¿Qué es?

Awawa permite que un agente de soporte vea y controle el escritorio de otro equipo Windows. El equipo asistido genera un ID y una contraseña de un solo uso. La persona que está frente a él debe aprobar cada conexión, y mientras dura el control ve siempre un aviso de que su equipo está siendo controlado.

## Capturas

<table>
  <tr>
    <td align="center" width="50%">
      <img src="screenshots/splash.png" alt="Pantalla de inicio de Awawa" width="380"><br>
      <sub><b>Pantalla de inicio.</b> Se muestra 3 segundos al abrir la aplicación.</sub>
    </td>
    <td align="center" width="50%">
      <img src="screenshots/equipo.png" alt="Awawa - Este equipo" width="380"><br>
      <sub><b>Este equipo.</b> ID y contraseña de un solo uso para compartir con el agente.</sub>
    </td>
  </tr>
  <tr>
    <td align="center">
      <img src="screenshots/aprobacion.png" alt="Solicitud de control" width="380"><br>
      <sub><b>Aprobación local.</b> El usuario ve quién pide el control, qué permisos solicita y el código de verificación.</sub>
    </td>
    <td align="center">
      <img src="screenshots/instalador.png" alt="Awawa - Instalador" width="380"><br>
      <sub><b>Instalador.</b> Elige el rol de este equipo o reconfigura una instalación.</sub>
    </td>
  </tr>
</table>

<p align="center">
  <img src="screenshots/agente.png" alt="Awawa - Agente de Soporte" width="760"><br>
  <sub><b>Agente de soporte.</b> Solicita el control bajo demanda o se conecta a un equipo desatendido.</sub>
</p>

<p align="center">
  <img src="screenshots/banner.png" alt="Banner de control activo" width="560"><br>
  <sub><b>Control activo.</b> Banner siempre visible con quién controla, el tiempo transcurrido y el botón para revocar.</sub>
</p>

## Funcionalidades

- **Soporte bajo demanda.** El equipo asistido genera un ID y una contraseña efímeros con un generador aleatorio criptográfico. Nada se reutiliza entre sesiones.
- **Aprobación local obligatoria.** Ninguna sesión toma el control sin que el usuario del equipo la acepte en un diálogo de consentimiento. Mientras dura el control, un banner lo indica y permite cortarlo.
- **Cifrado de extremo a extremo.**
  - El canal se establece con un intercambio de claves autenticado por contraseña (SPAKE2), se deriva con HKDF y se cifra con ChaCha20-Poly1305.
  - Ambos lados muestran un código de verificación (SAS) para compararlo.
- **Relay ciego autenticado (`support-relay/2`).**
  - Un relay QUIC (UDP 4433) empareja a ambas partes sin poder leer el tráfico.
  - Los clientes y el relay se autentican mutuamente por contraseña (SPAKE2 ligado a TLS 1.3), sin necesidad de fijar certificados ni distribuir archivos `.der`.
  - Las sesiones caducan (TTL) y hay límite de conexiones y throttling de autenticación por IP.
- **Captura de pantalla eficiente.** Usa DXGI Desktop Duplication o Windows Graphics Capture, con respaldo GDI. Solo envía los mosaicos que cambian, comprimidos con zstd.
- **Control de teclado y ratón seguro.** La entrada se inyecta con `SendInput` solo mientras haya una sesión aprobada y activa. Si se pierde el latido o se revoca la sesión, se liberan todas las teclas y botones.
- **Acceso desatendido (opcional).**
  - Un servicio de Windows permite conectarse con el ID permanente del equipo (`XXX-XXX-XXX`) y una contraseña persistente, sin necesidad de intercambiar archivos `.rrs` ni claves públicas (SPAKE2 v2 sobre clave derivada).
  - La contraseña se guarda como verificador Argon2id protegido con DPAPI, nunca en texto plano.
  - El agente incluye una libreta local de estaciones guardadas (`%APPDATA%\Awawa\stations.txt`, sin secretos).
  - Las operaciones quedan auditadas y se muestra un banner en la sesión del usuario.
- **Instalador gráfico.** `Awawa-Setup` instala el rol *Recibir soporte (Host)* (receptor, relay externo o local y, opcionalmente, acceso desatendido) o el rol *Dar soporte (Agente de soporte)*.
  - Lleva los binarios embebidos y verifica su SHA-256 al extraerlos.
  - Guarda la contraseña del relay protegida con DPAPI por máquina.
  - Permite exportar un archivo de conexión (`.rrs`) opcional sin secretos, reconfigurar o desinstalar.
- **Ejecutables endurecidos.** Runtime de C enlazado de forma estática, Control Flow Guard activo, manifiestos con DPI PerMonitorV2 y compilación reproducible.

## Componentes

| Crate | Descripción |
|---|---|
| `awawa-host` | Receptor: muestra el ID y la contraseña, y pide la aprobación local. |
| `awawa-operator` | Consola y visor del agente de soporte. |
| `awawa-relay` | Relay ciego QUIC. |
| `awawa-service` | Servicio de acceso desatendido, agente de sesión y herramienta `awawa-admin`. |
| `awawa-installer` | Instalador gráfico `Awawa-Setup`. |
| `awawa-protocol` | Protocolo, credenciales efímeras, handshake y máquina de estados del consentimiento. |
| `capture-win` | Captura del escritorio (DXGI / WGC / GDI). |
| `input-win` | Inyección de teclado y ratón vinculada a la sesión aprobada. |

## Compilación

Requisitos: Windows x64, Rust (edición 2024, toolchain MSVC) y el Windows SDK, que aporta `rc.exe` para incrustar los manifiestos y el icono.

```powershell
cd rust-workspace
cargo build --workspace --release
```

Validación completa: build, pruebas, clippy, cargo-deny y rustfmt.

```powershell
powershell -ExecutionPolicy Bypass -File scripts\validate.ps1
```

Paquete portable e instalador:

```powershell
powershell -ExecutionPolicy Bypass -File scripts\package.ps1
```

`package.ps1` deja en `dist\` lo siguiente:

- la carpeta `Awawa-<version>\`, con los ejecutables y `SHA256SUMS.txt`;
- el instalador `Awawa-Setup-<version>.exe`.

Para firmar con Authenticode se agrega `-CertThumbprint <huella>`.

## Uso rápido

1. En el equipo que recibe soporte, ejecuta `Awawa-Setup`, elige **Recibir soporte (Host)** e introduce la dirección y contraseña de tu relay (o elige *Relay en este equipo* bajo Opciones avanzadas para red local).
2. En el equipo del agente, ejecuta `Awawa-Setup`, elige **Dar soporte (Agente de soporte)** e introduce la misma dirección y contraseña del relay.
3. En el equipo asistido, abre **Awawa - Este equipo** y comparte el ID y la contraseña temporal con el agente (o el ID permanente y la contraseña desatendida si instalaste el servicio).
4. El agente se conecta desde **Awawa - Agente de Soporte** y, en modo bajo demanda, el usuario aprueba la solicitud.

Para conectar equipos en redes distintas con un relay público en un VPS Linux o aprovisionarlo automáticamente en Google Cloud (`scripts/provision-relay-gcp.sh` / `scripts/provision-relay-gcp.ps1`), consulta [docs/relay-publico.md](docs/relay-publico.md).

Para entornos empresariales (relay interno sin salida a Internet, equipos detrás de proxy corporativo o relay en la nube restringido a IPs corporativas), consulta [docs/relay-corporativo.md](docs/relay-corporativo.md).

## Escritorio del equipo asistido durante el control

Para que el control remoto sea más fluido, mientras dura la sesión Awawa cambia el escritorio del equipo asistido, siempre de forma automática:

- quita el fondo de pantalla y deja el color sólido del usuario;
- desactiva las animaciones de ventanas, menús y controles, incluidas la sombra del cursor y los subrayados de menú;
- desactiva la transparencia;
- al arrastrar una ventana muestra solo su contorno.

No cambia los colores, el tema claro u oscuro ni el suavizado de fuentes. Al terminar la sesión vuelve todo como estaba; si el usuario cambió algo mientras tanto, se respeta.

- **Cuándo no se cambia nada.** Cuando el escritorio es de otra cuenta, por ejemplo si Awawa se abrió con una cuenta de administrador distinta. Tampoco si otro proceso de Awawa ya lo tiene cambiado, ni mientras quede algo por restaurar de una sesión anterior.
- **Con cualquier fondo.** También se quita, y después vuelve, con presentación de fondos, una imagen distinta en cada monitor o contenido destacado de Windows.
- **Cuándo no se quita el fondo.** Lo demás sí se aplica en estos casos:
  - el Explorador de Windows no responde, o una directiva del equipo impide cambiar el fondo;
  - con una imagen distinta en cada monitor, ya no existe el archivo original de alguna, o lo que se ve no coincide con lo guardado en la configuración de Windows;
  - no se puede leer, guardar o conservar lo necesario para devolverlo después.
- **Fondos animados de otros programas.** No se quitan, porque son ventanas propias de esos programas.
- **Cuándo puede reaparecer el fondo durante el control.** Si se reinicia el Explorador de Windows, o si Windows u otro programa lo cambian. Se queda a la vista hasta el final de esa sesión.
- **Si se cambia el fondo durante el control.** Si se elige otra imagen, se conserva al terminar; con varios monitores, elegirla solo en uno puede dejar en los demás la imagen general. En cambio, elegir "Color sólido" no tiene efecto, porque Windows ya lo muestra así: al terminar vuelve el fondo anterior.
- **Con una imagen distinta en cada monitor.** Si el Explorador de Windows no responde al terminar, el equipo se queda sin fondo hasta que Awawa lo reintenta: al volver a abrirse o, con el acceso desatendido, enseguida desde el servicio. Si se borró algún archivo original, o se desconectó un monitor durante el control y se vuelve a conectar después, algún monitor puede mostrar la imagen general en lugar de la suya. La configuración guardada en Windows no se pierde, así que en ambos casos se espera que el fondo original vuelva al iniciar sesión de nuevo.
- **Si Awawa se cierra de forma inesperada.** El escritorio vuelve la próxima vez que se abre Awawa o al iniciar sesión en Windows. Con el acceso desatendido lo restaura el servicio al terminar la sesión. Para eso se guarda, solo durante el control, un archivo con los valores previos en `%LOCALAPPDATA%\Awawa` y, en modo bajo demanda, una entrada `RunOnce` del usuario. Si esa entrada no se puede crear, la transparencia no se toca.
- **Si se desinstala justo después de un cierre inesperado.** La transparencia puede quedar desactivada; se vuelve a activar en Configuración > Personalización > Colores.

## Diagnóstico remoto (aviso)

Para saber por qué un programa de Awawa no arranca o falla, las compilaciones que traen el diagnóstico activado envían **datos técnicos** a un colector propio, sin pedir confirmación en cada ejecución.

- **Qué se envía.** Versión de Windows y tipo de instalación (cliente o servidor), arquitectura, si el programa corre elevado o en Escritorio remoto, las etapas de arranque que alcanzó, códigos de error y de excepción (con el módulo y el desplazamiento de un cierre abrupto), las DLL de sistema que faltan, los adaptadores gráficos (nombre, proveedor y memoria), el tamaño y el hash SHA-256 del ejecutable, la marca de zona de descarga del ejecutable (solo el número `ZoneId`, nada más de ese flujo) y la hora UTC del arranque.
- **Qué no se envía.** Nombre de usuario, nombre del equipo, dominio, SID, identificadores de sesión, contraseñas, códigos de verificación, claves, direcciones IP, contenido de la pantalla ni de archivos. De la línea de comandos solo se registran nombres de opciones, nunca valores. El colector tampoco guarda la dirección IP de origen. Los textos se depuran antes de enviarse y otra vez al recibirse.
- **Desde qué programas y cuándo.** El instalador (`Awawa-Setup`), el host y el operador envían el arranque y sus etapas en cada ejecución, no solo cuando fallan. El agente de sesión y el servicio solo envían si hay un fallo. Durante una sesión de soporte ningún programa envía etapas. Además, el script opcional `scripts\Awawa-Diagnostico.ps1` (se copia como `dist\Awawa-Diagnostico.ps1`) envía los mismos tipos de datos técnicos solo cuando una persona lo ejecuta a mano en un equipo afectado.
- **A dónde.** A un colector propio alojado en Cloudflare (un Worker con base de datos D1). La dirección se fija al empaquetar a partir de `diag-collector\endpoint.txt`; si ese archivo no trae destino, la compilación no envía nada.
- **Sin opción para desactivarlo.** Quien recibe un paquete no puede apagar el envío desde la aplicación; lo decide quien lo empaqueta. Si el colector no responde, la aplicación funciona igual.

Qué se envía exactamente, cómo se consulta y cómo se apaga: [docs/diagnostico.md](docs/diagnostico.md).

## Licencia

Consulta el archivo [LICENSE](LICENSE).
