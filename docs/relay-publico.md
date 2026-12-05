# Relay público en un VPS Linux (conexiones desde redes externas)

Esta guía explica cómo desplegar `awawa-relay` en un servidor Linux con IP pública para que un agente de soporte controle un equipo Windows que está en **otra red** (ambos detrás de NAT), sin abrir nada en la red del cliente.

## Cómo funciona

```
 Equipo asistido (Host)  --UDP 4433 saliente-->  Relay público (VPS)  <--UDP 4433 saliente--  Agente de soporte
        red del cliente                           IP pública fija                                red del agente
```

- El host (y el servicio de acceso desatendido) y el agente **salen** hacia el relay por UDP 4433 (QUIC). El relay los empareja por ID y pasa los bytes sin poder leerlos: el cifrado extremo a extremo (SPAKE2) sigue siendo entre host y agente.
- Los clientes fijan el certificado del relay (pin `relay-cert.der`), de modo que un servidor falso no puede suplantarlo.
- No se usa hole punching ni P2P: todo el tráfico pasa por el relay.

## Requisitos

- **VPS Linux x86_64** con glibc (Debian 12 o superior, Ubuntu 22.04 o superior), systemd y una **IP pública IPv4 fija**.
- **UDP 4433 entrante** abierto en el VPS (firewall del sistema y del proveedor).
- **UDP 4433 saliente** permitido en la red del equipo asistido y en la del agente. El relay solo usa UDP/QUIC: **no hay respaldo por TCP**, así que una red que bloquee UDP saliente no podrá conectarse.
- En la máquina Windows de desarrollo: Docker (solo para compilar el binario Linux).

## 1. Compilar el binario Linux

Desde la raíz del repositorio, en Windows:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File scripts\build-relay-linux.ps1
```

El script compila con Docker (`rust:1.100.1-bookworm`, workspace montado de solo lectura, `--locked`) y deja en `dist\linux\`:

- `awawa-relay`: binario ELF x86_64 (glibc).
- `awawa-relay.sha256`: huella SHA-256 en formato `sha256sum`.

## 2. Instalar en el VPS

Copia al VPS el binario, su huella y la unidad systemd (`deploy\linux\awawa-relay.service`; debe tener finales de línea LF; si llegó con CRLF, conviértela en el VPS con `sed -i 's/\r$//' awawa-relay.service`):

```bash
scp dist/linux/awawa-relay dist/linux/awawa-relay.sha256 deploy/linux/awawa-relay.service usuario@IP_DEL_VPS:~
```

En el VPS:

```bash
sha256sum -c awawa-relay.sha256
sudo install -m 0755 awawa-relay /usr/local/bin/awawa-relay
sudo install -m 0644 awawa-relay.service /etc/systemd/system/awawa-relay.service
sudo systemctl daemon-reload
sudo systemctl enable --now awawa-relay
systemctl status awawa-relay
```

La unidad ejecuta el relay con un usuario dinámico sin privilegios (`DynamicUser=yes`), guarda la identidad en `StateDirectory=awawa-relay` (modo 0700), reinicia ante fallos (`Restart=on-failure`, `RestartSec=5`, con límite de reinicios en `[Unit]`) y aplica endurecimiento (`NoNewPrivileges`, `ProtectSystem=strict`, `PrivateTmp`, etc.). El puerto 4433 no requiere privilegios: `CapabilityBoundingSet=` queda **vacío**, lo que implica que el relay **no puede abrir puertos menores de 1024** (por ejemplo `--bind 0.0.0.0:443`). Si algún día lo necesitas, concede `CAP_NET_BIND_SERVICE` en `CapabilityBoundingSet=` y `AmbientCapabilities=`.

El relay escucha en `0.0.0.0:4433` (IPv4). Registros: `journalctl -u awawa-relay -f`.

## 3. Abrir el firewall del VPS

```bash
sudo ufw allow 4433/udp
```

Abre también **UDP 4433 entrante** en el firewall o grupo de seguridad del proveedor del VPS. Solo hace falta UDP; no abras 4433/tcp.

## 4. Obtener el pin y su huella

La primera vez que arranca, el relay genera su identidad: `relay-cert.der` (público, es el pin) y `relay-key.der` (secreto, modo 0600). Con `DynamicUser` el estado vive en `/var/lib/private/awawa-relay`, carpeta de root: usa `sudo`.

```bash
sudo cat /var/lib/private/awawa-relay/relay-cert.der > ~/relay-cert.der
sudo sha256sum /var/lib/private/awawa-relay/relay-cert.der
```

Descarga `relay-cert.der` a la máquina donde correrá el instalador de Windows:

```bash
scp usuario@IP_DEL_VPS:relay-cert.der .
```

La huella que imprime `sha256sum` es la misma que muestra el instalador para el pin cargado; el instalador la agrupa de 4 en 4 caracteres, así que compárala ignorando los espacios. Si no coinciden, no sigas: el archivo no es el del servidor.

## 5. Configurar el equipo asistido (Host)

1. Ejecuta `Awawa-Setup` y elige el rol **Equipo que recibe soporte**.
2. En la pantalla del Host elige **Relay público (servidor externo, para redes externas)**.
3. Escribe la dirección del relay: la IP del VPS (por ejemplo `203.0.113.10`, el puerto por defecto es 4433; también se acepta `IP:puerto`).
4. Indica la ruta de `relay-cert.der`, pulsa **Cargar y validar** (sin esto el botón **Instalar** queda deshabilitado) y compara la **huella SHA-256** que muestra el instalador con la del paso 4.
5. Instala. En este modo no se instala el relay local ni se abre el firewall; los accesos directos y el servicio de acceso desatendido usan el relay público. Si el equipo tenía un relay local, el instalador retira su tarea, la regla de firewall y `awawa-relay.exe` (la carpeta `%ProgramData%\Awawa-Relay` no se borra).
6. Copia el archivo `.rrs` que genera el instalador: ya lleva la dirección pública y el pin.

## 6. Configurar el agente de soporte

1. En el equipo del agente, ejecuta `Awawa-Setup` y elige el rol **Agente de soporte**.
2. Carga el archivo `.rrs` generado por el host. No hace falta otra configuración: la dirección pública y el pin vienen en ese archivo.
3. Abre **Awawa - Agente de Soporte** y conéctate con el ID y la contraseña que muestra el equipo asistido.

## Operación

- **Actualizar el binario:** `sudo install -m 0755 awawa-relay /usr/local/bin/awawa-relay && sudo systemctl restart awawa-relay`. La identidad se conserva, así que los pines distribuidos siguen siendo válidos.
- **Clave con permisos inseguros:** si `relay-key.der` tiene permisos de grupo/otros, o es un enlace simbólico o no es un archivo regular, el relay no arranca y falla cerrado. El mensaje de `journalctl` indica el remedio (`chmod 600 '<ruta>'`). Con la unidad suministrada esto no debería ocurrir salvo manipulación manual.
- **Regenerar la identidad:** detén el servicio, borra `relay-cert.der` y `relay-key.der` de `/var/lib/private/awawa-relay` y arranca de nuevo. Cambia el pin: hay que reinstalar los hosts (o reconfigurarlos) y repartir los `.rrs` nuevos.

## Seguridad y límites

- El relay **no ve el contenido**: el cifrado extremo a extremo es entre host y agente.
- `Register` no está autenticado: cualquiera que alcance el puerto UDP 4433 puede intentar ocupar IDs o ranuras del relay. El riesgo es de **disponibilidad** (ocupación de IDs/slots, saturación), no de confidencialidad. El relay limita por IP de origen (5 consultas `Lookup` por minuto y 30 registros `Register` por minuto) y por tabla de sesiones.
- Si varias oficinas salen a Internet por una **misma IP pública**, comparten esos límites por IP.
- La autenticación del relay frente a los clientes es por certificado fijado (pin). Protege `relay-key.der` y no lo copies fuera del VPS.

## Limitaciones conocidas

- Usa la **IP literal IPv4 fija** del VPS como dirección del relay. El host y el servicio de acceso desatendido resuelven el nombre **una sola vez al arrancar**: con un nombre DNS, si no hay resolución en ese momento el servicio queda sin red hasta reiniciarse, y un cambio de IP no se detecta en caliente.
- Solo UDP/QUIC (sin respaldo TCP) y solo IPv4 (`0.0.0.0`) con la unidad suministrada.
- Todo el tráfico pasa por el relay (sin P2P): el ancho de banda del VPS limita la calidad de la sesión.
