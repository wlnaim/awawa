# Relay público en un VPS Linux (conexiones desde redes externas)

Esta guía explica cómo desplegar `awawa-relay` en un servidor Linux con IP pública para que un agente de soporte controle un equipo Windows que está en **otra red** (ambos detrás de NAT), sin abrir nada en la red del cliente.

## Cómo funciona

```
 Equipo asistido (Host)  --UDP 4433 saliente-->  Relay público (VPS)  <--UDP 4433 saliente--  Agente de soporte
        red del cliente                           IP pública fija                                red del agente
```

- El host (y el servicio de acceso desatendido) y el agente **salen** hacia el relay por UDP 4433 (QUIC, ALPN `support-relay/2`). El relay los empareja por ID y pasa los bytes sin poder leerlos: el cifrado extremo a extremo (SPAKE2) sigue siendo entre host y agente.
- **Autenticación mutua por contraseña con el relay (sin pin de certificado):** antes de aceptar cualquier `Register` o `Lookup`, el relay y cada cliente ejecutan un intercambio SPAKE2 ligado al material exportado de TLS 1.3 (`export_keying_material`, con 0-RTT y reanudación TLS deshabilitados). El servidor solo guarda un verificador Argon2id (`relay-auth.bin`), nunca la contraseña en claro. Si la contraseña no coincide o un tercero intenta suplantar el relay, el intercambio falla cerrado.
- No se usa hole punching ni P2P: todo el tráfico pasa por el relay.

## Requisitos

- **VPS Linux x86_64** con glibc (Debian 12 o superior, Ubuntu 22.04 o superior), systemd y una **IP pública IPv4 fija**.
- **UDP 4433 entrante** abierto en el VPS (firewall del sistema y del proveedor).
- **UDP 4433 saliente** permitido en la red del equipo asistido y en la del agente. El relay solo usa UDP/QUIC: **no hay respaldo por TCP**, así que una red que bloquee UDP saliente no podrá conectarse.
- En la máquina Windows de desarrollo: Docker (solo para compilar el binario Linux).

## 0. Despliegue automático en Google Cloud (opcional, 1 comando)

Si tienes cuenta de Google Cloud, puedes aprovisionar automáticamente la IP estática, el firewall UDP, la VM `e2-micro` (elegible para la capa gratuita en `us-east1`), descargar el binario oficial del release y generar la contraseña del relay ejecutando:

- **Desde Google Cloud Shell / Linux / macOS:**
  ```bash
  bash scripts/provision-relay-gcp.sh --project TU-PROYECTO-GCP
  ```
- **Desde Windows PowerShell (con `gcloud` CLI):**
  ```powershell
  powershell -NoProfile -ExecutionPolicy Bypass -File scripts\provision-relay-gcp.ps1 -Project TU-PROYECTO-GCP
  ```

Para despliegues en redes corporativas (relay interno sin Internet, equipos detrás de proxy o restricción por `--source-ranges`), consulta [docs/relay-corporativo.md](relay-corporativo.md).

## 1. Compilar el binario Linux

Desde la raíz del repositorio, en Windows:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File scripts\build-relay-linux.ps1
```

El script compila con Docker (`rust:1.100.1-bookworm`, workspace montado de solo lectura, `--locked`) y deja en `dist\linux\`:

- `awawa-relay`: binario ELF x86_64 (glibc).
- `awawa-relay.sha256`: huella SHA-256 en formato `sha256sum`.

## 2. Instalar y configurar la contraseña del relay en el VPS

Copia al VPS el binario, su huella y la unidad systemd (`deploy\linux\awawa-relay.service`; debe tener finales de línea LF; si llegó con CRLF, conviértela en el VPS con `sed -i 's/\r$//' awawa-relay.service`):

```bash
scp dist/linux/awawa-relay dist/linux/awawa-relay.sha256 deploy/linux/awawa-relay.service usuario@IP_DEL_VPS:~
```

En el VPS:

```bash
sha256sum -c awawa-relay.sha256
sudo install -m 0755 awawa-relay /usr/local/bin/awawa-relay
sudo mkdir -p -m 0700 /etc/awawa-relay

# Genera el verificador Argon2id leyendo la contraseña (12-128 caracteres) por stdin.
# Evita pasar contraseñas en la línea de comandos; se recomienda leerla desde una variable
# temporal o con `read -rs`:
read -rs -p "Contraseña del relay (12-128 caracteres): " RELAY_PW; echo
printf '%s\n' "$RELAY_PW" | sudo /usr/local/bin/awawa-relay set-password --auth-file /etc/awawa-relay/relay-auth.bin
unset RELAY_PW

sudo chmod 0600 /etc/awawa-relay/relay-auth.bin
sudo install -m 0644 awawa-relay.service /etc/systemd/system/awawa-relay.service
sudo systemctl daemon-reload
sudo systemctl enable --now awawa-relay
systemctl status awawa-relay
```

La unidad suministrada (`deploy/linux/awawa-relay.service`) ejecuta el relay con un usuario dinámico sin privilegios (`DynamicUser=yes`), guarda la identidad TLS en `StateDirectory=awawa-relay` (modo 0700) y entrega el verificador al proceso mediante `LoadCredential=relay-auth:/etc/awawa-relay/relay-auth.bin` (`--auth-file %d/relay-auth`). El servicio falla cerrado si falta el verificador o si tiene permisos demasiado amplios.

> **Nota sobre versión de systemd:** `LoadCredential=` con `%d` requiere **systemd >= 250** (Debian 12, Ubuntu 22.04+, Rocky/Alma 9+). En sistemas con **systemd < 250**, crea un usuario de sistema fijo y usa una unidad alternativa sin `DynamicUser`/`LoadCredential`:
>
> ```bash
> sudo useradd --system --no-create-home --shell /usr/sbin/nologin awawa-relay
> sudo chown awawa-relay:awawa-relay /etc/awawa-relay/relay-auth.bin
> sudo chmod 0600 /etc/awawa-relay/relay-auth.bin
> ```
>
> Y en `[Service]` sustituye `DynamicUser=yes` y `LoadCredential=...` por:
>
> ```ini
> User=awawa-relay
> Group=awawa-relay
> ExecStart=/usr/local/bin/awawa-relay --dir /var/lib/awawa-relay --auth-file /etc/awawa-relay/relay-auth.bin
> ```

El puerto 4433 no requiere privilegios: `CapabilityBoundingSet=` queda **vacío**, lo que implica que el relay **no puede abrir puertos menores de 1024** (por ejemplo `--bind 0.0.0.0:443`). Si algún día lo necesitas, concede `CAP_NET_BIND_SERVICE` en `CapabilityBoundingSet=` y `AmbientCapabilities=`.

El relay escucha en `0.0.0.0:4433` (IPv4). Registros: `journalctl -u awawa-relay -f`.

## 3. Abrir el firewall del VPS

```bash
sudo ufw allow 4433/udp
```

Abre también **UDP 4433 entrante** en el firewall o grupo de seguridad del proveedor del VPS. Solo hace falta UDP; no abras 4433/tcp.

## 4. Configurar el equipo asistido (Host)

1. Ejecuta `Awawa-Setup` y elige el rol **Recibir soporte (Host)**.
2. Escribe la dirección del relay: la IP del VPS (por ejemplo `203.0.113.10`, el puerto por defecto es 4433; también se acepta `IP:puerto`).
3. Introduce y confirma la **contraseña del relay** (la misma configurada en el paso 2). El instalador la guarda cifrada con DPAPI de máquina (`host-relay.secret`) y nunca en texto plano.
4. Si deseas acceso desatendido, abre **Opciones avanzadas**, marca **Acceso desatendido** y establece una contraseña persistente (12-128 caracteres). No hace falta exportar `.rrs` (es opcional).
5. Instala. Al finalizar con acceso desatendido, el instalador muestra la dirección del relay y el **ID permanente del equipo** (`XXX-XXX-XXX`) para compartirlo de forma segura junto con las contraseñas.

## 5. Configurar el agente de soporte

1. En el equipo del agente, ejecuta `Awawa-Setup` y elige el rol **Dar soporte (Agente de soporte)**.
2. Escribe la dirección del relay y la **contraseña del relay** (con confirmación).
3. Instala y abre **Awawa - Agente de Soporte**.
4. Para soporte bajo demanda, ingresa el ID y la contraseña temporal. Para acceso desatendido, marca **Acceso desatendido**, ingresa el ID permanente (`XXX-XXX-XXX`), la contraseña desatendida y, opcionalmente, un alias para guardar la estación en tu libreta local (`%APPDATA%\Awawa\stations.txt`, sin secretos).

## Operación, rotación de contraseña y corte en paralelo

- **Actualizar el binario:** `sudo install -m 0755 awawa-relay /usr/local/bin/awawa-relay && sudo systemctl restart awawa-relay`. Tanto la identidad TLS como `/etc/awawa-relay/relay-auth.bin` se conservan.
- **Rotar la contraseña del relay:**
  1. Genera el nuevo verificador con `awawa-relay set-password --auth-file /etc/awawa-relay/relay-auth.bin` (escritura atómica con permisos 0600).
  2. Reinicia el servicio: `sudo systemctl restart awawa-relay`.
  3. Reconfigura los clientes (hosts y agentes) con `Awawa-Setup` ingresando la nueva contraseña del relay.
- **Ensayo y corte en puerto paralelo (migración desde `support-relay/1` o cambio de versión):**
  1. Antes de tocar el puerto 4433 en producción, abre temporalmente UDP 4434 y levanta el binario nuevo con `--bind 0.0.0.0:4434 --dir /var/lib/awawa-relay-v2 --auth-file /etc/awawa-relay/relay-auth.bin`.
  2. Verifica un host y un agente de prueba contra `IP_DEL_VPS:4434` (bajo demanda y desatendido).
  3. Cuando el ensayo sea exitoso, detén la instancia de prueba, actualiza `/usr/local/bin/awawa-relay` y `/etc/systemd/system/awawa-relay.service`, recarga systemd y reinicia `awawa-relay` en el puerto 4433. Cierra UDP 4434 en el firewall.
- **Permisos inseguros:** si `relay-key.der` o `relay-auth.bin` tienen permisos de grupo/otros (excepto `0440` cuando es credencial de systemd), o son enlaces simbólicos, el relay no arranca y falla cerrado.

## Seguridad y límites

- El relay **no ve el contenido**: el cifrado extremo a extremo es entre host y agente.
- **Puerta autenticada:** `Register` y `Lookup` solo se aceptan tras completar la autenticación SPAKE2 con la contraseña del relay (`support-relay/2`). Un cliente sin contraseña válida no puede ocupar sesiones ni consultar IDs.
- El relay aplica límites por IP de origen: hasta 8 autenticaciones en curso por IP (128 en total), throttling tras 10 fallos por minuto (1 intento cada 5 segundos durante 1 minuto, sin bloqueo global), 5 consultas `Lookup` por minuto y 30 registros `Register` por minuto.
- Si varias oficinas salen a Internet por una **misma IP pública**, comparten esos límites por IP.

## Limitaciones conocidas

- Usa la **IP literal IPv4 fija** del VPS como dirección del relay. El host y el servicio de acceso desatendido resuelven el nombre **una sola vez al arrancar**: con un nombre DNS, si no hay resolución en ese momento el servicio queda sin red hasta reiniciarse, y un cambio de IP no se detecta en caliente.
- Solo UDP/QUIC (sin respaldo TCP) y solo IPv4 (`0.0.0.0`) con la unidad suministrada.
- Todo el tráfico pasa por el relay (sin P2P): el ancho de banda del VPS limita la calidad de la sesión.
