# Guía para Administradores de Sistemas: Relay de Awawa en Redes Corporativas

Esta guía detalla las consideraciones de red, seguridad y operación para desplegar `awawa-relay` en entornos empresariales, cubriendo tres arquitecturas habituales:

1. **Relay completamente interno** (sin exposición a Internet).
2. **Equipos detrás de un proxy corporativo**.
3. **Relay en la nube / con conexión a Internet**, pero restringido únicamente a equipos de la red corporativa.

---

## Fundamento técnico que todo administrador debe conocer

- **Transporte exclusivo QUIC sobre UDP (puerto `4433/UDP` por defecto).** Awawa **no utiliza TCP ni HTTPS/WebSocket** como respaldo. Todo el plano de control y video corre sobre UDP/QUIC (`ALPN: support-relay/2`).
- **Cifrado doble y relay ciego:**
  - Capa 1 (cliente ↔ relay): TLS 1.3 + autenticación mutua por contraseña (**SPAKE2** ligado a `export_keying_material`, 0-RTT y reanudación TLS deshabilitados). El relay solo guarda un verificador **Argon2id** (`relay-auth.bin`), nunca la contraseña en claro.
  - Capa 2 (host ↔ agente): cifrado extremo a extremo **SPAKE2 + HKDF + ChaCha20-Poly1305**. El relay jamás ve pantallas, contraseñas de sesión ni eventos de teclado/ratón.
- **Resolución DNS al arranque:** `awawa-host` y `awawa-service` resuelven el nombre del relay **una sola vez al iniciar**. En redes corporativas, usa una **IP fija** (o un registro DNS interno estable que esté garantizado disponible antes de que arranque el servicio Windows).

---

## Escenario 1: Relay 100% interno (sin exposición a Internet)

Ideal cuando las computadoras asistidas y las estaciones de soporte se alcanzan entre sí a través de la **LAN corporativa, VLANs enrutadas, MPLS o VPN corporativa**, y la política exige que ningún tráfico salga a Internet.

### Arquitectura
```
[Estaciones Windows / Servidores] ──UDP 4433──▶ [Relay interno Linux o Windows] ◀──UDP 4433── [Mesa de Ayuda]
            (Red corporativa / VLAN / VPN — cero salida a Internet)
```

### Consideraciones clave
- **Dónde alojarlo:** cualquier VM Linux mínima (Debian 12 / Ubuntu 22.04+, 1 vCPU, 256–512 MB RAM; `awawa-relay` consume < 5 MB de RAM en reposo) o un servidor Windows interno.
- **Direccionamiento:** asigna una **IP privada estática** (p. ej. `10.20.0.50`) al servidor del relay. No necesitas IP pública ni NAT entrante.
- **Firewall interno / segmentación entre VLANs:**
  - Permite **UDP 4433** desde las subredes de usuarios/servidores asistidos hacia la IP del relay.
  - Permite **UDP 4433** desde la subred de Mesa de Ayuda (agentes de soporte) hacia la IP del relay.
  - **No** necesitas abrir puertos entrantes en las estaciones de los usuarios ni en los equipos de soporte (ambos inician conexiones UDP salientes hacia el relay).
- **Sin dependencias externas:** el binario `awawa-relay` y los ejecutables de Windows no necesitan acceso a Internet para autenticar, emparejar ni cifrar sesiones. *(Si usas compilaciones con diagnóstico remoto desactivado, el tráfico externo es literalmente cero).*
- **Despliegue en Linux interno:** sigue exactamente los pasos de `docs/relay-publico.md` usando la IP privada del servidor y `deploy/linux/awawa-relay.service`.

---

## Escenario 2: Equipos detrás de un proxy corporativo

Este es el punto más importante en redes empresariales restringidas:

> **Awawa NO pasa por proxies HTTP/HTTPS (`HTTP CONNECT`, PAC, WPAD) ni por proxies SOCKS tradicionales TCP**, porque su transporte es **QUIC sobre UDP (`4433/UDP`)**.

### Qué ocurre si los equipos solo tienen salida a Internet vía proxy HTTP
Si el firewall perimetral bloquea todo UDP saliente y obliga a salir únicamente por un proxy HTTP en TCP `8080`/`3128`, los clientes de Awawa **no podrán alcanzar un relay externo en Internet**.

### Opciones recomendadas para el administrador

1. **Opción A (recomendada): Relay interno dentro del perímetro (Escenario 1).**
   - Si las estaciones y los técnicos comparten red interna, coloca `awawa-relay` dentro de la red corporativa. El tráfico UDP 4433 nunca toca el proxy perimetral ni sale a Internet.
2. **Opción B: Excepción puntual de UDP en el firewall perimetral hacia el relay corporativo.**
   - Crea una regla de salida explícita en el firewall perimetral: **permitir UDP `4433` saliente únicamente hacia la IP fija de tu relay** (por ejemplo `35.207.39.255/32`), manteniendo el resto de UDP bloqueado y el proxy HTTP intacto para navegación web.
   - En proxies transparentes / inspeccionadores TLS (SSL Inspection / Deep Packet Inspection): excluye la IP del relay de cualquier regla de bloqueo de QUIC (`block QUIC/UDP 443`). El uso del puerto `4433/UDP` (y no `443/UDP`) evita colisiones con políticas que bloquean HTTP/3 en el puerto 443.
3. **Opción C: Transporte vía VPN / SD-WAN / túnel UDP (WireGuard, IPsec, OpenVPN UDP, ZTNA).**
   - Si los equipos remotos ya están conectados a la red corporativa por VPN o agente ZTNA que soporta UDP, dirige `awawa-host`, `awawa-service` y `awawa-operator` a la IP del relay accesible dentro del túnel.

---

## Escenario 3: Relay con conexión a Internet, pero accesible SOLO desde la red corporativa

Ideal cuando la empresa aloja el relay en un VPS o nube (GCP, AWS, Azure) para no exponer su centro de datos ni abrir puertos entrantes en sus oficinas, pero quiere garantizar que **solo los equipos que salen desde la red corporativa (o VPN empresarial)** puedan conectarse al relay.

### Defensa en profundidad (3 capas)

1. **Capa 1 — Lista blanca de IPs en el firewall de la nube / VPS (`source-ranges`):**
   - Restringe el puerto `4433/UDP` entrante **exclusivamente a las IPs públicas de egreso (NAT)** de las sedes corporativas y/o del concentrador VPN.
   - Con el script de aprovisionamiento GCP del repositorio:
     ```bash
     # Google Cloud Shell / Linux / macOS
     bash scripts/provision-relay-gcp.sh \
       --project MI-PROYECTO-GCP \
       --source-ranges 203.0.113.10/32,198.51.100.25/32
     ```
     ```powershell
     # Windows PowerShell
     powershell -NoProfile -ExecutionPolicy Bypass -File scripts\provision-relay-gcp.ps1 `
       -Project MI-PROYECTO-GCP `
       -SourceRanges '203.0.113.10/32,198.51.100.25/32'
     ```
   - En un VPS Linux con `ufw`:
     ```bash
     sudo ufw allow from 203.0.113.10 to any port 4433 proto udp
     sudo ufw allow from 198.51.100.25 to any port 4433 proto udp
     ```
2. **Capa 2 — Autenticación obligatoria por contraseña del relay (`support-relay/2`):**
   - Incluso si una IP permitida intentara conectarse sin credenciales, el relay rechaza cualquier `Register` o `Lookup` antes de completar el handshake SPAKE2 contra `/etc/awawa-relay/relay-auth.bin`.
   - En los equipos Windows, `Awawa-Setup` guarda la contraseña del relay cifrada con **DPAPI de ámbito de máquina** (`host-relay.secret` / `relay.secret`), nunca en texto plano ni en accesos directos.
3. **Capa 3 — Aprobación local / contraseña desatendida por equipo:**
   - Modo bajo demanda: requiere ID/contraseña efímeros + aprobación explícita del usuario frente a la pantalla + banner visible con revocación instantánea.
   - Modo desatendido: requiere el ID permanente (`XXX-XXX-XXX`) + contraseña persistente del equipo (Argon2id protegido con DPAPI), independiente de la contraseña del relay.

### Consideración importante sobre NAT corporativo y límites por IP

`awawa-relay` aplica límites de tasa **por IP de origen** para prevenir abuso:
- Hasta **8** autenticaciones en curso simultáneas por IP (128 globales).
- Throttling tras **10** fallos de autenticación en 1 minuto por IP (sin bloqueo global).
- **30** `Register` por minuto y **5** `Lookup` por minuto por IP.

Si una sede grande con cientos de equipos sale a Internet detrás de **una única IP pública de NAT**, todos esos equipos comparten esos cupos al mismo tiempo (por ejemplo, si 50 servicios `awawa-service` reinician a la vez tras un corte eléctrico, algunos esperarán unos segundos para reintentar su registro automático). Recomendaciones:
- Para sedes con más de 30–50 equipos simultáneos en desatendido tras una misma IP NAT, prefiere un **relay interno** (Escenario 1) o un túnel VPN donde cada equipo conserve su IP privada distinta.
- Realiza la rotación periódica de la contraseña del relay según tu política corporativa (ver sección *Operación y rotación* en [docs/relay-publico.md](relay-publico.md)).

---

## Checklist rápida para el administrador de sistemas

| Verificación | Acción |
| :--- | :--- |
| Puerto y protocolo | Permitir **UDP 4433** (QUIC) saliente hacia la IP del relay; no se requiere TCP. |
| Proxy HTTP | No configurar proxy para Awawa; permitir salida UDP directa o usar relay interno. |
| Restricción de origen | Limitar `4433/UDP` entrante en el relay a las IPs públicas de la empresa (`--source-ranges`). |
| Protección de secretos | Mantener `/etc/awawa-relay/relay-auth.bin` en modo `0600` (solo root + `LoadCredential=`) y compartir la contraseña del relay por un gestor de secretos corporativo. |
| Registro y monitoreo | Supervisar `journalctl -u awawa-relay` y los registros de auditoría de `awawa-service` en los hosts desatendidos. |
| Reconfiguración / rotación | Rotar con `awawa-relay set-password`, reiniciar el servicio y reconfigurar clientes con `Awawa-Setup`. |
