"""Generates Awawa_Relay_Flow.drawio (Technical Service Blueprint for awawa-relay on Linux)."""
from pathlib import Path
from blueprint_lib import ARROW, BLUE, GREY, NAVY, BlueprintCanvas

OUT = Path(__file__).with_name("Awawa_Relay_Flow.drawio")
c = BlueprintCanvas("awawa-relay-flow", "Awawa Relay Publico - Flujo extremo a extremo")

c.title_block(
    "Awawa Relay P&#250;blico (Linux / Cloud) &#8212; emparejamiento ciego sobre QUIC",
    "Cada columna es un paso. En cada paso: qu&#233; ocurre, el c&#243;digo Rust que lo ejecuta y los recursos del VPS Linux que toca.",
)

s1_y = 96
s1_colw = 270
s1_w = 4 * s1_colw
lane1_y = s1_y + c.h_title

# Section 1: Hardened Linux startup
c.section_title(c.col_x, s1_y, s1_w, "<b>1 &#183; Arranque endurecido en VPS Linux (systemd)</b>", BLUE)
c.lane_labels(lane1_y + c.h_hdr, [("Qu&#233; ocurre", c.h_what), ("C&#243;digo", c.h_code), ("Recursos", c.h_res)])

s1 = [
    (
        "1",
        "Servicio systemd",
        "Inicia con usuario din&#225;mico sin privilegios (<b>DynamicUser</b>), sistema de archivos de solo lectura y sin capabilities.",
        ["awawa-relay.service", "awawa_relay::main"],
        [("vm", "systemd<br>Linux x86_64"), ("shield", "Sandbox estricto<br>UMask 0077")],
        None,
    ),
    (
        "2",
        "Identidad TLS 0600",
        "Carga o genera su par de claves <b>ECDSA P-256</b> en directorio privado. Escritura at&#243;mica <b>0600</b>; falla cerrado si hay permisos amplios.",
        ["keyfile::check_key_acl", "RelayIdentity"],
        [("cert", "StateDirectory privado<br>(modo 0700 / 0600)")],
        None,
    ),
    (
        "3",
        "Endpoint QUIC",
        "Abre socket <b>UDP</b> con TLS 1.3 (<b>rustls/ring</b>), protocolo dedicado, timeout de inactividad y tope de 8 streams de video.",
        ["RelayServer::bind", "quinn::Endpoint"],
        [("network", "QUIC / TLS 1.3<br>IDLE_TIMEOUT 30s")],
        None,
    ),
    (
        "4",
        "Barrido peri&#243;dico",
        "Cada <b>5 s</b> limpia los slots caducados (<b>TTL 600 s</b>) y libera las IPs que ya recuperaron su cupo en el rate-limiter.",
        ["SlotTable::sweep", "IpLimiter::prune"],
        [("gear", "Memoria acotada<br>&lt;1 MB en reposo")],
        None,
    ),
]
s1_res = []
for k, (num, title, text, classes, resources, warn) in enumerate(s1):
    _, r = c.column(c.col_x + k * s1_colw, lane1_y, s1_colw, num, title, BLUE, text, classes, resources, warn=warn)
    s1_res.append(r)

# Section 3: Cloud Always Free & NAT traversal
s3_x = c.col_x + s1_w + 50
s3_w = c.right - s3_x
s3_colw = s3_w / 3
c.section_title(s3_x, s1_y, s3_w, "<b>3 &#183; Infraestructura Cloud Always Free y cierre</b>", GREY)
s3 = [
    (
        "10",
        "VPS Linux Always Free",
        "VM micro en la nube (<b>Debian 12</b>, IPv4 fija dedicada, red Standard con 200 GiB/mes incluidos y firewall estricto solo UDP).",
        ["VPS Linux (Cloud)", "Firewall VPC (UDP)"],
        [("cloud", "Instancia micro<br>IPv4 fija"), ("firewall", "Solo puerto UDP<br>del relay")],
        "Costo ~$0/mes en capa gratuita",
    ),
    (
        "11",
        "Traspaso de NAT",
        "Host y Agente <b>salen</b> por UDP desde sus redes privadas (Caribe &#8596; Las Vegas). Cero port-forwarding ni VPN en clientes.",
        ["NAT Traversal", "build-relay-linux.ps1"],
        [("network", "Sin abrir puertos<br>en redes cliente")],
        None,
    ),
    (
        "12",
        "Cierre ordenado",
        "Ante se&#241;al de parada limpia, cierra el endpoint QUIC y corta los puentes activos preservando la identidad criptogr&#225;fica.",
        ["RelayHandle::shutdown", "tokio::signal::ctrl_c"],
        [("server", "journald<br>(sin secretos)")],
        None,
    ),
]
s3_first_res = None
for k, (num, title, text, classes, resources, warn) in enumerate(s3):
    _, r = c.column(s3_x + k * s3_colw, lane1_y, s3_colw, num, title, GREY, text, classes, resources, warn=warn)
    if k == 0:
        s3_first_res = r

# Section 2: Signaling & blind byte bridge (5 columns)
s2_y = s1_y + c.h_title + c.h_hdr + c.h_what + c.h_code + c.h_res + 70
s2_w = c.right - c.col_x
s2_colw = s2_w / 5
s2_title = c.section_title(
    c.col_x,
    s2_y,
    3 * s2_colw + 80,
    "<b>2 &#183; Se&#241;alizaci&#243;n m&#237;nima, l&#237;mite por IP y puente ciego</b> &#8212; crate <b>awawa-relay</b> (binario ELF x86_64)",
    NAVY,
    icon="server",
)
lane2_y = s2_y + c.h_title
c.lane_labels(
    lane2_y + c.h_hdr,
    [("Qu&#233; ocurre", c.h_what), ("C&#243;digo", c.h_code), ("Recursos", c.h_res), ("Logs", c.h_log)],
)

s2 = [
    (
        "5",
        "L&#237;mite por IP",
        "Agrupa IPv4 / IPv6 <code>/64</code> con <b>governor</b>: cuotas estrictas de <b>Register</b> y <b>Lookup</b> por minuto y tope de slots simult&#225;neos.",
        ["IpLimiter", "limiter_key"],
        [("firewall", "Anti-abuso<br>rate-limit por IP")],
        None,
    ),
    (
        "6",
        "Register (Host)",
        "El Host registra su ID de 9 d&#237;gitos. Inserta un slot con <b>oneshot</b> en <b>DashMap</b> y responde <code>Registered { ttl: 600 }</code>.",
        ["handle_register", "SlotTable::insert"],
        [("computer", "Host conectado<br>(espera en select!)")],
        None,
    ),
    (
        "7",
        "Lookup (Operador)",
        "El Agente env&#237;a <code>Lookup { session_id }</code>. Retira el slot de forma at&#243;mica (<b>un solo uso</b>) y entrega su stream al Host.",
        ["handle_lookup", "SlotTable::take"],
        [("laptop", "Agente emparejado<br>por oneshot")],
        None,
    ),
    (
        "8",
        "Puente de control",
        "Responde <code>Paired</code> a ambos. A partir de aqu&#237; <b>no parsea nada</b>: copia bytes cifrados en b&#250;feres de <b>16 KiB</b>.",
        ["bridge_streams", "RelayResponse::Paired"],
        [("key", "Tr&#225;fico opaco E2E<br>(relay ciego)")],
        "Nunca ve contrase&#241;as ni video",
    ),
    (
        "9",
        "Puente de video",
        "Por cada stream unidireccional abierto (hasta <b>8 por sentido</b>), abre otro espejo al extremo contrario con contrapresi&#243;n QUIC.",
        ["bridge_uni_streams", "MAX_VIDEO_STREAMS"],
        [("network", "Contrapresi&#243;n QUIC<br>sin desbordar RAM")],
        None,
    ),
]
s2_hdr = []
for k, (num, title, text, classes, resources, warn) in enumerate(s2):
    h, _ = c.column(c.col_x + k * s2_colw, lane2_y, s2_colw, num, title, NAVY, text, classes, resources, warn=warn)
    s2_hdr.append(h)

log_y = lane2_y + c.h_hdr + c.h_what + c.h_code + c.h_res
c.log_bar(
    log_y,
    "<b>Observabilidad (tracing + journald):</b> registra eventos de ciclo de vida del servicio. "
    "Nunca escribe secretos, contrase&#241;as ni payloads de sesi&#243;n.",
    icon="logs",
)

# Connectors
gap1 = s2_y - 26
x_from = c.col_x + 2 * s1_colw + s1_colw / 2
x_to = c.col_x + s2_colw / 2
c.edge(
    s1_res[2],
    s2_title,
    "conexiones QUIC entrantes (Host / Operador)",
    ARROW + f"exitX=0.5;exitY=1;entryX={round((x_to - c.col_x) / (3 * s2_colw + 80), 3)};entryY=0;",
    [(x_from, gap1), (x_to, gap1)],
)

x_from2 = c.col_x + 4 * s2_colw + s2_colw / 2
x_to2 = s3_x + s3_colw / 2
gap2 = s2_y - 44
c.edge(
    s2_hdr[4],
    s3_first_res,
    "",
    ARROW + "strokeColor=#B45309;fontColor=#92400E;exitX=0.5;exitY=0;entryX=0.5;entryY=1;",
    [(x_from2, gap2), (x_to2, gap2)],
)
c.box(
    x_to2 + 12,
    s2_y - 46,
    430,
    36,
    "<b>Despliegue en VPS Linux</b> &#8594; conexi&#243;n global sin abrir puertos",
    "fontFamily=Segoe UI;html=1;fontSize=12;fontColor=#92400E;align=left;verticalAlign=middle;strokeColor=none;fillColor=none;",
)

page_h = c.footer(
    log_y + c.h_log + 22,
    "Invariantes de seguridad y l&#237;mites del Relay:",
    "clave privada con permisos &gt;0600 o symlink impide arrancar &#183; NotFound no revela si un ID no existe, caduc&#243; o ya se us&#243; &#183; "
    "el cifrado E2E (SPAKE2 + ChaCha20-Poly1305) impide que el servidor lea pantalla o teclado &#183; "
    "solo UDP/QUIC (sin respaldo TCP)",
    ext_arrow_label="despliegue / red externa",
)

c.write(OUT, page_h)
