"""Generates Awawa_Operator_Flow.drawio (Technical Service Blueprint for awawa-operator)."""
from pathlib import Path
from blueprint_lib import ARROW, BLUE, GREY, NAVY, BlueprintCanvas

OUT = Path(__file__).with_name("Awawa_Operator_Flow.drawio")
c = BlueprintCanvas("awawa-operator-flow", "Awawa Agente de Soporte - Flujo extremo a extremo")

c.title_block(
    "Awawa Agente de Soporte (Operador) &#8212; conexi&#243;n, visor remoto y control",
    "Cada columna es un paso. En cada paso: qu&#233; ocurre, el c&#243;digo Rust que lo ejecuta y los recursos que toca.",
)

s1_y = 96
s1_colw = 270
s1_w = 4 * s1_colw
lane1_y = s1_y + c.h_title

# Section 1: Launch & connection form
c.section_title(c.col_x, s1_y, s1_w, "<b>1 &#183; Inicio, formulario y b&#250;squeda en el relay</b>", BLUE)
c.lane_labels(lane1_y + c.h_hdr, [("Qu&#233; ocurre", c.h_what), ("C&#243;digo", c.h_code), ("Recursos", c.h_res)])

s1 = [
    (
        "1",
        "Cargar perfil protegido",
        "Lee el relay activo, su <b>pin verificado</b> (y clave de servicio opcional) desde el almac&#233;n protegido del sistema.",
        ["awawa_operator::main", "RelayPin"],
        [("shield", "Almac&#233;n protegido<br>del sistema"), ("laptop", "awawa-operator.exe")],
        None,
    ),
    (
        "2",
        "Capturar ID y clave",
        "El t&#233;cnico escribe el <b>ID de sesi&#243;n</b> (9 d&#237;gitos, con prefijo de relay opcional), la <b>contrase&#241;a temporal</b> y su nombre.",
        ["OperatorApp", "FormInput"],
        [("user", "Agente de soporte"), ("monitor", "Formulario<br>(eframe / egui)")],
        None,
    ),
    (
        "3",
        "Validar y sanear",
        "Valida el ID de sesi&#243;n, elimina caracteres invisibles/bidi del nombre declarado y fija las capacidades solicitadas.",
        ["parse_routed_session_id", "form::validate"],
        [("shield", "Validaci&#243;n estricta<br>sin secretos en Debug")],
        None,
    ),
    (
        "4",
        "Lookup en el relay",
        "Abre conexi&#243;n QUIC saliente hacia el relay fijado y env&#237;a <b>Lookup</b> (consumo &#250;nico del slot).",
        ["RelayTransport", "RelayClient"],
        [("network", "QUIC / TLS 1.3<br>conexi&#243;n saliente"), ("cert", "PinnedCertVerifier")],
        None,
    ),
]
s1_res = []
for k, (num, title, text, classes, resources, warn) in enumerate(s1):
    _, r = c.column(c.col_x + k * s1_colw, lane1_y, s1_colw, num, title, BLUE, text, classes, resources, warn=warn)
    s1_res.append(r)

# Section 3: Focus loss, unattended & disconnect
s3_x = c.col_x + s1_w + 50
s3_w = c.right - s3_x
s3_colw = s3_w / 3
c.section_title(s3_x, s1_y, s3_w, "<b>3 &#183; Seguridad de foco, acceso desatendido y cierre</b>", GREY)
s3 = [
    (
        "10",
        "P&#233;rdida de foco",
        "Si la ventana pierde el foco o el cursor sale del lienzo, libera teclas y botones activos para evitar teclas pegadas.",
        ["InputCapture"],
        [("gear", "Liberaci&#243;n segura<br>de estado de entrada")],
        None,
    ),
    (
        "11",
        "Modo desatendido",
        "Verifica la firma ef&#237;mera X25519 del servicio contra su clave p&#250;blica <b>Ed25519</b> fijada antes de enviar la contrase&#241;a.",
        ["OperatorUnattendedHandshake", "parse_host_key"],
        [("key", "Pin Ed25519<br>(sin TOFU)")],
        None,
    ),
    (
        "12",
        "Cierre y limpieza",
        "Al desconectar o cerrar, borra la contrase&#241;a en memoria con <b>zeroize</b> y cierra el t&#250;nel QUIC limpiamente.",
        ["ConnectionParams::drop", "OperatorApp"],
        [("shield", "Zeroize RAM<br>+ cierre QUIC")],
        None,
    ),
]
s3_first_res = None
for k, (num, title, text, classes, resources, warn) in enumerate(s3):
    _, r = c.column(s3_x + k * s3_colw, lane1_y, s3_colw, num, title, GREY, text, classes, resources, warn=warn)
    if k == 0:
        s3_first_res = r

# Section 2: E2E handshake, video viewer & input capture (5 columns)
s2_y = s1_y + c.h_title + c.h_hdr + c.h_what + c.h_code + c.h_res + 70
s2_w = c.right - c.col_x
s2_colw = s2_w / 5
s2_title = c.section_title(
    c.col_x,
    s2_y,
    3 * s2_colw + 80,
    "<b>2 &#183; Handshake E2E, visor de video en tiempo real y captura de entrada</b> &#8212; crate <b>awawa-operator</b>",
    NAVY,
    icon="laptop",
)
lane2_y = s2_y + c.h_title
c.lane_labels(
    lane2_y + c.h_hdr,
    [("Qu&#233; ocurre", c.h_what), ("C&#243;digo", c.h_code), ("Recursos", c.h_res), ("Telemetr&#237;a", c.h_log)],
)

s2 = [
    (
        "5",
        "SPAKE2 y espera SAS",
        "Ejecuta <b>SPAKE2</b> extremo a extremo (la contrase&#241;a nunca llega al relay). Muestra el c&#243;digo <b>SAS</b> y cuenta regresiva de 60 s.",
        ["OperatorHandshake", "Countdown"],
        [("key", "SPAKE2 + HKDF<br>ChaCha20-Poly1305")],
        None,
    ),
    (
        "6",
        "Decodificar video",
        "Acepta hasta <b>8 streams QUIC</b> unidireccionales, descifra paquetes AEAD y descomprime mosaicos <b>zstd</b> sobre el framebuffer BGRA.",
        ["VideoStreamOpener", "TileDecoder", "FrameBuffer"],
        [("network", "Streams de video<br>zstd + AEAD")],
        None,
    ),
    (
        "7",
        "Renderizar visor",
        "Dibuja el escritorio remoto con <b>wgpu / egui</b>, actualiza cursor remoto y muestra m&#233;tricas en vivo (<b>RTT</b>, <b>FPS</b>, monitor).",
        ["OperatorApp", "ViewportState", "SessionStats"],
        [("monitor", "Visor interactivo<br>eframe / wgpu")],
        "Probado Caribe &#8596; Las Vegas (~160 ms RTT)",
    ),
    (
        "8",
        "Capturar entrada",
        "Normaliza coordenadas del puntero a <b>[0..65535]</b> multimonitor y captura scancodes f&#237;sicos (incluyendo <code>Ctrl+C/V</code>).",
        ["InputCapture", "keymap", "NormalizedPoint"],
        [("gear", "Teclado f&#237;sico<br>+ rat&#243;n normalizado")],
        None,
    ),
    (
        "9",
        "Enviar comandos",
        "Serializa <b>RemoteInputCommand</b> y latidos peri&#243;dicos (<i>heartbeat</i>) y los env&#237;a cifrados al Host por el canal de control.",
        ["SecureChannel", "ClientToHostMessage"],
        [("network", "Canal AEAD<br>control + heartbeat")],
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
    "<b>Barra de estado en vivo:</b> selector de monitor, escala (Ajustar / 1:1), <b>RTT (ms)</b>, <b>FPS</b>, indicador de "
    "<i>Entrada capturada</i> y avisos claros si el Host entra en UAC o no tiene pantalla conectada.",
    icon="logs",
)

# Connectors
gap1 = s2_y - 26
x_from = c.col_x + 3 * s1_colw + s1_colw / 2
x_to = c.col_x + s2_colw / 2
c.edge(
    s1_res[3],
    s2_title,
    "relay responde Paired y abre puente opaco",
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
    "<b>P&#233;rdida de foco / desconexi&#243;n</b> &#8594; limpieza segura",
    "fontFamily=Segoe UI;html=1;fontSize=12;fontColor=#92400E;align=left;verticalAlign=middle;strokeColor=none;fillColor=none;",
)

page_h = c.footer(
    log_y + c.h_log + 22,
    "Cu&#225;ndo el Agente de Soporte aborta la conexi&#243;n (fail-closed):",
    "certificado del relay distinto del pin fijado &#183; contrase&#241;a incorrecta (cierre &lt;50 ms) &#183; "
    "exceso de intentos de Lookup por IP (RateLimited) &#183; rechazo o timeout de 60 s en el Host &#183; "
    "en modo desatendido, clave Ed25519 distinta aborta antes de enviar la contrase&#241;a",
    ext_arrow_label="eventos de cierre / foco",
)

c.write(OUT, page_h)
