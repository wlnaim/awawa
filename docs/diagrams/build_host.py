"""Generates Awawa_Host_Flow.drawio (Technical Service Blueprint for awawa-host)."""
from pathlib import Path
from blueprint_lib import ARROW, BLUE, GREY, NAVY, BlueprintCanvas

OUT = Path(__file__).with_name("Awawa_Host_Flow.drawio")
c = BlueprintCanvas("awawa-host-flow", "Awawa Host - Flujo extremo a extremo")

c.title_block(
    "Awawa Host (Equipo asistido) &#8212; flujo de sesi&#243;n, captura adaptativa y consentimiento",
    "Cada columna es un paso. En cada paso: qu&#233; ocurre, el c&#243;digo Rust que lo ejecuta y los recursos / APIs de Windows que toca.",
)

s1_y = 96
s1_colw = 270
s1_w = 4 * s1_colw
lane1_y = s1_y + c.h_title

# Section 1: Startup and relay registration
c.section_title(c.col_x, s1_y, s1_w, "<b>1 &#183; Arranque y registro en el relay p&#250;blico</b>", BLUE)
c.lane_labels(lane1_y + c.h_hdr, [("Qu&#233; ocurre", c.h_what), ("C&#243;digo", c.h_code), ("Recursos", c.h_res)])

s1 = [
    (
        "1",
        "Leer perfil protegido",
        "Carga la configuraci&#243;n del relay y su <b>pin verificado</b> desde el almac&#233;n protegido del sistema (sin exponer par&#225;metros en accesos directos).",
        ["awawa_host::main", "RelayPin"],
        [("shield", "Almac&#233;n protegido<br>del sistema"), ("computer", "awawa-host.exe")],
        None,
    ),
    (
        "2",
        "Generar credenciales",
        "Crea un <b>ID de 9 d&#237;gitos</b> y una <b>contrase&#241;a ef&#237;mera</b> con el CSPRNG del SO. Nada se reutiliza entre sesiones.",
        ["HostCredentials", "SessionId"],
        [("key", "Windows CNG<br>BCryptGenRandom")],
        None,
    ),
    (
        "3",
        "Conectar por QUIC",
        "Abre conexi&#243;n saliente <b>UDP</b> hacia el relay (sin abrir puertos locales) y valida el certificado fijado del servidor.",
        ["RelayClient", "PinnedCertVerifier"],
        [("network", "QUIC / TLS 1.3<br>conexi&#243;n saliente"), ("cert", "Certificado fijado<br>(sin TOFU)")],
        None,
    ),
    (
        "4",
        "Registrar y esperar",
        "Env&#237;a <b>Register</b> al relay (TTL 600 s). Muestra ID y contrase&#241;a temporal en pantalla para compartir por mensajer&#237;a.",
        ["HostNet", "HostApp"],
        [("monitor", "Awawa - Este equipo<br>(eframe / egui)"), ("user", "Usuario asistido")],
        None,
    ),
]
s1_res = []
for k, (num, title, text, classes, resources, warn) in enumerate(s1):
    _, r = c.column(c.col_x + k * s1_colw, lane1_y, s1_colw, num, title, BLUE, text, classes, resources, warn=warn)
    s1_res.append(r)

# Section 3: Revocation & Secure Desktop (top-right)
s3_x = c.col_x + s1_w + 50
s3_w = c.right - s3_x
s3_colw = s3_w / 3
c.section_title(s3_x, s1_y, s3_w, "<b>3 &#183; Escritorio seguro (UAC) y revocaci&#243;n inmediata</b>", GREY)
s3 = [
    (
        "11",
        "Escritorio seguro / UAC",
        "Detecta cambio a <b>Winlogon/UAC</b> o bloqueo de sesi&#243;n y suspende captura e entrada al instante (nunca cae a GDI en UAC).",
        ["DesktopSessionMonitor", "probe_input_desktop"],
        [("shield", "Windows Desktop<br>UAC / Lock Screen")],
        None,
    ),
    (
        "12",
        "Revocar control",
        "El bot&#243;n rojo del banner, <b>Pause</b> / <b>Ctrl+Alt+Fin</b> o el cierre del agente revocan la sesi&#243;n sin bloquearse por captura.",
        ["RevocationSignal", "HostController"],
        [("user", "Kill-switch local<br>siempre visible")],
        None,
    ),
    (
        "13",
        "Dead-Man Switch",
        "Libera todas las teclas y botones retenidos, cierra streams QUIC y rota las credenciales ef&#237;meras para la siguiente sesi&#243;n.",
        ["ActiveInputTracker", "SessionRevocation"],
        [("gear", "SendInput flush<br>+ cierre QUIC")],
        None,
    ),
]
s3_first_res = None
for k, (num, title, text, classes, resources, warn) in enumerate(s3):
    _, r = c.column(s3_x + k * s3_colw, lane1_y, s3_colw, num, title, GREY, text, classes, resources, warn=warn)
    if k == 0:
        s3_first_res = r

# Section 2: Inside active session (bottom full width, 6 columns)
s2_y = s1_y + c.h_title + c.h_hdr + c.h_what + c.h_code + c.h_res + 70
s2_w = c.right - c.col_x
s2_colw = s2_w / 6
s2_title = c.section_title(
    c.col_x,
    s2_y,
    4 * s2_colw - 20,
    "<b>2 &#183; Autenticaci&#243;n E2E, aprobaci&#243;n local, captura adaptativa y control</b> &#8212; crate <b>awawa-host</b> + <b>capture-win</b> + <b>input-win</b>",
    NAVY,
    icon="computer",
)
lane2_y = s2_y + c.h_title
c.lane_labels(
    lane2_y + c.h_hdr,
    [("Qu&#233; ocurre", c.h_what), ("C&#243;digo", c.h_code), ("Recursos", c.h_res), ("Garant&#237;as", c.h_log)],
)

s2 = [
    (
        "5",
        "Handshake SPAKE2",
        "Al emparejarse con el agente, ejecuta <b>SPAKE2</b> + HKDF sobre el canal opaco del relay y deriva <b>ChaCha20-Poly1305</b> + c&#243;digo SAS.",
        ["AuthenticatingPake", "SecureChannel"],
        [("key", "Cifrado E2E<br>SPAKE2 + AEAD")],
        None,
    ),
    (
        "6",
        "Aprobaci&#243;n local",
        "Abre di&#225;logo obligatorio con nombre saneado del agente, permisos y SAS. Aceptar se desbloquea tras <b>1.5 s</b>; expira en <b>60 s</b>.",
        ["PendingLocalConsent", "ConsentTimer", "HostController"],
        [("user", "Di&#225;logo local<br>Aceptar / Rechazar")],
        None,
    ),
    (
        "7",
        "Banner protegido",
        "Solo tras aprobar nace <b>ApprovedActiveSession</b>. Muestra el banner rojo superior y registra su <b>ProtectedRect</b> para bloquear clics remotos.",
        ["ApprovedActiveSession", "ProtectedWindowGuard"],
        [("shield", "Banner kill-switch<br>+ exclusi&#243;n geom&#233;trica")],
        None,
    ),
    (
        "8",
        "Captura adaptativa",
        "Si corre en <b>RDP</b> usa GDI directo. Si no, intenta <b>DXGI</b> + prueba de pantalla negra en el 1er frame y cambia a <b>GDI</b> en PCs sin GPU.",
        ["WindowsDesktopCapture", "ConsentGatedCapturer", "GdiBitBltCapture"],
        [("monitor", "DXGI / GDI BitBlt<br>(RDP y sin GPU)")],
        "Funciona en RDP y servidores sin GPU",
    ),
    (
        "9",
        "Mosaicos zstd",
        "Extrae <b>dirty_rects</b>, divide en mosaicos, comprime con <b>zstd</b>, cifra y env&#237;a en hasta <b>8 streams QUIC</b> unidireccionales.",
        ["TileEncoder", "VideoStreamSealer"],
        [("network", "Video cifrado<br>zstd + AEAD")],
        None,
    ),
    (
        "10",
        "Inyecci&#243;n segura",
        "Aplica teclado y rat&#243;n con <b>SendInput</b> solo si la sesi&#243;n est&#225; aprobada, el foco no est&#225; en el banner y el <b>heartbeat</b> est&#225; vivo.",
        ["SessionGate", "windows_input_dispatcher", "ActiveInputTracker"],
        [("gear", "Win32 SendInput<br>VIRTUALDESK")],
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
    "<b>M&#225;quina Type-State (awawa-protocol):</b> WaitingForRequest &#8594; PendingLocalConsent &#8594; ApprovedActiveSession. "
    "El compilador impide capturar pantalla o inyectar entrada sin aprobaci&#243;n local activa.",
    icon="shield",
)

# Connectors
gap1 = s2_y - 26
x_from = c.col_x + 3 * s1_colw + s1_colw / 2
x_to = c.col_x + s2_colw / 2
c.edge(
    s1_res[3],
    s2_title,
    "el relay empareja al agente (Paired)",
    ARROW + f"exitX=0.5;exitY=1;entryX={round((x_to - c.col_x) / (4 * s2_colw - 20), 3)};entryY=0;",
    [(x_from, gap1), (x_to, gap1)],
)

x_from2 = c.col_x + 5 * s2_colw + s2_colw / 2
x_to2 = s3_x + s3_colw / 2
gap2 = s2_y - 44
c.edge(
    s2_hdr[5],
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
    "<b>UAC / revocaci&#243;n / fin de heartbeat</b> &#8594; suspensi&#243;n o cierre",
    "fontFamily=Segoe UI;html=1;fontSize=12;fontColor=#92400E;align=left;verticalAlign=middle;strokeColor=none;fillColor=none;",
)

page_h = c.footer(
    log_y + c.h_log + 22,
    "Cu&#225;ndo el Host detiene o rechaza la sesi&#243;n (fail-closed):",
    "3 contrase&#241;as err&#243;neas rotan credenciales &#183; modal sin respuesta tras 60 s rechaza por defecto &#183; "
    "foco en el banner bloquea teclado remoto &#183; p&#233;rdida de heartbeat libera teclas &#183; "
    "certificado distinto del fijado aborta QUIC &#183; sin pantalla activa avisa al operador",
    ext_arrow_label="eventos de corte / UAC",
)

c.write(OUT, page_h)
