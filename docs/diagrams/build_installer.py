"""Generates Awawa_Installer_Flow.drawio (Technical Service Blueprint for awawa-installer / Awawa-Setup)."""
from pathlib import Path
from blueprint_lib import ARROW, BLUE, GREY, NAVY, BlueprintCanvas

OUT = Path(__file__).with_name("Awawa_Installer_Flow.drawio")
c = BlueprintCanvas("awawa-installer-flow", "Awawa-Setup - Flujo extremo a extremo")

c.title_block(
    "Awawa-Setup (Instalador Windows) &#8212; instalaci&#243;n en 2&#8211;3 clics con cat&#225;logo embebido",
    "Cada columna es un paso. En cada paso: qu&#233; ocurre, el c&#243;digo Rust que lo ejecuta y los recursos / controles de Windows que toca.",
)

s1_y = 96
s1_colw = 270
s1_w = 4 * s1_colw
lane1_y = s1_y + c.h_title

# Section 1: Safe startup & 2-3 click wizard
c.section_title(c.col_x, s1_y, s1_w, "<b>1 &#183; Arranque seguro y selecci&#243;n simple (2&#8211;3 clics)</b>", BLUE)
c.lane_labels(lane1_y + c.h_hdr, [("Qu&#233; ocurre", c.h_what), ("C&#243;digo", c.h_code), ("Recursos", c.h_res)])

s1 = [
    (
        "1",
        "Defensa anti-DLL",
        "Primera instrucci&#243;n de <code>main()</code>: restringe b&#250;squeda de DLLs a <b>System32</b> + 17 DLLs en <code>/DELAYLOAD</code>.",
        ["restrict_dll_search_to_system32", "awawa-installer/build.rs"],
        [("shield", "Anti DLL-Hijacking<br>(seguro en Descargas)")],
        None,
    ),
    (
        "2",
        "Cargar cat&#225;logo",
        "Lee el cat&#225;logo de relays embebido al compilar y valida su integridad, formato y huellas <b>SHA-256</b>.",
        ["embedded_catalog", "RelayCatalog::parse"],
        [("cert", "Cat&#225;logo embebido<br>(pines verificados)")],
        None,
    ),
    (
        "3",
        "Elegir rol",
        "Pantalla limpia con dos botones grandes: <b>Recibir soporte (Host)</b> o <b>Dar soporte (Agente)</b>, m&#225;s Mantenimiento.",
        ["InstallerApp::role_screen"],
        [("user", "Usuario final<br>(sin conocimientos IT)")],
        None,
    ),
    (
        "4",
        "Elegir relay activo",
        "El servidor p&#250;blico activo ya viene preseleccionado. Sin archivos externos, sin IPs ni claves manuales.",
        ["render_catalog_selector", "host_screen / operator_screen"],
        [("monitor", "Selector de relays<br>+ Avanzado plegado")],
        "Cero intercambio de archivos en camino feliz",
    ),
]
s1_res = []
for k, (num, title, text, classes, resources, warn) in enumerate(s1):
    _, r = c.column(c.col_x + k * s1_colw, lane1_y, s1_colw, num, title, BLUE, text, classes, resources, warn=warn)
    s1_res.append(r)

# Section 3: Advanced options & reproducible packaging
s3_x = c.col_x + s1_w + 50
s3_w = c.right - s3_x
s3_colw = s3_w / 3
c.section_title(s3_x, s1_y, s3_w, "<b>3 &#183; Opciones avanzadas (plegadas) y empaquetado</b>", GREY)
s3 = [
    (
        "10",
        "Relay local / privado",
        "Opcionalmente instala un relay local como tarea <code>LOCAL SERVICE</code> + regla de firewall o importa configuraci&#243;n privada.",
        ["HostRelaySource::Local", "ConnectionInfo"],
        [("firewall", "Red local / privado<br>(modo avanzado)")],
        None,
    ),
    (
        "11",
        "Acceso desatendido",
        "Instala <b>awawa-service.exe</b> y env&#237;a contrase&#241;a por canal IPC administrativo protegido (Argon2id + DPAPI, <b>zeroize</b>).",
        ["ConfigurePassword", "Secrets"],
        [("service", "Servicio Windows<br>DPAPI + Argon2id")],
        None,
    ),
    (
        "12",
        "CLI y release",
        "Soporta simulaci&#243;n <code>--dry-run</code> y listado de relays. <b>package.ps1</b> compila release reproducible (<code>/Brepro</code>, CFG, <code>+crt-static</code>).",
        ["parse_cli", "scripts/package.ps1"],
        [("terminal", "Awawa-Setup.exe<br>build reproducible")],
        None,
    ),
]
s3_first_res = None
for k, (num, title, text, classes, resources, warn) in enumerate(s3):
    _, r = c.column(s3_x + k * s3_colw, lane1_y, s3_colw, num, title, GREY, text, classes, resources, warn=warn)
    if k == 0:
        s3_first_res = r

# Section 2: Pure plan, verified extraction & non-elevated launch (5 columns)
s2_y = s1_y + c.h_title + c.h_hdr + c.h_what + c.h_code + c.h_res + 70
s2_w = c.right - c.col_x
s2_colw = s2_w / 5
s2_title = c.section_title(
    c.col_x,
    s2_y,
    3 * s2_colw + 80,
    "<b>2 &#183; Plan puro, extracci&#243;n verificada con SHA-256 y lanzamiento limpio</b> &#8212; crate <b>awawa-installer</b>",
    NAVY,
    icon="gear",
)
lane2_y = s2_y + c.h_title
c.lane_labels(
    lane2_y + c.h_hdr,
    [("Qu&#233; ocurre", c.h_what), ("C&#243;digo", c.h_code), ("Recursos", c.h_res), ("Registro", c.h_log)],
)

s2 = [
    (
        "5",
        "Construir plan puro",
        "Genera <code>Vec&lt;Action&gt;</code> determinista. En modo cat&#225;logo omite el relay local, retira instalaciones previas y no exporta archivos.",
        ["plan::host_plan", "plan::operator_plan"],
        [("terminal", "Plan puro testeable<br>(--dry-run)")],
        None,
    ),
    (
        "6",
        "Blindar carpetas",
        "Crea la carpeta bajo <code>Program Files</code> con due&#241;o expl&#237;cito <b>Administradores</b> y DACL protegida (usuarios solo lectura).",
        ["CreateInstallDir", "ValidateProgramFiles"],
        [("shield", "DACL SY / BA / BU<br>(falla si manipulada)")],
        None,
    ),
    (
        "7",
        "Extraer con SHA-256",
        "Descomprime con <b>zstd</b> los ejecutables embebidos, verifica su <b>SHA-256</b> byte a byte y escribe de forma at&#243;mica.",
        ["payload::extract", "RealSystem::run_plan"],
        [("files", "Binarios Windows<br>verificados SHA-256")],
        None,
    ),
    (
        "8",
        "Almac&#233;n y accesos",
        "Guarda el perfil del relay y su pin en el <b>almac&#233;n protegido</b> (cifrado/DACL) y crea accesos directos limpios sin credenciales.",
        ["ProtectedProfileStore", "CreateShortcut"],
        [("key", "Registro / almac&#233;n<br>cifrado protegido"), ("computer", "Accesos directos<br>limpios")],
        None,
    ),
    (
        "9",
        "Abrir sin UAC",
        "Pantalla final con instrucciones simples y bot&#243;n <b>Abrir ahora</b>: lanza la app v&#237;a <code>explorer.exe</code> sin heredar UAC.",
        ["launch_installed_app", "finished_screen"],
        [("laptop", "Sesi&#243;n normal<br>listo para conectar")],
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
    "<b>Bit&#225;cora auditable sin secretos:</b> cada ejecuci&#243;n registra el avance paso a paso visible en "
    "<i>Ver detalle t&#233;cnico</i>. Ninguna contrase&#241;a ni clave privada se escribe en logs, argumentos ni historial de deshacer.",
    icon="logs",
)

# Connectors
gap1 = s2_y - 26
x_from = c.col_x + 3 * s1_colw + s1_colw / 2
x_to = c.col_x + s2_colw / 2
c.edge(
    s1_res[3],
    s2_title,
    "clic en Instalar (hilo worker dedicado)",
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
    "<b>Modo avanzado / desatendido / CLI</b> &#8594; misma base segura",
    "fontFamily=Segoe UI;html=1;fontSize=12;fontColor=#92400E;align=left;verticalAlign=middle;strokeColor=none;fillColor=none;",
)

page_h = c.footer(
    log_y + c.h_log + 22,
    "Controles fail-closed del Instalador:",
    "falla cerrado si la carpeta de instalaci&#243;n tiene due&#241;o/DACL no confiable &#183; falla al compilar si el cat&#225;logo es inv&#225;lido &#183; "
    "SHA-256 distinto al extraer aborta instalaci&#243;n &#183; contrase&#241;a desatendida borrada con zeroize &#183; "
    "perfil y pin nunca expuestos en argumentos de acceso directo",
    ext_arrow_label="modos avanzados / CLI",
)

c.write(OUT, page_h)
