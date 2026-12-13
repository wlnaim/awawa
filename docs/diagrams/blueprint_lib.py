"""Shared builder for Awawa Technical Service Blueprint diagrams (.drawio).

Replicates the layered end-to-end Process-Code-Resources matrix style
(Segoe UI + Consolas purple code chips + chevron step headers + orthogonal
semantic arrows + fail-closed red callout + legend).
"""
import html
from pathlib import Path

FONT = "fontFamily=Segoe UI;"
TEXT = FONT + "html=1;whiteSpace=wrap;fontSize=12;fontColor=#1F2937;"
CELL = "rounded=0;html=1;whiteSpace=wrap;strokeColor=#D5DCE6;"
CHIP = (
    "rounded=1;arcSize=30;html=1;fontFamily=Consolas;fontSize=11;fontColor=#3B1F78;"
    "fillColor=#EFE8FB;strokeColor=#8B6CCF;"
)

BLUE = "#2E75B6"
NAVY = "#1F4E79"
GREY = "#6B7280"

LANE_FILL = {
    "what": "#FFFFFF",
    "code": "#FAF8FE",
    "res": "#F5F8FC",
    "log": "#FFFFFF",
}

# Built-in draw.io stencils (offline-safe in draw.io desktop CLI).
ICONS = {
    "user": "shape=mxgraph.azure.user;html=1;fillColor=#0078D4;strokeColor=none;",
    "computer": "shape=mxgraph.azure.computer;html=1;fillColor=#0078D4;strokeColor=none;",
    "laptop": "shape=mxgraph.azure.laptop;html=1;fillColor=#0078D4;strokeColor=none;",
    "server": "shape=mxgraph.azure.server_rack;html=1;fillColor=#0078D4;strokeColor=none;",
    "cloud": "shape=mxgraph.azure.cloud;html=1;fillColor=#0078D4;strokeColor=none;",
    "lock": "shape=mxgraph.azure.access_control;html=1;fillColor=#1F4E79;strokeColor=none;",
    "key": "image;aspect=fixed;html=1;image=img/lib/azure2/security/Key_Vaults.svg;",
    "shield": "image;aspect=fixed;html=1;image=img/lib/azure2/security/Azure_Sentinel.svg;",
    "network": "image;aspect=fixed;html=1;image=img/lib/azure2/networking/Virtual_Networks.svg;",
    "firewall": "image;aspect=fixed;html=1;image=img/lib/azure2/networking/Firewalls.svg;",
    "monitor": "image;aspect=fixed;html=1;image=img/lib/azure2/general/Browser.svg;",
    "files": "image;aspect=fixed;html=1;image=img/lib/azure2/general/Folder_Blank.svg;",
    "gear": "image;aspect=fixed;html=1;image=img/lib/azure2/general/Controls.svg;",
    "terminal": "image;aspect=fixed;html=1;image=img/lib/azure2/general/Code.svg;",
    "vm": "image;aspect=fixed;html=1;image=img/lib/azure2/compute/Virtual_Machine.svg;",
    "service": "image;aspect=fixed;html=1;image=img/lib/azure2/compute/Function_Apps.svg;",
    "logs": "image;aspect=fixed;html=1;image=img/lib/azure2/devops/Application_Insights.svg;",
    "cert": "image;aspect=fixed;html=1;image=img/lib/azure2/security/Keys.svg;",
}

ARROW = (
    "edgeStyle=orthogonalEdgeStyle;rounded=1;html=1;endArrow=block;endFill=1;strokeWidth=2;"
    "strokeColor=#1F2937;fontFamily=Segoe UI;fontSize=12;fontColor=#1F2937;labelBackgroundColor=#FFFFFF;"
)


def esc(s: str) -> str:
    return html.escape(s, quote=True)


class BlueprintCanvas:
    def __init__(self, diagram_id: str, diagram_name: str, right: int = 2240):
        self.diagram_id = diagram_id
        self.diagram_name = diagram_name
        self.right = right
        self.x0 = 30
        self.lbl = 116
        self.col_x = self.x0 + self.lbl
        self.h_title = 32
        self.h_hdr = 46
        self.h_what = 104
        self.h_code = 104
        self.h_res = 132
        self.h_log = 62
        self.cells: list[str] = []
        self._next = 2

    def nid(self) -> str:
        self._next += 1
        return f"c{self._next}"

    def box(self, x, y, w, h, value="", style="", parent="1") -> str:
        i = self.nid()
        self.cells.append(
            f'<mxCell id="{i}" value="{esc(value)}" style="{style}" vertex="1" parent="{parent}">'
            f'<mxGeometry x="{x}" y="{y}" width="{w}" height="{h}" as="geometry"/></mxCell>'
        )
        return i

    def edge(self, src, dst, value="", style="", points=None) -> str:
        i = self.nid()
        pts = ""
        if points:
            pts = (
                '<Array as="points">'
                + "".join(f'<mxPoint x="{px}" y="{py}"/>' for px, py in points)
                + "</Array>"
            )
        self.cells.append(
            f'<mxCell id="{i}" value="{esc(value)}" style="{style}" edge="1" parent="1" source="{src}" target="{dst}">'
            f'<mxGeometry relative="1" as="geometry">{pts}</mxGeometry></mxCell>'
        )
        return i

    def title_block(self, title: str, subtitle: str):
        self.box(
            self.x0,
            18,
            self.right - self.x0,
            34,
            f"<b>{title}</b>",
            TEXT + "fontSize=22;align=left;verticalAlign=middle;strokeColor=none;fillColor=none;",
        )
        self.box(
            self.x0,
            52,
            self.right - self.x0,
            26,
            subtitle,
            TEXT + "fontSize=13;fontColor=#4B5563;align=left;verticalAlign=middle;strokeColor=none;fillColor=none;",
        )

    def section_title(self, x, y, w, text, fill, icon=None) -> str:
        t = self.box(
            x,
            y,
            w,
            self.h_title - 4,
            text,
            TEXT
            + f"rounded=1;arcSize=12;fillColor={fill};strokeColor=none;fontColor=#FFFFFF;fontSize=14;"
            + "align=left;verticalAlign=middle;spacingLeft="
            + ("40" if icon else "12")
            + ";",
        )
        if icon:
            self.box(x + 8, y + 2, 24, 24, "", ICONS[icon])
        return t

    def lane_labels(self, y, lanes):
        yy = y
        for name, h in lanes:
            self.box(
                self.x0,
                yy,
                self.lbl - 6,
                h,
                f"<b>{name}</b>",
                TEXT
                + "fontSize=12;fontColor=#4B5563;align=right;verticalAlign=middle;strokeColor=none;"
                + "fillColor=none;spacingRight=8;",
            )
            yy += h

    def header(self, x, y, w, num, title, fill) -> str:
        shape = "shape=step;perimeter=stepPerimeter;fixedSize=1;size=16;"
        return self.box(
            x,
            y + 4,
            w,
            self.h_hdr - 8,
            f"<b>{num}&nbsp;&nbsp;{title}</b>",
            TEXT
            + shape
            + f"fillColor={fill};strokeColor=none;fontColor=#FFFFFF;fontSize=13;"
            + "align=center;verticalAlign=middle;spacingLeft=10;",
        )

    def what_cell(self, x, y, w, text) -> str:
        return self.box(
            x,
            y,
            w,
            self.h_what,
            text,
            CELL
            + TEXT
            + f"fillColor={LANE_FILL['what']};align=left;verticalAlign=top;"
            + "spacingLeft=10;spacingRight=8;spacingTop=8;",
        )

    def code_cell(self, x, y, w, classes, note=None) -> str:
        cell = self.box(x, y, w, self.h_code, "", CELL + f"fillColor={LANE_FILL['code']};")
        yy = y + 10
        for c in classes:
            self.box(x + 10, yy, w - 20, 22, c, CHIP)
            yy += 28
        if note:
            self.box(
                x + 8,
                y + 8,
                w - 16,
                self.h_code - 16,
                note,
                TEXT
                + "fontSize=12;fontColor=#6B7280;fontStyle=2;align=center;verticalAlign=middle;"
                + "strokeColor=none;fillColor=none;",
            )
        return cell

    def res_cell(self, x, y, w, items, warn=None) -> str:
        cell = self.box(x, y, w, self.h_res, "", CELL + f"fillColor={LANE_FILL['res']};")
        n = max(len(items), 1)
        sub = w / n
        for k, (icon, label) in enumerate(items):
            cx = x + sub * k + sub / 2
            size = 38
            if icon:
                self.box(cx - size / 2, y + 10, size, size, "", ICONS[icon])
            self.box(
                x + sub * k + 4,
                y + 52,
                sub - 8,
                54,
                label,
                TEXT + "fontSize=11;align=center;verticalAlign=top;strokeColor=none;fillColor=none;",
            )
        if warn:
            self.box(
                x + 8,
                y + self.h_res - 32,
                w - 16,
                26,
                warn,
                TEXT
                + "rounded=1;fontSize=10;fillColor=#FFF4E5;strokeColor=#F59E0B;fontColor=#92400E;"
                + "align=center;verticalAlign=middle;",
            )
        return cell

    def column(self, x, y, w, num, title, fill, text, classes, resources, note=None, warn=None):
        h = self.header(x, y, w, num, title, fill)
        self.what_cell(x, y + self.h_hdr, w, text)
        self.code_cell(x, y + self.h_hdr + self.h_what, w, classes, note)
        r = self.res_cell(x, y + self.h_hdr + self.h_what + self.h_code, w, resources, warn)
        return h, r

    def log_bar(self, y, text, icon="logs"):
        w = self.right - self.col_x
        self.box(self.col_x, y, w, self.h_log, "", CELL + f"fillColor={LANE_FILL['log']};")
        self.box(self.col_x + 16, y + 13, 36, 36, "", ICONS[icon])
        self.box(
            self.col_x + 62,
            y + 6,
            w - 80,
            self.h_log - 12,
            text,
            TEXT + "align=left;verticalAlign=middle;strokeColor=none;fillColor=none;",
        )

    def footer(self, y, red_title: str, red_body: str, ext_arrow_label: str = "tráfico QUIC / externo"):
        h = 96
        red_w = 1320
        self.box(
            self.col_x,
            y,
            red_w,
            h,
            f"<b>{red_title}</b><br>{red_body}",
            TEXT
            + "rounded=1;arcSize=6;fillColor=#FDECEC;strokeColor=#DC2626;align=left;verticalAlign=middle;"
            + "spacingLeft=12;spacingRight=12;",
        )
        lx = self.col_x + red_w + 26
        lw = self.right - lx
        self.box(lx, y, lw, h, "", "rounded=1;arcSize=6;html=1;fillColor=#FFFFFF;strokeColor=#D5DCE6;")
        self.box(lx + 12, y + 6, 120, 20, "<b>Leyenda</b>", TEXT + "align=left;strokeColor=none;fillColor=none;")

        self.box(
            lx + 14,
            y + 32,
            72,
            24,
            "<b>5&nbsp;&nbsp;Paso</b>",
            TEXT
            + "shape=step;perimeter=stepPerimeter;fixedSize=1;size=10;fillColor=#1F4E79;strokeColor=none;"
            + "fontColor=#FFFFFF;fontSize=11;align=center;",
        )
        self.box(lx + 92, y + 32, 130, 24, "paso en orden", TEXT + "fontSize=11;align=left;strokeColor=none;fillColor=none;")

        self.box(lx + 14, y + 62, 72, 22, "Modulo", CHIP)
        self.box(lx + 92, y + 62, 145, 22, "modulo / tipo Rust", TEXT + "fontSize=11;align=left;strokeColor=none;fillColor=none;")

        self.box(lx + 250, y + 34, 22, 22, "", ICONS["computer"])
        self.box(lx + 278, y + 32, 155, 24, "componente / SO", TEXT + "fontSize=11;align=left;strokeColor=none;fillColor=none;")

        self.box(lx + 250, y + 62, 22, 22, "", ICONS["key"])
        self.box(lx + 278, y + 62, 155, 24, "cripto / seguridad", TEXT + "fontSize=11;align=left;strokeColor=none;fillColor=none;")

        self.box(
            lx + 455,
            y + 34,
            64,
            20,
            "",
            "shape=singleArrow;arrowWidth=0.3;arrowSize=0.35;html=1;fillColor=#1F2937;strokeColor=none;",
        )
        self.box(lx + 526, y + 32, 180, 24, "flujo de control / datos", TEXT + "fontSize=11;align=left;strokeColor=none;fillColor=none;")

        self.box(
            lx + 455,
            y + 64,
            64,
            20,
            "",
            "shape=singleArrow;arrowWidth=0.3;arrowSize=0.35;html=1;fillColor=#B45309;strokeColor=none;",
        )
        self.box(lx + 526, y + 62, 200, 24, ext_arrow_label, TEXT + "fontSize=11;align=left;strokeColor=none;fillColor=none;")
        return y + h + 30

    def write(self, out_path: Path, page_h: int):
        xml = (
            '<mxfile host="drawio" agent="awawa-blueprint">'
            f'<diagram id="{self.diagram_id}" name="{esc(self.diagram_name)}">'
            f'<mxGraphModel dx="1600" dy="900" grid="0" gridSize="10" guides="1" tooltips="1" connect="1" arrows="1" '
            f'fold="1" page="1" pageScale="1" pageWidth="{self.right + 40}" pageHeight="{page_h}" math="0" shadow="0" '
            'background="#FFFFFF">'
            '<root><mxCell id="0"/><mxCell id="1" parent="0"/>'
            + "".join(self.cells)
            + "</root></mxGraphModel></diagram></mxfile>"
        )
        out_path.write_text(xml, encoding="utf-8")
        print(f"OK {out_path.name} ({len(self.cells)} cells)")
