# Diagramas — Technical Service Blueprints de Awawa

Esta carpeta contiene los 4 **Service Blueprints técnicos** que documentan el flujo extremo a extremo de **Awawa** en formato reproducible (*Diagram-as-Code*: Python → `.drawio` → PNG 2x / SVG).

| Componente | Editable (`.drawio`) | Imagen 2x (`.png`) | Vector (`.svg`) | Generador |
|---|---|---|---|---|
| **Host (Equipo asistido)** | `Awawa_Host_Flow.drawio` | `Awawa_Host_Flow.png` | `Awawa_Host_Flow.svg` | `build_host.py` |
| **Frente de Soporte (Operador)** | `Awawa_Operator_Flow.drawio` | `Awawa_Operator_Flow.png` | `Awawa_Operator_Flow.svg` | `build_operator.py` |
| **Servidor de Relay (Linux / GCP)** | `Awawa_Relay_Flow.drawio` | `Awawa_Relay_Flow.png` | `Awawa_Relay_Flow.svg` | `build_relay.py` |
| **Instalador (`Awawa-Setup`)** | `Awawa_Installer_Flow.drawio` | `Awawa_Installer_Flow.png` | `Awawa_Installer_Flow.svg` | `build_installer.py` |

Además incluye:
- `blueprint_lib.py`: motor compartido de layout, estilos, íconos y leyenda.
- `export_all.ps1`: regenera los 4 `.drawio` y exporta PNG (escala 2x, borde 20 px) y SVG con `draw.io.exe`.
- `evidencia_caribe_las_vegas.jpg`: captura real de prueba de control remoto entre una estación en el Caribe y un servidor Windows en Las Vegas.

## Regenerar todos los diagramas

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File docs\diagrams\export_all.ps1
```

## Fuentes verificadas en el repositorio

- **Host:** `crates/awawa-host/src/{main,app,controller,gate,net,revocation}.rs`, `crates/capture-win/src/{cascade,dxgi,gdi,tiles,lib}.rs`, `crates/input-win/src/{guard,heartbeat,injector,lib}.rs`, `crates/awawa-protocol/src/{consent_fsm,desktop_session,handshake,secure_channel}.rs`.
- **Frente de Soporte:** `crates/awawa-operator/src/{main,app,form,frame,input_capture,keymap,relay_transport}.rs`, `crates/awawa-protocol/src/{relay_catalog,unattended_channel}.rs`.
- **Relay Público:** `crates/awawa-relay/src/{server,slots,limiter,protocol,identity,client}.rs`, `crates/awawa-relay/src/bin/awawa-relay/{mod,keyfile}.rs`, `deploy/linux/awawa-relay.service`, `scripts/build-relay-linux.ps1`.
- **Instalador:** `crates/awawa-installer/src/{main,app,plan,system,connection,payload}.rs`, `crates/awawa-installer/build.rs`, `relays/catalog.txt`, `scripts/package.ps1`.

> **Nota de seguridad (OpSec):** Los diagramas omiten IPs reales, nombres de proyectos/instancias cloud y detalles de almacenamiento temporal. Documentan la arquitectura objetivo con perfil y pin almacenados en almacén protegido del sistema (sin exponer parámetros en accesos directos).
