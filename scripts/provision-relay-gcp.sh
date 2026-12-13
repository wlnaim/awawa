#!/usr/bin/env bash
# Aprovisiona un relay publico o corporativo de Awawa (support-relay/2, QUIC/UDP) en Google Cloud
# desde Google Cloud Shell o cualquier terminal Linux/macOS con Google Cloud CLI (`gcloud`).
#
# Uso rapido (Google Cloud Shell):
#   bash provision-relay-gcp.sh --project MI-PROYECTO-GCP
#
# Uso corporativo (restringido a IPs de salida de la empresa):
#   bash provision-relay-gcp.sh --project MI-PROYECTO-GCP --source-ranges 203.0.113.10/32,198.51.100.0/24
#
# Opciones:
#   --project <id>           ID del proyecto de GCP (por defecto: proyecto activo de gcloud)
#   --region <region>        Region de GCP (por defecto: us-east1, elegible para Always Free)
#   --zone <zona>            Zona de GCP (por defecto: us-east1-b)
#   --vm-name <nombre>       Nombre de la VM (por defecto: awawa-relay-vm)
#   --ip-name <nombre>       Nombre de la IP estatica (por defecto: awawa-relay-ip)
#   --firewall-name <nombre> Nombre de la regla de firewall (por defecto: allow-awawa-relay-udp)
#   --port <puerto>          Puerto UDP del relay (por defecto: 4433; debe ser >1024 con DynamicUser)
#   --source-ranges <cidrs>  Rangos CIDR permitidos (por defecto: 0.0.0.0/0)
#   --release-tag <tag>      Release de GitHub a descargar (por defecto: v1.0.0)
#   --repo <owner/repo>      Repositorio GitHub (por defecto: wlnaim/awawa)
#   -h, --help               Muestra esta ayuda

set -euo pipefail

PROJECT=""
REGION="us-east1"
ZONE="us-east1-b"
VM_NAME="awawa-relay-vm"
IP_NAME="awawa-relay-ip"
FIREWALL_NAME="allow-awawa-relay-udp"
PORT="4433"
SOURCE_RANGES="0.0.0.0/0"
RELEASE_TAG="v1.0.0"
REPO="wlnaim/awawa"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --project) PROJECT="$2"; shift 2 ;;
    --region) REGION="$2"; shift 2 ;;
    --zone) ZONE="$2"; shift 2 ;;
    --vm-name) VM_NAME="$2"; shift 2 ;;
    --ip-name) IP_NAME="$2"; shift 2 ;;
    --firewall-name) FIREWALL_NAME="$2"; shift 2 ;;
    --port) PORT="$2"; shift 2 ;;
    --source-ranges) SOURCE_RANGES="$2"; shift 2 ;;
    --release-tag) RELEASE_TAG="$2"; shift 2 ;;
    --repo) REPO="$2"; shift 2 ;;
    -h|--help)
      sed -n '2,22p' "$0" | sed 's/^# \{0,1\}//'
      exit 0
      ;;
    *)
      echo "Error: argumento desconocido: $1" >&2
      exit 2
      ;;
  esac
done

if ! command -v gcloud >/dev/null 2>&1; then
  echo "Error: no se encontro 'gcloud'. Instala Google Cloud CLI o ejecuta desde Google Cloud Shell." >&2
  exit 1
fi

if [[ -z "$PROJECT" ]]; then
  PROJECT="$(gcloud config get-value project 2>/dev/null || true)"
fi
if [[ -z "$PROJECT" || "$PROJECT" == "(unset)" ]]; then
  echo "Error: especifica --project <ID_PROYECTO_GCP> o configura uno con 'gcloud config set project <ID>'." >&2
  exit 1
fi

if ! [[ "$PORT" =~ ^[0-9]+$ ]] || (( PORT <= 1024 || PORT > 65535 )); then
  echo "Error: --port debe estar entre 1025 y 65535 (la unidad systemd corre sin privilegios)." >&2
  exit 2
fi

echo "==> Proyecto: $PROJECT | Region: $REGION | Zona: $ZONE | Puerto: $PORT/UDP | Origenes: $SOURCE_RANGES"

echo "==> 1/5 Habilitando Compute Engine API (si no estaba activa)..."
gcloud services enable compute.googleapis.com --project="$PROJECT" --quiet

echo "==> 2/5 Reservando IP estatica ($IP_NAME, nivel STANDARD)..."
if ! gcloud compute addresses describe "$IP_NAME" --region="$REGION" --project="$PROJECT" >/dev/null 2>&1; then
  gcloud compute addresses create "$IP_NAME" \
    --region="$REGION" \
    --network-tier=STANDARD \
    --project="$PROJECT" \
    --quiet
fi
RELAY_IP="$(gcloud compute addresses describe "$IP_NAME" --region="$REGION" --project="$PROJECT" --format='value(address)')"
echo "    IP reservada: $RELAY_IP"

echo "==> 3/5 Configurando regla de firewall ($FIREWALL_NAME -> udp:$PORT desde $SOURCE_RANGES)..."
if ! gcloud compute firewall-rules describe "$FIREWALL_NAME" --project="$PROJECT" >/dev/null 2>&1; then
  gcloud compute firewall-rules create "$FIREWALL_NAME" \
    --direction=INGRESS \
    --priority=1000 \
    --network=default \
    --action=ALLOW \
    --rules="udp:$PORT" \
    --source-ranges="$SOURCE_RANGES" \
    --target-tags=awawa-relay \
    --project="$PROJECT" \
    --quiet
else
  gcloud compute firewall-rules update "$FIREWALL_NAME" \
    --rules="udp:$PORT" \
    --source-ranges="$SOURCE_RANGES" \
    --project="$PROJECT" \
    --quiet
fi

echo "==> 4/5 Creando VM $VM_NAME (e2-micro, Debian 12, disco 10 GB pd-standard)..."
if ! gcloud compute instances describe "$VM_NAME" --zone="$ZONE" --project="$PROJECT" >/dev/null 2>&1; then
  gcloud compute instances create "$VM_NAME" \
    --zone="$ZONE" \
    --machine-type=e2-micro \
    --image-family=debian-12 \
    --image-project=debian-cloud \
    --boot-disk-size=10GB \
    --boot-disk-type=pd-standard \
    --tags=awawa-relay \
    --network-interface="address=$RELAY_IP,network-tier=STANDARD,subnet=default" \
    --project="$PROJECT" \
    --quiet
fi

# Genera una contrasena fuerte de 31 caracteres sin caracteres ambiguos (CSPRNG).
RELAY_PASSWORD="$(python3 -c "import secrets; a='ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789'; print('-'.join(''.join(secrets.choice(a) for _ in range(7)) for _ in range(4)))")"

RELEASE_BASE="https://github.com/$REPO/releases/download/$RELEASE_TAG"
SERVICE_URL="https://raw.githubusercontent.com/$REPO/$RELEASE_TAG/deploy/linux/awawa-relay.service"

echo "==> 5/5 Instalando awawa-relay ($RELEASE_TAG) y configurando systemd en $VM_NAME..."
for attempt in 1 2 3 4 5; do
  if gcloud compute ssh "$VM_NAME" --zone="$ZONE" --project="$PROJECT" --quiet --command="true" >/dev/null 2>&1; then
    break
  fi
  echo "    Esperando SSH en la VM (intento $attempt/5)..."
  sleep 6
done

# La contrasena se envia por stdin al comando remoto: nunca viaja en argumentos ni queda en disco.
printf '%s\n' "$RELAY_PASSWORD" | gcloud compute ssh "$VM_NAME" --zone="$ZONE" --project="$PROJECT" --quiet --command="
set -euo pipefail
cd /tmp
curl -fsSL '$RELEASE_BASE/awawa-relay' -o awawa-relay
curl -fsSL '$RELEASE_BASE/awawa-relay.sha256' -o awawa-relay.sha256
sha256sum -c awawa-relay.sha256
sudo install -m 0755 /tmp/awawa-relay /usr/local/bin/awawa-relay
sudo mkdir -p -m 0700 /etc/awawa-relay
sudo /usr/local/bin/awawa-relay set-password --auth-file /etc/awawa-relay/relay-auth.bin
sudo chmod 0600 /etc/awawa-relay/relay-auth.bin
curl -fsSL '$SERVICE_URL' -o /tmp/awawa-relay.service
sed -i 's/\r\$//' /tmp/awawa-relay.service
if [ '$PORT' != '4433' ]; then
  sed -i 's|--auth-file %d/relay-auth|--bind 0.0.0.0:$PORT --auth-file %d/relay-auth|' /tmp/awawa-relay.service
fi
sudo install -m 0644 /tmp/awawa-relay.service /etc/systemd/system/awawa-relay.service
rm -f /tmp/awawa-relay /tmp/awawa-relay.sha256 /tmp/awawa-relay.service
sudo systemctl daemon-reload
sudo systemctl enable --now awawa-relay
sleep 2
sudo systemctl is-active awawa-relay
"

echo ""
echo "========================================================================"
echo "  Awawa Relay desplegado y activo"
echo "========================================================================"
echo "  IP Publica:     $RELAY_IP"
echo "  Puerto:         $PORT / UDP (QUIC, support-relay/2)"
echo "  Direccion:      $RELAY_IP:$PORT"
echo "  Contrasena:     $RELAY_PASSWORD"
echo "  Origenes UDP:   $SOURCE_RANGES"
echo "========================================================================"
echo "  GUARDA ESTA CONTRASENA EN UN LUGAR SEGURO (no se almacena en claro"
echo "  en el servidor). Usala en Awawa-Setup al instalar Hosts y Agentes."
echo "========================================================================"
