# Aprovisiona un relay publico o corporativo de Awawa (support-relay/2, QUIC/UDP) en Google Cloud
# desde Windows PowerShell 5.1 con Google Cloud CLI (`gcloud`).
#
# Uso rapido:
#   powershell -NoProfile -ExecutionPolicy Bypass -File scripts\provision-relay-gcp.ps1 -Project MI-PROYECTO-GCP
#
# Uso corporativo (restringido a IPs de salida de la empresa):
#   powershell -NoProfile -ExecutionPolicy Bypass -File scripts\provision-relay-gcp.ps1 -Project MI-PROYECTO-GCP -SourceRanges '203.0.113.10/32,198.51.100.0/24'

[CmdletBinding()]
param(
    [string]$Project = '',
    [string]$Region = 'us-east1',
    [string]$Zone = 'us-east1-b',
    [string]$VmName = 'awawa-relay-vm',
    [string]$IpName = 'awawa-relay-ip',
    [string]$FirewallName = 'allow-awawa-relay-udp',
    [int]$Port = 4433,
    [string]$SourceRanges = '0.0.0.0/0',
    [string]$ReleaseTag = 'v1.0.0',
    [string]$Repo = 'wlnaim/awawa'
)

$ErrorActionPreference = 'Stop'

if (-not (Get-Command gcloud -ErrorAction SilentlyContinue)) {
    throw "No se encontro 'gcloud'. Instala Google Cloud CLI: https://cloud.google.com/sdk/docs/install"
}

if (-not $Project) {
    $Project = (gcloud config get-value project 2>$null | Out-String).Trim()
}
if (-not $Project -or $Project -eq '(unset)') {
    throw "Especifica -Project <ID_PROYECTO_GCP> o configura uno con 'gcloud config set project <ID>'."
}
if ($Port -le 1024 -or $Port -gt 65535) {
    throw '-Port debe estar entre 1025 y 65535 (la unidad systemd corre sin privilegios).'
}

Write-Host "==> Proyecto: $Project | Region: $Region | Zona: $Zone | Puerto: $Port/UDP | Origenes: $SourceRanges" -ForegroundColor Cyan

Write-Host '==> 1/5 Habilitando Compute Engine API...' -ForegroundColor Cyan
gcloud services enable compute.googleapis.com --project=$Project --quiet
if ($LASTEXITCODE -ne 0) { throw 'No se pudo habilitar compute.googleapis.com.' }

Write-Host "==> 2/5 Reservando IP estatica ($IpName, nivel STANDARD)..." -ForegroundColor Cyan
gcloud compute addresses describe $IpName --region=$Region --project=$Project 2>$null | Out-Null
if ($LASTEXITCODE -ne 0) {
    gcloud compute addresses create $IpName --region=$Region --network-tier=STANDARD --project=$Project --quiet
    if ($LASTEXITCODE -ne 0) { throw 'No se pudo reservar la IP estatica.' }
}
$relayIp = (gcloud compute addresses describe $IpName --region=$Region --project=$Project --format='value(address)').Trim()
Write-Host "    IP reservada: $relayIp"

Write-Host "==> 3/5 Configurando regla de firewall ($FirewallName -> udp:$Port desde $SourceRanges)..." -ForegroundColor Cyan
gcloud compute firewall-rules describe $FirewallName --project=$Project 2>$null | Out-Null
if ($LASTEXITCODE -ne 0) {
    gcloud compute firewall-rules create $FirewallName `
        --direction=INGRESS --priority=1000 --network=default --action=ALLOW `
        --rules="udp:$Port" --source-ranges=$SourceRanges --target-tags=awawa-relay `
        --project=$Project --quiet
} else {
    gcloud compute firewall-rules update $FirewallName `
        --rules="udp:$Port" --source-ranges=$SourceRanges --project=$Project --quiet
}
if ($LASTEXITCODE -ne 0) { throw 'No se pudo configurar la regla de firewall.' }

Write-Host "==> 4/5 Creando VM $VmName (e2-micro, Debian 12, disco 10 GB pd-standard)..." -ForegroundColor Cyan
gcloud compute instances describe $VmName --zone=$Zone --project=$Project 2>$null | Out-Null
if ($LASTEXITCODE -ne 0) {
    gcloud compute instances create $VmName `
        --zone=$Zone --machine-type=e2-micro --image-family=debian-12 --image-project=debian-cloud `
        --boot-disk-size=10GB --boot-disk-type=pd-standard --tags=awawa-relay `
        --network-interface="address=$relayIp,network-tier=STANDARD,subnet=default" `
        --project=$Project --quiet
    if ($LASTEXITCODE -ne 0) { throw 'No se pudo crear la VM.' }
}

# Contrasena fuerte de 31 caracteres generada con RNGCryptoServiceProvider (CSPRNG).
$alphabet = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789'
$rng = New-Object System.Security.Cryptography.RNGCryptoServiceProvider
$bytes = New-Object byte[] 28
$rng.GetBytes($bytes)
$rng.Dispose()
$chars = for ($i = 0; $i -lt 28; $i++) { $alphabet[$bytes[$i] % $alphabet.Length] }
$relayPassword = (($chars[0..6] -join '') + '-' + ($chars[7..13] -join '') + '-' + ($chars[14..20] -join '') + '-' + ($chars[21..27] -join ''))

$tmpPw = Join-Path $env:TEMP ('awawa-relay-pw-' + [guid]::NewGuid().ToString('N') + '.tmp')
[System.IO.File]::WriteAllText($tmpPw, ($relayPassword + "`n"), [System.Text.Encoding]::ASCII)

$releaseBase = "https://github.com/$Repo/releases/download/$ReleaseTag"
$serviceUrl = "https://raw.githubusercontent.com/$Repo/$ReleaseTag/deploy/linux/awawa-relay.service"

Write-Host "==> 5/5 Instalando awawa-relay ($ReleaseTag) y configurando systemd en $VmName..." -ForegroundColor Cyan
try {
    $uploaded = $false
    for ($i = 1; $i -le 5; $i++) {
        gcloud compute scp $tmpPw "${VmName}:/tmp/awawa-pw.tmp" --zone=$Zone --project=$Project --quiet 2>$null
        if ($LASTEXITCODE -eq 0) { $uploaded = $true; break }
        Write-Host "    Esperando SSH en la VM (intento $i/5)..."
        Start-Sleep -Seconds 6
    }
    if (-not $uploaded) { throw 'No se pudo conectar por SSH/SCP a la VM.' }

    $remoteCmd = "set -euo pipefail; chmod 600 /tmp/awawa-pw.tmp; cd /tmp; " +
        "curl -fsSL '$releaseBase/awawa-relay' -o awawa-relay; " +
        "curl -fsSL '$releaseBase/awawa-relay.sha256' -o awawa-relay.sha256; " +
        "sha256sum -c awawa-relay.sha256; " +
        "sudo install -m 0755 /tmp/awawa-relay /usr/local/bin/awawa-relay; " +
        "sudo mkdir -p -m 0700 /etc/awawa-relay; " +
        "sudo /usr/local/bin/awawa-relay set-password --auth-file /etc/awawa-relay/relay-auth.bin < /tmp/awawa-pw.tmp; " +
        "shred -u /tmp/awawa-pw.tmp 2>/dev/null || rm -f /tmp/awawa-pw.tmp; " +
        "sudo chmod 0600 /etc/awawa-relay/relay-auth.bin; " +
        "curl -fsSL '$serviceUrl' -o /tmp/awawa-relay.service; " +
        "sed -i 's/\r$//' /tmp/awawa-relay.service; " +
        "if [ '$Port' != '4433' ]; then sed -i 's|--auth-file %d/relay-auth|--bind 0.0.0.0:$Port --auth-file %d/relay-auth|' /tmp/awawa-relay.service; fi; " +
        "sudo install -m 0644 /tmp/awawa-relay.service /etc/systemd/system/awawa-relay.service; " +
        "rm -f /tmp/awawa-relay /tmp/awawa-relay.sha256 /tmp/awawa-relay.service; " +
        "sudo systemctl daemon-reload; sudo systemctl enable --now awawa-relay; sleep 2; " +
        "sudo systemctl is-active awawa-relay"

    gcloud compute ssh $VmName --zone=$Zone --project=$Project --quiet --command=$remoteCmd
    if ($LASTEXITCODE -ne 0) { throw 'Fallo la configuracion remota de awawa-relay.' }
} finally {
    if (Test-Path -LiteralPath $tmpPw) { Remove-Item -LiteralPath $tmpPw -Force }
}

Write-Host ''
Write-Host '========================================================================' -ForegroundColor Green
Write-Host '  Awawa Relay desplegado y activo' -ForegroundColor Green
Write-Host '========================================================================' -ForegroundColor Green
Write-Host "  IP Publica:     $relayIp"
Write-Host "  Puerto:         $Port / UDP (QUIC, support-relay/2)"
Write-Host "  Direccion:      ${relayIp}:${Port}"
Write-Host "  Contrasena:     $relayPassword" -ForegroundColor Yellow
Write-Host "  Origenes UDP:   $SourceRanges"
Write-Host '========================================================================' -ForegroundColor Green
Write-Host '  GUARDA ESTA CONTRASENA EN UN LUGAR SEGURO (no se almacena en claro'
Write-Host '  en el servidor). Usala en Awawa-Setup al instalar Hosts y Agentes.'
Write-Host '========================================================================' -ForegroundColor Green
