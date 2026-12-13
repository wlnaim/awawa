# Regenera los 4 .drawio de Awawa y exporta PNG (2x) y SVG usando draw.io desktop CLI.
$ErrorActionPreference = 'Stop'
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$drawio = 'C:\Program Files\draw.io\draw.io.exe'

if (-not (Test-Path -LiteralPath $drawio)) {
    throw "No se encontro draw.io desktop en $drawio"
}

$items = @(
    @{ Script = 'build_host.py';      Base = 'Awawa_Host_Flow' },
    @{ Script = 'build_operator.py';  Base = 'Awawa_Operator_Flow' },
    @{ Script = 'build_relay.py';     Base = 'Awawa_Relay_Flow' },
    @{ Script = 'build_installer.py'; Base = 'Awawa_Installer_Flow' }
)

foreach ($it in $items) {
    Write-Host "==> Generando $($it.Base)..." -ForegroundColor Cyan
    python (Join-Path $here $it.Script)
    if ($LASTEXITCODE -ne 0) { throw "Fallo $($it.Script)" }
    $src = Join-Path $here ($it.Base + '.drawio')
    $png = Join-Path $here ($it.Base + '.png')
    $svg = Join-Path $here ($it.Base + '.svg')
    & $drawio --export --format png --scale 2 --border 20 --output $png $src | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "Fallo export PNG de $($it.Base)" }
    & $drawio --export --format svg --border 20 --output $svg $src | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "Fallo export SVG de $($it.Base)" }
}

Get-ChildItem $here -Filter 'Awawa_*.*' | Select-Object Name, Length | Format-Table -AutoSize
