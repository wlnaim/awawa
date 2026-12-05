# Compila awawa-relay para Linux (x86_64, glibc) dentro de Docker. PowerShell 5.1, ASCII.
# Requisito unico: Docker. El workspace se monta de solo lectura y el directorio de compilacion vive
# dentro del contenedor, asi que no se escribe nada en el arbol del repo fuera de dist\linux.
# Salida: dist\linux\awawa-relay y dist\linux\awawa-relay.sha256 (formato sha256sum).

$ErrorActionPreference = 'Stop'

$image = 'rust:1.100.1-bookworm'
$repoRoot = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$workspace = Join-Path $repoRoot 'rust-workspace'
$outDir = Join-Path $repoRoot 'dist\linux'
$binary = Join-Path $outDir 'awawa-relay'
$hashFile = Join-Path $outDir 'awawa-relay.sha256'

if (-not (Get-Command docker -ErrorAction SilentlyContinue)) {
    Write-Host 'FALLO: no se encuentra docker en el PATH.' -ForegroundColor Red
    exit 1
}

New-Item -ItemType Directory -Force -Path $outDir | Out-Null
Remove-Item -Force -ErrorAction SilentlyContinue $binary, $hashFile

Write-Host ('==> Compilando awawa-relay en ' + $image) -ForegroundColor Cyan
$build = 'cargo build -p awawa-relay --bin awawa-relay --release --locked --target-dir /tmp/target' +
    ' && install -m 0755 /tmp/target/release/awawa-relay /out/awawa-relay'
docker run --rm -v "${workspace}:/src:ro" -v "${outDir}:/out" -w /src $image bash -c $build
if ($LASTEXITCODE -ne 0) {
    Write-Host 'FALLO: la compilacion en Docker termino con error.' -ForegroundColor Red
    exit 1
}

if (-not (Test-Path -LiteralPath $binary)) {
    Write-Host ('FALLO: no se genero ' + $binary) -ForegroundColor Red
    exit 1
}

# Comprueba la cabecera ELF (0x7F 'E' 'L' 'F') para no publicar algo que no sea un binario Linux.
$head = New-Object byte[] 4
$stream = [System.IO.File]::OpenRead($binary)
try { $read = $stream.Read($head, 0, 4) } finally { $stream.Dispose() }
if ($read -ne 4 -or $head[0] -ne 0x7F -or $head[1] -ne 0x45 -or $head[2] -ne 0x4C -or $head[3] -ne 0x46) {
    Write-Host 'FALLO: el archivo generado no es un ejecutable ELF.' -ForegroundColor Red
    exit 1
}

$hash = (Get-FileHash -Algorithm SHA256 -LiteralPath $binary).Hash.ToLowerInvariant()
[System.IO.File]::WriteAllText($hashFile, ($hash + '  awawa-relay' + "`n"), [System.Text.Encoding]::ASCII)

Write-Host ''
Write-Host ('Binario: ' + $binary)
Write-Host ('SHA-256: ' + $hash)
Write-Host ('Archivo de huella: ' + $hashFile)
