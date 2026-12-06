# Funciones compartidas por package.ps1 y Test-AwawaDiagnostico.ps1 para el diagnostico remoto.
# PowerShell 5.1, ASCII. Se cargan con dot-sourcing; no ejecutan nada por si solas.
#
# Read-AwawaDiagEndpoint: analiza diag-collector\endpoint.txt (contrato v1, seccion 9).
# Copy-AwawaDiagCollector: copia scripts\Awawa-Diagnostico.ps1 inyectando el endpoint y la clave.

# Analiza los bytes de endpoint.txt. Devuelve @{ Active; Endpoint; Key; Reason }.
# Cualquier problema deja el diagnostico desactivado (Active = $false) y Reason dice por que.
function Read-AwawaDiagEndpoint {
    param([byte[]]$Bytes)
    $off = @{ Active = $false; Endpoint = $null; Key = $null; Reason = '' }
    foreach ($b in $Bytes) {
        if (-not ($b -eq 9 -or $b -eq 10 -or $b -eq 13 -or ($b -ge 32 -and $b -le 126))) {
            $off.Reason = 'el archivo trae bytes que no son ASCII'
            return $off
        }
    }
    $text = [System.Text.Encoding]::ASCII.GetString($Bytes)
    $endpoint = $null
    $key = $null
    foreach ($raw in $text.Split([char]10)) {
        $line = $raw
        if ($line.EndsWith([string][char]13)) { $line = $line.Substring(0, $line.Length - 1) }
        $line = $line.Trim([char]32, [char]9)
        if ($line.Length -eq 0 -or $line.StartsWith('#')) { continue }
        $m = [regex]::Match($line, '\A([a-z_]+)=(.*)\z')
        if (-not $m.Success) {
            $off.Reason = 'linea mal formada: ' + $line
            return $off
        }
        $name = $m.Groups[1].Value
        $value = $m.Groups[2].Value
        if ($name -ceq 'endpoint') {
            if ($null -ne $endpoint) { $off.Reason = 'endpoint repetido'; return $off }
            $endpoint = $value
        } elseif ($name -ceq 'key') {
            if ($null -ne $key) { $off.Reason = 'key repetida'; return $off }
            $key = $value
        }
    }
    if ($null -eq $endpoint -and $null -eq $key) { $off.Reason = 'sin endpoint ni key'; return $off }
    if ($null -eq $endpoint) { $off.Reason = 'falta endpoint'; return $off }
    if ($null -eq $key) { $off.Reason = 'falta key'; return $off }
    $urlPattern = '\Ahttps://[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?(:[0-9]{1,5})?(/[A-Za-z0-9._~-]+)*/v1/events\z'
    if ($endpoint.Length -gt 256 -or -not [regex]::IsMatch($endpoint, $urlPattern)) { $off.Reason = 'endpoint invalido'; return $off }
    if (-not [regex]::IsMatch($key, '\A[A-Za-z0-9_-]{16,64}\z')) { $off.Reason = 'key invalida'; return $off }
    return @{ Active = $true; Endpoint = $endpoint; Key = $key; Reason = '' }
}

# Lee el archivo y lo analiza. Si no existe, el diagnostico queda desactivado.
function Read-AwawaDiagEndpointFile {
    param([string]$Path)
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) {
        return @{ Active = $false; Endpoint = $null; Key = $null; Reason = 'no existe ' + $Path }
    }
    return (Read-AwawaDiagEndpoint -Bytes ([System.IO.File]::ReadAllBytes($Path)))
}

# Copia el recolector fijando el endpoint y la clave en las dos lineas de Get-DiagConfig.
# Con Endpoint y Key vacios la copia queda con el envio desactivado.
function Copy-AwawaDiagCollector {
    param([string]$Source, [string]$Destination, [string]$Endpoint = '', [string]$Key = '')
    $text = [System.IO.File]::ReadAllText($Source, [System.Text.Encoding]::ASCII)
    foreach ($pair in @(@('diagEndpoint', $Endpoint), @('diagKey', $Key))) {
        $needle = '$' + $pair[0] + " = ''"
        if ([regex]::Matches($text, [regex]::Escape($needle)).Count -ne 1) {
            throw ('No se encontro exactamente una linea de configuracion para ' + $pair[0] + ' en ' + $Source)
        }
        if ($pair[1] -ne '') {
            if ($pair[1] -notmatch '\A[A-Za-z0-9:/._~-]+\z') { throw ('Valor no admitido para ' + $pair[0]) }
            $text = $text.Replace($needle, '$' + $pair[0] + " = '" + $pair[1] + "'")
        }
    }
    [System.IO.File]::WriteAllText($Destination, $text, [System.Text.Encoding]::ASCII)
}
