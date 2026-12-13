# Recolector externo de diagnostico de Awawa. Windows PowerShell 5.1, ASCII.
#
# Para cuando un ejecutable de Awawa no arranca o muere antes de poder reportarse a si mismo.
# Reune datos TECNICOS del equipo y del ejecutable, los envia al colector de diagnostico y
# muestra un codigo de diagnostico (8 caracteres) que se le dicta a quien da soporte.
#
# Contrato: diag-collector\contract\README.md (version 1). Operacion: docs\diagnostico.md.
#
# Que NO hace: no captura pantalla, no lee el contenido de archivos del usuario, no enumera
# procesos ni software instalado, no descarga ni ejecuta nada, no compila codigo. Nunca envia
# usuario, nombre de equipo, direcciones IP, SID ni rutas de perfil (ver docs\diagnostico.md).
#
# Uso (en el equipo afectado, el .exe junto a este script):
#   powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\Awawa-Diagnostico.ps1
#   powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\Awawa-Diagnostico.ps1 -ExePath C:\ruta\awawa-host.exe
# Desde una consola elevada tambien se prueba el arranque del Setup (--dry-run --uninstall).
#
# -LoadOnly: solo define las funciones (lo usa Test-AwawaDiagnostico.ps1); no recolecta nada.

[CmdletBinding()]
param(
    [string]$ExePath = '',
    [switch]$LoadOnly
)

$script:DiagVersion = '0.1.0'
$script:Utf8NoBom = New-Object System.Text.UTF8Encoding($false)

# DLL de carga diferida del Setup (diag-collector\contract\delay-load-dlls.txt, mismo orden).
$script:DelayLoadDlls = @(
    'advapi32.dll', 'bcrypt.dll', 'combase.dll', 'crypt32.dll', 'dwmapi.dll', 'dxgi.dll',
    'gdi32.dll', 'imm32.dll', 'ole32.dll', 'oleaut32.dll', 'opengl32.dll', 'setupapi.dll',
    'shell32.dll', 'uiautomationcore.dll', 'user32.dll', 'uxtheme.dll', 'ws2_32.dll'
)

# Usuario y equipo actuales para el paso 1 de la depuracion. Se reemplazan por <user> y <host>.
$script:ScrubEnv = @{ User = [string]$env:USERNAME; Host = [string]$env:COMPUTERNAME }

$script:DiagKinds = @('start', 'stage', 'probe', 'fatal', 'crash', 'end')
$script:DiagProducts = @('installer', 'host', 'operator', 'session-agent', 'service', 'script')
$script:DiagStageNames = @('cli_parsed', 'probe_dxgi', 'gui_init', 'ui_ready', 'plan_start', 'plan_done', 'service_run')
$script:DiagProbeNames = @('dxgi_adapters', 'exe_hash', 'os', 'signature', 'sac_state', 'launch', 'video', 'event', 'pending_runs')
$script:DiagActions = 'Run|CreateInstallDir|Extract|ValidateProgramFiles|CreateRelayDataDir|CreateDir|WriteFile|RemoveFile|RemoveDir|RemoveDirIfEmpty|WaitForFile|CreateShortcut|RemoveService|StartService|RestartService|ConfigurePassword|ReadServiceIdentity|WriteConnectionFile'
$script:DiagKnownFolders = @('Windows\', 'ProgramData\', 'Program Files (x86)\', 'Program Files\')

# --------------------------------------------------------------------------------------
# Configuracion inyectada por package.ps1 (diag-collector\endpoint.txt). Sin valores
# (copia sin inyectar) este script no envia nada: guarda lo que habria enviado en un archivo.
# --------------------------------------------------------------------------------------
function Get-DiagConfig {
    $diagEndpoint = ''
    $diagKey = ''
    return @{ Endpoint = $diagEndpoint; Key = $diagKey }
}

# --------------------------------------------------------------------------------------
# Escritor JSON canonico (contrato, seccion 4). ConvertTo-Json de PowerShell 5.1 no sirve:
# escapa < > & y ' y los marcadores de depuracion llevan < y >.
# --------------------------------------------------------------------------------------
function Add-DiagJsonString {
    param([System.Text.StringBuilder]$Sb, [string]$Text)
    [void]$Sb.Append('"')
    if ([regex]::IsMatch($Text, '\A[\x20\x21\x23-\x5B\x5D-\x7E]*\z')) {
        [void]$Sb.Append($Text)
    } else {
        $n = $Text.Length
        for ($i = 0; $i -lt $n; $i++) {
            $c = $Text[$i]
            $x = [int]$c
            if ($x -eq 34) { [void]$Sb.Append('\"') }
            elseif ($x -eq 92) { [void]$Sb.Append('\\') }
            elseif ($x -eq 8) { [void]$Sb.Append('\b') }
            elseif ($x -eq 9) { [void]$Sb.Append('\t') }
            elseif ($x -eq 10) { [void]$Sb.Append('\n') }
            elseif ($x -eq 12) { [void]$Sb.Append('\f') }
            elseif ($x -eq 13) { [void]$Sb.Append('\r') }
            elseif ($x -lt 32) { [void]$Sb.Append('\u' + $x.ToString('x4')) }
            elseif ($x -ge 55296 -and $x -le 56319) {
                if ($i + 1 -lt $n -and [int]$Text[$i + 1] -ge 56320 -and [int]$Text[$i + 1] -le 57343) {
                    [void]$Sb.Append($c)
                    [void]$Sb.Append($Text[$i + 1])
                    $i++
                } else { [void]$Sb.Append([char]65533) }
            }
            elseif ($x -ge 56320 -and $x -le 57343) { [void]$Sb.Append([char]65533) }
            else { [void]$Sb.Append($c) }
        }
    }
    [void]$Sb.Append('"')
}

function Add-DiagJsonValue {
    param([System.Text.StringBuilder]$Sb, $Value)
    if ($null -eq $Value) { [void]$Sb.Append('null'); return }
    if ($Value -is [bool]) { if ($Value) { [void]$Sb.Append('true') } else { [void]$Sb.Append('false') }; return }
    if ($Value -is [string]) { Add-DiagJsonString -Sb $Sb -Text $Value; return }
    if ($Value -is [int] -or $Value -is [long] -or $Value -is [uint32] -or $Value -is [uint64] -or
        $Value -is [int16] -or $Value -is [uint16] -or $Value -is [byte]) {
        if ($Value -lt 0 -or $Value -gt 9007199254740991) { throw 'Entero fuera de rango del contrato.' }
        [void]$Sb.Append(([long]$Value).ToString([System.Globalization.CultureInfo]::InvariantCulture))
        return
    }
    if ($Value -is [System.Collections.Specialized.OrderedDictionary]) {
        [void]$Sb.Append('{')
        $first = $true
        foreach ($k in $Value.Keys) {
            if (-not $first) { [void]$Sb.Append(',') }
            $first = $false
            Add-DiagJsonString -Sb $Sb -Text ([string]$k)
            [void]$Sb.Append(':')
            Add-DiagJsonValue -Sb $Sb -Value $Value[$k]
        }
        [void]$Sb.Append('}')
        return
    }
    if ($Value -is [System.Collections.IDictionary]) { throw 'Solo se escriben diccionarios ordenados.' }
    if ($Value -is [System.Collections.IEnumerable]) {
        [void]$Sb.Append('[')
        $first = $true
        foreach ($item in $Value) {
            if (-not $first) { [void]$Sb.Append(',') }
            $first = $false
            Add-DiagJsonValue -Sb $Sb -Value $item
        }
        [void]$Sb.Append(']')
        return
    }
    throw ('Tipo no admitido por el escritor JSON: ' + $Value.GetType().FullName)
}

function ConvertTo-DiagJson {
    param($Value)
    $sb = New-Object System.Text.StringBuilder
    Add-DiagJsonValue -Sb $sb -Value $Value
    return $sb.ToString()
}

# --------------------------------------------------------------------------------------
# Lector JSON estricto (para validar rastros). Devuelve diccionarios ordenados sensibles a
# mayusculas, arreglos object[], long para enteros, double para el resto de numeros.
# --------------------------------------------------------------------------------------
$script:RxJsonString = New-Object System.Text.RegularExpressions.Regex('\G"((?:[^"\\\x00-\x1f]|\\["\\/bfnrt]|\\u[0-9a-fA-F]{4})*)"')
$script:RxJsonNumber = New-Object System.Text.RegularExpressions.Regex('\G-?(?:0|[1-9][0-9]*)(\.[0-9]+)?([eE][+-]?[0-9]+)?')
$script:RxJsonEscape = New-Object System.Text.RegularExpressions.Regex('\\(["\\/bfnrt]|u[0-9a-fA-F]{4})')

function Skip-DiagJsonSpace {
    param($St)
    while ($St.I -lt $St.N) {
        $x = [int]$St.T[$St.I]
        if ($x -eq 32 -or $x -eq 9 -or $x -eq 10 -or $x -eq 13) { $St.I++ } else { break }
    }
}

function Read-DiagJsonString {
    param($St)
    $m = $script:RxJsonString.Match($St.T, $St.I)
    if (-not $m.Success) { throw 'json: cadena' }
    $St.I += $m.Length
    $body = $m.Groups[1].Value
    if ($body.IndexOf('\', [System.StringComparison]::Ordinal) -ge 0) {
        $body = $script:RxJsonEscape.Replace($body, {
            param($e)
            $s = $e.Groups[1].Value
            switch -CaseSensitive ($s.Substring(0, 1)) {
                'b' { return [string][char]8 }
                'f' { return [string][char]12 }
                'n' { return "`n" }
                'r' { return "`r" }
                't' { return "`t" }
                'u' { return [string][char][Convert]::ToInt32($s.Substring(1), 16) }
                default { return $s }
            }
        })
    }
    $St.S = $body
}

function Read-DiagJsonValue {
    param($St, [int]$Depth)
    if ($Depth -gt 32) { throw 'json: profundidad' }
    Skip-DiagJsonSpace $St
    if ($St.I -ge $St.N) { throw 'json: fin inesperado' }
    $c = [int]$St.T[$St.I]
    if ($c -eq 123) {
        $d = New-Object System.Collections.Specialized.OrderedDictionary
        $St.I++
        Skip-DiagJsonSpace $St
        if ($St.I -lt $St.N -and [int]$St.T[$St.I] -eq 125) { $St.I++; $St.V = $d; return }
        while ($true) {
            Skip-DiagJsonSpace $St
            Read-DiagJsonString $St
            $key = $St.S
            Skip-DiagJsonSpace $St
            if ($St.I -ge $St.N -or [int]$St.T[$St.I] -ne 58) { throw 'json: dos puntos' }
            $St.I++
            Read-DiagJsonValue $St ($Depth + 1)
            if ($d.Contains($key)) { throw 'json: clave repetida' }
            $d.Add($key, $St.V)
            Skip-DiagJsonSpace $St
            if ($St.I -ge $St.N) { throw 'json: fin inesperado' }
            $x = [int]$St.T[$St.I]
            $St.I++
            if ($x -eq 44) { continue }
            if ($x -eq 125) { break }
            throw 'json: objeto'
        }
        $St.V = $d
        return
    }
    if ($c -eq 91) {
        $l = New-Object System.Collections.Generic.List[object]
        $St.I++
        Skip-DiagJsonSpace $St
        if ($St.I -lt $St.N -and [int]$St.T[$St.I] -eq 93) { $St.I++; $St.V = $l.ToArray(); return }
        while ($true) {
            Read-DiagJsonValue $St ($Depth + 1)
            $l.Add($St.V)
            Skip-DiagJsonSpace $St
            if ($St.I -ge $St.N) { throw 'json: fin inesperado' }
            $x = [int]$St.T[$St.I]
            $St.I++
            if ($x -eq 44) { continue }
            if ($x -eq 93) { break }
            throw 'json: arreglo'
        }
        $St.V = $l.ToArray()
        return
    }
    if ($c -eq 34) { Read-DiagJsonString $St; $St.V = $St.S; return }
    if ([string]::CompareOrdinal($St.T, $St.I, 'true', 0, 4) -eq 0) { $St.I += 4; $St.V = $true; return }
    if ([string]::CompareOrdinal($St.T, $St.I, 'false', 0, 5) -eq 0) { $St.I += 5; $St.V = $false; return }
    if ([string]::CompareOrdinal($St.T, $St.I, 'null', 0, 4) -eq 0) { $St.I += 4; $St.V = $null; return }
    $m = $script:RxJsonNumber.Match($St.T, $St.I)
    if (-not $m.Success) { throw 'json: valor' }
    $St.I += $m.Length
    $tok = $m.Value
    if ($m.Groups[1].Success -or $m.Groups[2].Success -or $tok.Length -gt 18) {
        $St.V = [double]::Parse($tok, [System.Globalization.CultureInfo]::InvariantCulture)
    } else {
        $St.V = [long]::Parse($tok, [System.Globalization.CultureInfo]::InvariantCulture)
    }
}

# Devuelve @{ Ok = $true/$false; Value = ... }. Un unico valor JSON y nada despues.
function ConvertFrom-DiagJsonText {
    param([string]$Text)
    $st = @{ T = $Text; I = 0; N = $Text.Length; V = $null; S = $null }
    try {
        Read-DiagJsonValue $st 0
        Skip-DiagJsonSpace $st
        if ($st.I -ne $st.N) { throw 'json: texto posterior' }
        return @{ Ok = $true; Value = $st.V }
    } catch {
        return @{ Ok = $false; Value = $null }
    }
}

# --------------------------------------------------------------------------------------
# Depuracion (contrato, seccion 7). Pasos 0 a 9, en ese orden.
# --------------------------------------------------------------------------------------
function ConvertTo-DiagAsciiLower {
    param([string]$Text)
    if ([string]::IsNullOrEmpty($Text)) { return '' }
    $a = $Text.ToCharArray()
    for ($i = 0; $i -lt $a.Length; $i++) {
        $x = [int]$a[$i]
        if ($x -ge 65 -and $x -le 90) { $a[$i] = [char]($x + 32) }
    }
    return (-join $a)
}

# Truncado a N puntos de codigo Unicode sin partir pares sustitutos (paso 9).
function Limit-DiagText {
    param([string]$Text, [int]$Limit)
    if ($Limit -le 0 -or $Text.Length -le $Limit) { return $Text }
    $i = 0; $count = 0; $n = $Text.Length
    while ($i -lt $n -and $count -lt $Limit) {
        if ([int]$Text[$i] -ge 55296 -and [int]$Text[$i] -le 56319 -and $i + 1 -lt $n -and
            [int]$Text[$i + 1] -ge 56320 -and [int]$Text[$i + 1] -le 57343) { $i += 2 } else { $i++ }
        $count++
    }
    return $Text.Substring(0, $i)
}

# Paso 1: usuario y equipo actuales, de forma literal y en una sola pasada.
function Invoke-DiagScrubClient {
    param([string]$Text, [string]$EnvUser, [string]$EnvHost)
    # SYSTEM no es un dato personal: la regla de usuario se desactiva (si no, System32 daria <user>32).
    if ((ConvertTo-DiagAsciiLower $EnvUser) -ceq 'system') { $EnvUser = '' }
    if ([string]::IsNullOrEmpty($EnvUser) -and [string]::IsNullOrEmpty($EnvHost)) { return $Text }
    $low = ConvertTo-DiagAsciiLower $Text
    $u = ConvertTo-DiagAsciiLower $EnvUser
    $h = ConvertTo-DiagAsciiLower $EnvHost
    $hit = $false
    if ($u.Length -gt 0 -and $low.IndexOf($u, [System.StringComparison]::Ordinal) -ge 0) { $hit = $true }
    if ($h.Length -gt 0 -and $low.IndexOf($h, [System.StringComparison]::Ordinal) -ge 0) { $hit = $true }
    if (-not $hit) { return $Text }
    $sb = New-Object System.Text.StringBuilder
    $n = $Text.Length
    $i = 0
    while ($i -lt $n) {
        $lh = 0; $lu = 0
        if ($h.Length -gt 0 -and $i + $h.Length -le $n -and [string]::CompareOrdinal($low, $i, $h, 0, $h.Length) -eq 0) { $lh = $h.Length }
        if ($u.Length -gt 0 -and $i + $u.Length -le $n -and [string]::CompareOrdinal($low, $i, $u, 0, $u.Length) -eq 0) { $lu = $u.Length }
        if ($lh -gt 0 -or $lu -gt 0) {
            if ($lh -ge $lu) { [void]$sb.Append('<host>'); $i += $lh } else { [void]$sb.Append('<user>'); $i += $lu }
        } else {
            [void]$sb.Append($Text[$i]); $i++
        }
    }
    return $sb.ToString()
}

# Paso 2: rutas UNC.
function Invoke-DiagScrubUnc {
    param([string]$Text)
    if ($Text.IndexOf('\\', [System.StringComparison]::Ordinal) -lt 0) { return $Text }
    $n = $Text.Length
    $sb = New-Object System.Text.StringBuilder
    $i = 0
    while ($i -lt $n) {
        if ([int]$Text[$i] -eq 92 -and $i + 2 -lt $n -and [int]$Text[$i + 1] -eq 92 -and ($i -eq 0 -or [int]$Text[$i - 1] -ne 92)) {
            $f = [int]$Text[$i + 2]
            if ($f -gt 32 -and $f -ne 92 -and $f -ne 63 -and $f -ne 46 -and $f -ne 34 -and $f -ne 39 -and $f -ne 124) {
                $e = $i + 2
                while ($e -lt $n) {
                    $x = [int]$Text[$e]
                    if ($x -le 32 -or $x -eq 34 -or $x -eq 39 -or $x -eq 124) { break }
                    $e++
                }
                while ($e -gt $i + 2 -and '.,;:)]}'.IndexOf($Text[$e - 1]) -ge 0) { $e-- }
                if ($e -gt $i + 2) {
                    [void]$sb.Append('<unc>')
                    $i = $e
                    continue
                }
            }
        }
        [void]$sb.Append($Text[$i]); $i++
    }
    return $sb.ToString()
}

# Paso 3: \Users\<nombre>\ de cualquier perfil.
function Invoke-DiagScrubProfile {
    param([string]$Text)
    $idx = $Text.IndexOf('\Users\', [System.StringComparison]::OrdinalIgnoreCase)
    if ($idx -lt 0) { return $Text }
    $n = $Text.Length
    $sb = New-Object System.Text.StringBuilder
    $pos = 0
    while ($idx -ge 0) {
        $ns = $idx + 7
        $e = $ns
        while ($e -lt $n) {
            $x = [int]$Text[$e]
            if ($x -lt 32 -or $x -eq 92 -or $x -eq 47 -or $x -eq 34 -or $x -eq 39 -or $x -eq 124 -or $x -eq 42 -or $x -eq 63) { break }
            $e++
        }
        if ($e -gt $ns -and $e -lt $n -and [int]$Text[$e] -eq 92) {
            [void]$sb.Append($Text.Substring($pos, $ns - $pos))
            [void]$sb.Append('<user>')
            $pos = $e
            $next = $e
        } else {
            $next = $ns
        }
        if ($next -lt $n) { $idx = $Text.IndexOf('\Users\', $next, [System.StringComparison]::OrdinalIgnoreCase) } else { $idx = -1 }
    }
    [void]$sb.Append($Text.Substring($pos))
    return $sb.ToString()
}

function Test-DiagDriveStart {
    param([string]$Text, [int]$I)
    $n = $Text.Length
    if ($I + 2 -ge $n) { return $false }
    $x = [int]$Text[$I]
    if (-not (($x -ge 65 -and $x -le 90) -or ($x -ge 97 -and $x -le 122))) { return $false }
    if ([int]$Text[$I + 1] -ne 58 -or [int]$Text[$I + 2] -ne 92) { return $false }
    if ($I -gt 0) {
        $p = [int]$Text[$I - 1]
        if (($p -ge 48 -and $p -le 57) -or ($p -ge 65 -and $p -le 90) -or ($p -ge 97 -and $p -le 122)) { return $false }
    }
    return $true
}

# Paso 4: rutas con letra de unidad. Devuelve el texto y los rangos protegidos (rutas conocidas).
function Invoke-DiagScrubDrivePaths {
    param([string]$Text)
    $prot = New-Object System.Collections.Generic.List[int]
    if ($Text.IndexOf(':\', [System.StringComparison]::Ordinal) -lt 0) { return @{ Text = $Text; Prot = $prot } }
    $n = $Text.Length
    $sb = New-Object System.Text.StringBuilder
    $i = 0
    while ($i -lt $n) {
        if ($i + 2 -lt $n -and [int]$Text[$i + 1] -eq 58 -and (Test-DiagDriveStart $Text $i)) {
            $afterRoot = $i + 3
            $prefixLen = 0
            foreach ($k in $script:DiagKnownFolders) {
                if ($afterRoot + $k.Length -le $n -and
                    [string]::Compare($Text, $afterRoot, $k, 0, $k.Length, [System.StringComparison]::OrdinalIgnoreCase) -eq 0) {
                    $prefixLen = $k.Length
                    break
                }
            }
            $j = $afterRoot + $prefixLen
            while ($j -lt $n) {
                $x = [int]$Text[$j]
                if ($x -le 32 -or $x -eq 34 -or $x -eq 39 -or $x -eq 124 -or $x -eq 42 -or $x -eq 63) { break }
                if ($j + 2 -lt $n -and [int]$Text[$j + 1] -eq 58 -and (Test-DiagDriveStart $Text $j)) { break }
                $j++
            }
            $seg = $Text.Substring($i, $j - $i)
            if ($prefixLen -gt 0) {
                $prot.Add($sb.Length)
                [void]$sb.Append($seg)
                $prot.Add($sb.Length)
            } else {
                [void]$sb.Append($seg.Substring($seg.LastIndexOf([char]92) + 1))
            }
            $i = $j
            continue
        }
        [void]$sb.Append($Text[$i]); $i++
    }
    return @{ Text = $sb.ToString(); Prot = $prot }
}

function Test-DiagAccountChar {
    param([int]$X)
    return (($X -ge 48 -and $X -le 57) -or ($X -ge 65 -and $X -le 90) -or ($X -ge 97 -and $X -le 122) -or
            $X -eq 46 -or $X -eq 95 -or $X -eq 36 -or $X -eq 45)
}

function Test-DiagHasAlnum {
    param([string]$S)
    return [regex]::IsMatch($S, '[A-Za-z0-9]')
}

# Paso 5: DOMINIO\usuario.
function Invoke-DiagScrubAccounts {
    param([string]$Text, $Prot)
    if ($Text.IndexOf('\', [System.StringComparison]::Ordinal) -lt 0) { return $Text }
    $n = $Text.Length
    $sb = New-Object System.Text.StringBuilder
    $copied = 0
    $lastEnd = 0
    for ($p = 0; $p -lt $n; $p++) {
        if ([int]$Text[$p] -ne 92) { continue }
        if ($p -gt 0 -and [int]$Text[$p - 1] -eq 92) { continue }
        if ($p + 1 -lt $n -and [int]$Text[$p + 1] -eq 92) { continue }
        $isProt = $false
        for ($k = 0; $k + 1 -lt $Prot.Count; $k += 2) {
            if ($p -ge $Prot[$k] -and $p -lt $Prot[$k + 1]) { $isProt = $true; break }
        }
        if ($isProt) { continue }
        # operando izquierdo
        $ls = -1
        if ($p - 6 -ge $lastEnd) {
            $tail = $Text.Substring($p - 6, 6)
            if ($tail -ceq '<host>' -or $tail -ceq '<user>') { $ls = $p - 6 }
        }
        if ($ls -lt 0) {
            $q = $p
            while ($q -gt $lastEnd -and (Test-DiagAccountChar ([int]$Text[$q - 1]))) { $q-- }
            if ($q -ge $p -or -not (Test-DiagHasAlnum $Text.Substring($q, $p - $q))) { continue }
            $ls = $q
        }
        if ($ls -gt 0 -and [int]$Text[$ls - 1] -eq 92) { continue }
        # operando derecho
        $r = $p + 1
        $re = -1
        if ($r + 6 -le $n) {
            $head = $Text.Substring($r, 6)
            if ($head -ceq '<host>' -or $head -ceq '<user>') { $re = $r + 6 }
        }
        if ($re -lt 0) {
            $e = $r
            while ($e -lt $n -and (Test-DiagAccountChar ([int]$Text[$e]))) { $e++ }
            while ($e -gt $r -and [int]$Text[$e - 1] -eq 46) { $e-- }
            if ($e -le $r -or -not (Test-DiagHasAlnum $Text.Substring($r, $e - $r))) { continue }
            $re = $e
        }
        if ($re -lt $n -and [int]$Text[$re] -eq 92) { continue }
        [void]$sb.Append($Text.Substring($copied, $ls - $copied))
        [void]$sb.Append('<account>')
        $copied = $re
        $lastEnd = $re
        $p = $re - 1
    }
    [void]$sb.Append($Text.Substring($copied))
    return $sb.ToString()
}

# Paso 6: SID.
function Invoke-DiagScrubSid {
    param([string]$Text)
    if ($Text.IndexOf('-1-', [System.StringComparison]::Ordinal) -lt 0) { return $Text }
    return [regex]::Replace($Text, '(?<![A-Za-z0-9_])[Ss]-1-(?>[0-9]+(?:-[0-9]+)*)(?![A-Za-z0-9_])', '<sid>')
}

function Test-DiagIPv4Quad {
    param([string]$S)
    $parts = $S.Split('.')
    if ($parts.Count -ne 4) { return $false }
    foreach ($p in $parts) {
        if (-not [regex]::IsMatch($p, '\A[0-9]{1,3}\z')) { return $false }
        if ([int]$p -gt 255) { return $false }
    }
    return $true
}

# Direccion IPv6 valida segun el paso 7 del contrato (sintaxis estandar, con sufijo IPv4 opcional).
function Test-DiagIPv6 {
    param([string]$S)
    if (-not [regex]::IsMatch($S, '\A[0-9A-Fa-f:.]+\z')) { return $false }
    if (-not [regex]::IsMatch($S, '[0-9A-Fa-f]')) { return $false }
    $dc = $S.IndexOf('::', [System.StringComparison]::Ordinal)
    $groups = New-Object System.Collections.Generic.List[string]
    $allowV4Last = $true
    if ($dc -ge 0) {
        if ($S.LastIndexOf('::', [System.StringComparison]::Ordinal) -ne $dc) { return $false }
        $left = $S.Substring(0, $dc)
        $right = $S.Substring($dc + 2)
        if ($left.Length -gt 0) { foreach ($g in $left.Split(':')) { $groups.Add($g) } }
        if ($right.Length -gt 0) { foreach ($g in $right.Split(':')) { $groups.Add($g) } } else { $allowV4Last = $false }
    } else {
        foreach ($g in $S.Split(':')) { $groups.Add($g) }
    }
    $count = 0
    for ($gi = 0; $gi -lt $groups.Count; $gi++) {
        $g = $groups[$gi]
        if ($g.IndexOf('.', [System.StringComparison]::Ordinal) -ge 0) {
            if ($gi -ne $groups.Count - 1 -or -not $allowV4Last) { return $false }
            if (-not (Test-DiagIPv4Quad $g)) { return $false }
            $count += 2
        } else {
            if (-not [regex]::IsMatch($g, '\A[0-9A-Fa-f]{1,4}\z')) { return $false }
            $count += 1
        }
    }
    if ($dc -ge 0) { return ($count -le 7) }
    return ($count -eq 8)
}

# Paso 7: IPv6, por tramos de [0-9A-Fa-f:.].
function Invoke-DiagScrubIPv6 {
    param([string]$Text)
    if ($Text.IndexOf(':', [System.StringComparison]::Ordinal) -lt 0) { return $Text }
    $n = $Text.Length
    $sb = New-Object System.Text.StringBuilder
    $i = 0
    while ($i -lt $n) {
        $x = [int]$Text[$i]
        $isTract = (($x -ge 48 -and $x -le 58) -or ($x -ge 65 -and $x -le 70) -or ($x -ge 97 -and $x -le 102) -or $x -eq 46)
        if (-not $isTract) { [void]$sb.Append($Text[$i]); $i++; continue }
        $j = $i
        while ($j -lt $n) {
            $y = [int]$Text[$j]
            if (($y -ge 48 -and $y -le 58) -or ($y -ge 65 -and $y -le 70) -or ($y -ge 97 -and $y -le 102) -or $y -eq 46) { $j++ } else { break }
        }
        $a = $i; $b = $j
        while ($a -lt $b -and [int]$Text[$a] -eq 46) { $a++ }
        while ($b -gt $a -and [int]$Text[$b - 1] -eq 46) { $b-- }
        $cs = -1; $ce = -1
        if ($b -gt $a) {
            $lead = ([int]$Text[$a] -eq 58 -and -not ($a + 1 -lt $b -and [int]$Text[$a + 1] -eq 58))
            $trail = ([int]$Text[$b - 1] -eq 58 -and -not ($b - 2 -ge $a -and [int]$Text[$b - 2] -eq 58))
            $variants = New-Object System.Collections.Generic.List[object]
            $variants.Add(@($a, $b))
            if ($lead) { $variants.Add(@(($a + 1), $b)) }
            if ($trail) { $variants.Add(@($a, ($b - 1))) }
            if ($lead -and $trail) { $variants.Add(@(($a + 1), ($b - 1))) }
            foreach ($v in $variants) {
                if ($v[1] -gt $v[0] -and (Test-DiagIPv6 $Text.Substring($v[0], $v[1] - $v[0]))) { $cs = $v[0]; $ce = $v[1]; break }
            }
        }
        $replaced = $false
        if ($cs -ge 0) {
            $okPrev = $true; $okNext = $true
            if ($cs -gt 0) {
                $pv = [int]$Text[$cs - 1]
                if (($pv -ge 48 -and $pv -le 57) -or ($pv -ge 65 -and $pv -le 90) -or ($pv -ge 97 -and $pv -le 122) -or $pv -eq 95) { $okPrev = $false }
            }
            if ($ce -lt $n) {
                $nv = [int]$Text[$ce]
                if (($nv -ge 48 -and $nv -le 57) -or ($nv -ge 65 -and $nv -le 90) -or ($nv -ge 97 -and $nv -le 122) -or $nv -eq 95) { $okNext = $false }
            }
            if ($okPrev -and $okNext) {
                $end = $ce
                if ($ce -lt $n -and [int]$Text[$ce] -eq 37) {
                    $z = $ce + 1
                    while ($z -lt $n) {
                        $zc = [int]$Text[$z]
                        if (($zc -ge 48 -and $zc -le 57) -or ($zc -ge 65 -and $zc -le 90) -or ($zc -ge 97 -and $zc -le 122) -or $zc -eq 95 -or $zc -eq 45) { $z++ } else { break }
                    }
                    if ($z -gt $ce + 1) { $end = $z }
                }
                [void]$sb.Append($Text.Substring($i, $cs - $i))
                [void]$sb.Append('<ip>')
                $i = $end
                $replaced = $true
            }
        }
        if (-not $replaced) {
            [void]$sb.Append($Text.Substring($i, $j - $i))
            $i = $j
        }
    }
    return $sb.ToString()
}

# Paso 8: IPv4 (cuatro partes de 1 a 3 digitos, 0 a 255).
function Invoke-DiagScrubIPv4 {
    param([string]$Text)
    if ($Text.IndexOf('.', [System.StringComparison]::Ordinal) -lt 0) { return $Text }
    return [regex]::Replace($Text, '[0-9]+(?:\.[0-9]+)*', {
        param($m)
        if (Test-DiagIPv4Quad $m.Value) { return '<ip>' }
        return $m.Value
    })
}

# Depura un texto. -FileName aplica antes el paso 0 (module, dll, proc). -CommonOnly omite el paso 1.
# -Limit > 0 trunca al final (paso 9). Sin -EnvUser/-EnvHost usa el usuario y el equipo actuales.
function Protect-DiagText {
    param(
        [string]$Text,
        [int]$Limit = 0,
        [switch]$FileName,
        [switch]$CommonOnly,
        [string]$EnvUser,
        [string]$EnvHost
    )
    if ($null -eq $Text) { $Text = '' }
    if (-not $PSBoundParameters.ContainsKey('EnvUser')) { $EnvUser = $script:ScrubEnv.User }
    if (-not $PSBoundParameters.ContainsKey('EnvHost')) { $EnvHost = $script:ScrubEnv.Host }
    if ($FileName) {
        $k = [Math]::Max($Text.LastIndexOf([char]92), $Text.LastIndexOf([char]47))
        if ($k -ge 0) { $Text = $Text.Substring($k + 1) }
    }
    if (-not $CommonOnly) { $Text = Invoke-DiagScrubClient -Text $Text -EnvUser $EnvUser -EnvHost $EnvHost }
    $Text = Invoke-DiagScrubUnc $Text
    $Text = Invoke-DiagScrubProfile $Text
    $paths = Invoke-DiagScrubDrivePaths $Text
    $Text = Invoke-DiagScrubAccounts -Text $paths.Text -Prot $paths.Prot
    $Text = Invoke-DiagScrubSid $Text
    $Text = Invoke-DiagScrubIPv6 $Text
    $Text = Invoke-DiagScrubIPv4 $Text
    return (Limit-DiagText -Text $Text -Limit $Limit)
}

# --------------------------------------------------------------------------------------
# Esquema del contrato (seccion 3) y validacion de eventos.
# Tipos: u32 uint bool u32n utc hex64 hex32 text:N name:N ascii:N enum:a|b arr:tipo:max objs:esquema:max
# Cada campo: nombre, tipo, obligatorio (1 o 0). El orden es el canonico.
# --------------------------------------------------------------------------------------
$script:DiagOsFields = @(
    @('os_major', 'u32', 1), @('os_minor', 'u32', 1), @('os_build', 'u32', 1),
    @('os_product_type', 'enum:workstation|server|domain_controller', 1),
    @('os_installation_type', 'text:32', 1), @('os_edition', 'text:48', 1),
    @('arch', 'enum:x64|arm64|x86', 1), @('elevated', 'bool', 1), @('rdp', 'bool', 1)
)
$script:DiagSub = @{
    'adapter' = @(@('desc', 'text:128', 1), @('vendor', 'u32', 1), @('device', 'u32', 1), @('vram_mb', 'u32', 1), @('software', 'bool', 1))
    'controller' = @(@('desc', 'text:128', 1), @('driver_version', 'text:32', 1))
}
$script:DiagSchema = @{
    'start/start' = @($script:DiagOsFields + @(@('utc', 'utc', 1), @('zone_id', 'u32n', 1), @('exe_size', 'uint', 1), @('missing_dlls', 'arr:dll:17', 1)))
    'probe/dxgi_adapters' = @(@('adapters', 'objs:adapter:8', 1), @('hr', 'u32', 0))
    'probe/exe_hash' = @(, @('sha256', 'hex64', 1))
    'probe/os' = @($script:DiagOsFields + @(@('utc', 'utc', 1), @('missing_dlls', 'arr:dll:17', 1)))
    'probe/signature' = @(@('status', 'text:32', 1), @('sha256', 'hex64', 1), @('zone_id', 'u32n', 1))
    'probe/sac_state' = @(, @('state', 'u32', 1))
    'probe/launch' = @(@('attempted', 'bool', 1), @('exit_code', 'u32', 1), @('win32_error', 'u32', 1))
    'probe/video' = @(, @('controllers', 'objs:controller:8', 1))
    'probe/event' = @(@('provider', 'text:64', 1), @('event_id', 'u32', 1), @('level', 'u32', 1), @('age_min', 'u32', 1),
                      @('codes', 'arr:u32:4', 1), @('module', 'name:64', 1), @('offset', 'uint', 1))
    'probe/pending_runs' = @(, @('runs', 'arr:hex32:8', 1))
    'fatal' = @(@('error', 'text:512', 1), @('location', 'text:128', 1), @('thread_main', 'bool', 1),
                @('action', ('enum:' + $script:DiagActions), 0), @('step', 'u32', 0), @('label', 'ascii:64', 0))
    'crash/crash' = @(@('code', 'u32', 1), @('offset', 'uint', 1), @('module', 'name:64', 1), @('dll', 'name:64', 0), @('proc', 'name:64', 0))
    'stage' = @()
    'end/end' = @()
}

function Test-DiagInteger {
    param($V)
    return ($V -is [int] -or $V -is [long] -or $V -is [uint32] -or $V -is [uint64] -or $V -is [int16] -or $V -is [uint16] -or $V -is [byte])
}

function Test-DiagValue {
    param([string]$Type, $V)
    $parts = $Type.Split(':', 3)
    switch -CaseSensitive ($parts[0]) {
        'u32' { return ((Test-DiagInteger $V) -and $V -ge 0 -and $V -le 4294967295) }
        'uint' { return ((Test-DiagInteger $V) -and $V -ge 0 -and $V -le 9007199254740991) }
        'bool' { return ($V -is [bool]) }
        'u32n' { return ($null -eq $V -or ((Test-DiagInteger $V) -and $V -ge 0 -and $V -le 4294967295)) }
        'utc' { return (($V -is [string]) -and ($V -cmatch '\A[0-9]{4}-(0[1-9]|1[0-2])-(0[1-9]|[12][0-9]|3[01])T([01][0-9]|2[0-3]):[0-5][0-9]:[0-5][0-9]Z\z')) }
        'hex64' { return (($V -is [string]) -and ($V -cmatch '\A[0-9a-f]{64}\z')) }
        'hex32' { return (($V -is [string]) -and ($V -cmatch '\A[0-9a-f]{32}\z')) }
        'dll' { return (($V -is [string]) -and $V.Length -le 32 -and ($V -cmatch '\A[a-z0-9][a-z0-9_.-]*\.dll\z')) }
        'text' { return ($V -is [string]) }
        'name' { return ($V -is [string]) }
        'ascii' { return (($V -is [string]) -and ($V -cmatch '\A[\x20-\x7E]*\z')) }
        'enum' { return (($V -is [string]) -and (($parts[1].Split('|')) -ccontains $V)) }
        'arr' {
            if (-not ($V -is [array])) { return $false }
            if ($V.Count -gt [int]$parts[2]) { return $false }
            foreach ($item in $V) { if (-not (Test-DiagValue -Type $parts[1] -V $item)) { return $false } }
            return $true
        }
        'objs' {
            if (-not ($V -is [array])) { return $false }
            if ($V.Count -gt [int]$parts[2]) { return $false }
            $sub = $script:DiagSub[$parts[1]]
            foreach ($item in $V) {
                if (-not ($item -is [System.Collections.IDictionary])) { return $false }
                if (-not (Test-DiagFields -Fields $sub -Data $item)) { return $false }
            }
            return $true
        }
    }
    return $false
}

function Test-DiagFields {
    param($Fields, $Data)
    $known = @{}
    foreach ($f in $Fields) {
        $known[$f[0]] = $true
        if ($Data.Contains($f[0])) {
            if (-not (Test-DiagValue -Type $f[1] -V $Data[$f[0]])) { return $false }
        } elseif ($f[2] -eq 1) { return $false }
    }
    foreach ($k in $Data.Keys) { if (-not $known.ContainsKey([string]$k)) { return $false } }
    return $true
}

# Un evento es valido si cumple las secciones 1.4 y 3 del contrato.
function Test-DiagEvent {
    param($Ev)
    if (-not ($Ev -is [System.Collections.IDictionary])) { return $false }
    if ($Ev.Count -ne 5) { return $false }
    foreach ($k in @('seq', 't_ms', 'kind', 'name', 'data')) { if (-not $Ev.Contains($k)) { return $false } }
    if (-not (Test-DiagValue -Type 'u32' -V $Ev['seq'])) { return $false }
    if (-not (Test-DiagValue -Type 'uint' -V $Ev['t_ms'])) { return $false }
    $kind = $Ev['kind']; $name = $Ev['name']; $data = $Ev['data']
    if (-not ($kind -is [string]) -or -not ($name -is [string])) { return $false }
    if (-not ($data -is [System.Collections.IDictionary])) { return $false }
    if (-not ($script:DiagKinds -ccontains $kind)) { return $false }
    switch -CaseSensitive ($kind) {
        'start' { if ($name -cne 'start') { return $false }; return (Test-DiagFields $script:DiagSchema['start/start'] $data) }
        'end' { if ($name -cne 'end') { return $false }; return ($data.Count -eq 0) }
        'crash' { if ($name -cne 'crash') { return $false }; return (Test-DiagFields $script:DiagSchema['crash/crash'] $data) }
        'stage' { if (-not ($script:DiagStageNames -ccontains $name)) { return $false }; return ($data.Count -eq 0) }
        'probe' {
            if (-not ($script:DiagProbeNames -ccontains $name)) { return $false }
            return (Test-DiagFields $script:DiagSchema['probe/' + $name] $data)
        }
        'fatal' {
            $isPlan = ($name -ceq 'plan_run')
            if (-not ($isPlan -or ($script:DiagStageNames -ccontains $name))) { return $false }
            if (-not (Test-DiagFields $script:DiagSchema['fatal'] $data)) { return $false }
            if ($isPlan) {
                if (-not ($data.Contains('action') -and $data.Contains('step'))) { return $false }
                if ($data.Contains('label') -and $data['action'] -cne 'Run') { return $false }
            } elseif ($data.Contains('action') -or $data.Contains('step') -or $data.Contains('label')) { return $false }
            return $true
        }
    }
    return $false
}

# Copia canonica de un valor segun su tipo: depura y trunca los textos, ordena las claves.
function ConvertTo-DiagCleanValue {
    param([string]$Type, $V)
    $parts = $Type.Split(':', 3)
    switch -CaseSensitive ($parts[0]) {
        'text' { return (Protect-DiagText -Text $V -Limit ([int]$parts[1])) }
        'ascii' { return (Protect-DiagText -Text $V -Limit ([int]$parts[1])) }
        'name' { return (Protect-DiagText -Text $V -Limit ([int]$parts[1]) -FileName) }
        'arr' { return , @($V) }
        'objs' {
            $list = New-Object System.Collections.Generic.List[object]
            foreach ($item in $V) { $list.Add((ConvertTo-DiagCleanFields -Fields $script:DiagSub[$parts[1]] -Data $item)) }
            return , $list.ToArray()
        }
    }
    return $V
}

function ConvertTo-DiagCleanFields {
    param($Fields, $Data)
    $out = [ordered]@{}
    foreach ($f in $Fields) {
        if ($Data.Contains($f[0])) { $out[$f[0]] = ConvertTo-DiagCleanValue -Type $f[1] -V $Data[$f[0]] }
    }
    return $out
}

# Evento ya validado -> evento canonico depurado.
function ConvertTo-DiagCleanEvent {
    param($Ev)
    $kind = $Ev['kind']; $name = $Ev['name']
    if ($kind -ceq 'start') { $fields = $script:DiagSchema['start/start'] }
    elseif ($kind -ceq 'crash') { $fields = $script:DiagSchema['crash/crash'] }
    elseif ($kind -ceq 'fatal') { $fields = $script:DiagSchema['fatal'] }
    elseif ($kind -ceq 'probe') { $fields = $script:DiagSchema['probe/' + $name] }
    else { $fields = @() }
    return (New-DiagEvent -Seq $Ev['seq'] -TMs $Ev['t_ms'] -Kind $kind -Name $name -Data (ConvertTo-DiagCleanFields -Fields $fields -Data $Ev['data']))
}

# --------------------------------------------------------------------------------------
# Constructores de eventos y peticiones (forma canonica).
# --------------------------------------------------------------------------------------
function New-DiagEvent {
    param($Seq, $TMs, [string]$Kind, [string]$Name, $Data)
    $e = [ordered]@{}
    $e['seq'] = $Seq
    $e['t_ms'] = $TMs
    $e['kind'] = $Kind
    $e['name'] = $Name
    $e['data'] = $Data
    return $e
}

function New-DiagOsData {
    param($Info)
    $d = [ordered]@{}
    $d['os_major'] = [long]$Info.Major
    $d['os_minor'] = [long]$Info.Minor
    $d['os_build'] = [long]$Info.Build
    $d['os_product_type'] = [string]$Info.ProductType
    $d['os_installation_type'] = Protect-DiagText -Text $Info.InstallationType -Limit 32
    $d['os_edition'] = Protect-DiagText -Text $Info.Edition -Limit 48
    $d['arch'] = [string]$Info.Arch
    $d['elevated'] = [bool]$Info.Elevated
    $d['rdp'] = [bool]$Info.Rdp
    $d['utc'] = [string]$Info.Utc
    $d['missing_dlls'] = @($Info.MissingDlls)
    return $d
}

function New-DiagSignatureData {
    param([string]$Status, [string]$Sha256, $ZoneId)
    $d = [ordered]@{}
    $d['status'] = Protect-DiagText -Text $Status -Limit 32
    $d['sha256'] = $Sha256
    if ($null -eq $ZoneId) { $d['zone_id'] = $null } else { $d['zone_id'] = [long]$ZoneId }
    return $d
}

function New-DiagSacData {
    param($State)
    $d = [ordered]@{}
    $d['state'] = [long]$State
    return $d
}

# $Controllers: objetos con Desc y Driver.
function New-DiagVideoData {
    param($Controllers)
    $list = New-Object System.Collections.Generic.List[object]
    foreach ($c in $Controllers) {
        $o = [ordered]@{}
        $o['desc'] = Protect-DiagText -Text $c.Desc -Limit 128
        $o['driver_version'] = Protect-DiagText -Text $c.Driver -Limit 32
        $list.Add($o)
    }
    $d = [ordered]@{}
    $d['controllers'] = $list.ToArray()
    return $d
}

function New-DiagEventData {
    param([string]$Provider, $EventId, $Level, $AgeMin, $Codes, [string]$Module, $Offset)
    $d = [ordered]@{}
    $d['provider'] = Protect-DiagText -Text $Provider -Limit 64
    $d['event_id'] = [long]$EventId
    $d['level'] = [long]$Level
    $d['age_min'] = [long]$AgeMin
    $d['codes'] = @($Codes | ForEach-Object { [long]$_ })
    $d['module'] = Protect-DiagText -Text $Module -Limit 64 -FileName
    $d['offset'] = [long]$Offset
    return $d
}

function New-DiagLaunchData {
    param([bool]$Attempted, $ExitCode, $Win32Error)
    $d = [ordered]@{}
    $d['attempted'] = $Attempted
    $d['exit_code'] = [long]$ExitCode
    $d['win32_error'] = [long]$Win32Error
    return $d
}

function New-DiagPendingRunsData {
    param($Runs)
    $d = [ordered]@{}
    $d['runs'] = @($Runs)
    return $d
}

# Reparte eventos canonicos en peticiones voraces (contrato 5.2): hasta 64 eventos y 16384 bytes.
# Devuelve @{ Bodies = string[]; Seqs = long[] }.
function New-DiagBatches {
    param([string]$Key, [string]$Run, [string]$Product, [string]$Version, $Events)
    $prefix = '{"v":1,"key":' + (ConvertTo-DiagJson $Key) + ',"run":' + (ConvertTo-DiagJson $Run) +
        ',"product":' + (ConvertTo-DiagJson $Product) + ',"version":' + (ConvertTo-DiagJson $Version) + ',"events":['
    $fixed = $script:Utf8NoBom.GetByteCount($prefix) + 2
    $bodies = New-Object System.Collections.Generic.List[string]
    $seqs = New-Object System.Collections.Generic.List[long]
    $cur = New-Object System.Collections.Generic.List[string]
    $curBytes = $fixed
    foreach ($ev in $Events) {
        $j = ConvertTo-DiagJson $ev
        $jb = $script:Utf8NoBom.GetByteCount($j)
        if ($fixed + $jb -gt 16384) { continue }
        $add = $jb
        if ($cur.Count -gt 0) { $add = $jb + 1 }
        if ($cur.Count -ge 64 -or $curBytes + $add -gt 16384) {
            $bodies.Add($prefix + ($cur -join ',') + ']}')
            $cur.Clear()
            $curBytes = $fixed
            $add = $jb
        }
        $cur.Add($j)
        $curBytes += $add
        $seqs.Add([long]$ev['seq'])
    }
    if ($cur.Count -gt 0) { $bodies.Add($prefix + ($cur -join ',') + ']}') }
    return @{ Bodies = $bodies.ToArray(); Seqs = $seqs.ToArray() }
}

# --------------------------------------------------------------------------------------
# Rastros de awawa-diag (contrato, secciones 5 y 5.1).
# --------------------------------------------------------------------------------------
# Analiza los bytes de un rastro. Devuelve Valid, Reason, Action (upload|discard), Mode, HasEnd,
# HasFatalOrCrash, LastStage, EventCount, UploadSeq, Requests (cuerpos), Run, Product, Version.
function Read-DiagTrail {
    param([byte[]]$Bytes, [string]$FileName, [string]$Key)
    $r = @{ Valid = $false; Reason = ''; Action = 'discard'; Mode = $null; HasEnd = $false; HasFatalOrCrash = $false
            LastStage = $null; EventCount = 0; UploadSeq = @(); Requests = @(); Run = $null; Product = $null; Version = $null }
    $nm = [regex]::Match($FileName, '\AAwawa-Diag-([0-9a-f]{32})\.jsonl\z')
    if (-not $nm.Success) { $r.Reason = 'nombre de archivo fuera del contrato'; return $r }
    $run = $nm.Groups[1].Value
    if ($Bytes.Length -gt 65536) { $r.Reason = 'pesa mas de 65536 bytes'; return $r }
    $enc = New-Object System.Text.UTF8Encoding($false, $true)
    try { $text = $enc.GetString($Bytes) } catch { $r.Reason = 'no es UTF-8 valido'; return $r }
    $last = $text.LastIndexOf([char]10)
    if ($last -lt 0) { $r.Reason = 'sin cabecera completa'; return $r }
    $lines = $text.Substring(0, $last).Split([char]10)
    $parsed = ConvertFrom-DiagJsonText -Text $lines[0]
    if (-not $parsed.Ok -or -not ($parsed.Value -is [System.Collections.IDictionary])) { $r.Reason = 'cabecera ilegible'; return $r }
    $h = $parsed.Value
    if ($h.Count -ne 5) { $r.Reason = 'cabecera con claves distintas de las del contrato'; return $r }
    foreach ($k in @('fmt', 'run', 'product', 'version', 'mode')) { if (-not $h.Contains($k)) { $r.Reason = 'cabecera con claves distintas de las del contrato'; return $r } }
    if (-not ((Test-DiagInteger $h['fmt']) -and $h['fmt'] -eq 1)) { $r.Reason = 'fmt distinto de 1'; return $r }
    if (-not (($h['run'] -is [string]) -and $h['run'] -ceq $run)) { $r.Reason = 'run de la cabecera distinto del nombre de archivo'; return $r }
    if (-not (($h['product'] -is [string]) -and ($script:DiagProducts -ccontains $h['product']))) { $r.Reason = 'product fuera de la lista'; return $r }
    if (-not (($h['version'] -is [string]) -and ($h['version'] -cmatch '\A[0-9A-Za-z.+_-]{1,32}\z'))) { $r.Reason = 'version fuera del contrato'; return $r }
    if (-not (($h['mode'] -is [string]) -and (@('full', 'failure_only') -ccontains $h['mode']))) { $r.Reason = 'mode fuera de full | failure_only'; return $r }
    $events = New-Object System.Collections.Generic.List[object]
    for ($li = 1; $li -lt $lines.Count; $li++) {
        $p = ConvertFrom-DiagJsonText -Text $lines[$li]
        if (-not $p.Ok -or -not (Test-DiagEvent $p.Value)) { $r.Reason = 'una linea no cumple el contrato'; return $r }
        $events.Add($p.Value)
    }
    $r.Valid = $true
    $r.Run = $run; $r.Product = $h['product']; $r.Version = $h['version']; $r.Mode = $h['mode']
    $r.EventCount = $events.Count
    foreach ($ev in $events) {
        if ($ev['kind'] -ceq 'end') { $r.HasEnd = $true }
        if ($ev['kind'] -ceq 'fatal' -or $ev['kind'] -ceq 'crash') { $r.HasFatalOrCrash = $true }
        if ($ev['kind'] -ceq 'stage') { $r.LastStage = $ev['name'] }
    }
    if ($events.Count -eq 0) { $r.Reason = 'solo cabecera: nada que subir'; return $r }
    $upload = $false
    if ($r.HasFatalOrCrash) { $upload = $true; $r.Reason = 'contiene fatal o crash' }
    elseif ($r.Mode -ceq 'full' -and -not $r.HasEnd) { $upload = $true; $r.Reason = 'modo full sin end: la corrida murio' }
    elseif ($r.HasEnd) { $r.Reason = 'la corrida termino bien' }
    else { $r.Reason = 'modo failure_only sin fatal ni crash' }
    if ($upload) {
        $clean = New-Object System.Collections.Generic.List[object]
        foreach ($ev in $events) { $clean.Add((ConvertTo-DiagCleanEvent $ev)) }
        $b = New-DiagBatches -Key $Key -Run $run -Product $r.Product -Version $r.Version -Events $clean
        $r.Action = 'upload'
        $r.Requests = $b.Bodies
        $r.UploadSeq = $b.Seqs
    }
    return $r
}

# Lee un archivo en exclusiva (FileShare.None). Devuelve $null si no se puede abrir: un escritor
# vivo (el rastro lo abre compartiendo solo lectura) o falta de acceso.
function Read-DiagFileExclusive {
    param([string]$Path)
    $fs = $null
    try {
        $fs = [System.IO.File]::Open($Path, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::None)
        if ($fs.Length -gt 65536) { return $null }
        $buf = New-Object byte[] ([int]$fs.Length)
        $got = 0
        while ($got -lt $buf.Length) {
            $k = $fs.Read($buf, $got, $buf.Length - $got)
            if ($k -le 0) { break }
            $got += $k
        }
        if ($got -ne $buf.Length) { return $null }
        return , $buf
    } catch {
        return $null
    } finally {
        if ($null -ne $fs) { $fs.Dispose() }
    }
}

# Sube los rastros Awawa-Diag-*.jsonl de $Directory. $PostBody recibe el cuerpo y devuelve el estado HTTP
# (204 = confirmado; 0 = sin red). Con -KeepFiles nada se borra (modo sin envio). Devuelve Runs
# (identificadores subidos, del mas reciente al mas antiguo), Found y Notes (texto legible por archivo).
function Invoke-DiagPendingUpload {
    param([string]$Directory, [string]$Key, [scriptblock]$PostBody, [switch]$KeepFiles)
    $res = @{ Runs = (New-Object System.Collections.Generic.List[string]); Found = 0; Notes = (New-Object System.Collections.Generic.List[string]) }
    $files = @()
    try {
        $files = @(Get-ChildItem -LiteralPath $Directory -Filter 'Awawa-Diag-*.jsonl' -File -Force -ErrorAction Stop |
            Where-Object { $_.Name -cmatch '\AAwawa-Diag-[0-9a-f]{32}\.jsonl\z' } |
            Sort-Object LastWriteTime -Descending)
    } catch { return $res }
    $res.Found = $files.Count
    $netDown = $false
    foreach ($f in $files) {
        if (($f.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) { $res.Notes.Add($f.Name + ': omitido (punto de reanalisis)'); continue }
        if ($f.Length -gt 65536) { $res.Notes.Add($f.Name + ': omitido (pesa mas de 65536 bytes)'); continue }
        $bytes = Read-DiagFileExclusive -Path $f.FullName
        if ($null -eq $bytes) { $res.Notes.Add($f.Name + ': omitido (no se pudo abrir en exclusiva: escritor vivo o sin acceso)'); continue }
        $t = Read-DiagTrail -Bytes $bytes -FileName $f.Name -Key $Key
        if (-not $t.Valid) { $res.Notes.Add($f.Name + ': no se sube (' + $t.Reason + ')'); continue }
        if ($t.Action -ne 'upload') { $res.Notes.Add($f.Name + ': no se sube (' + $t.Reason + ')'); continue }
        if ($netDown) { $res.Notes.Add($f.Name + ': pendiente (sin conexion con el colector)'); continue }
        $allOk = $true
        foreach ($body in $t.Requests) {
            $status = [int](& $PostBody $body)
            if ($status -ne 204) {
                $allOk = $false
                if ($status -eq 0) { $netDown = $true }
                $res.Notes.Add($f.Name + ': subida no confirmada (estado ' + $status + '); se conserva')
                break
            }
        }
        if (-not $allOk) { continue }
        if ($KeepFiles) {
            $res.Runs.Add($t.Run)
            $res.Notes.Add($f.Name + ': se subiria (' + $t.UploadSeq.Count + ' eventos); sin envio, se conserva')
            continue
        }
        try {
            Remove-Item -LiteralPath $f.FullName -Force -ErrorAction Stop
            $res.Runs.Add($t.Run)
            $res.Notes.Add($f.Name + ': subido y borrado (' + $t.UploadSeq.Count + ' eventos)')
        } catch {
            $res.Runs.Add($t.Run)
            $res.Notes.Add($f.Name + ': subido, pero no se pudo borrar')
        }
    }
    return $res
}

# --------------------------------------------------------------------------------------
# Envio (HTTPS). La respuesta se descarta. Devuelve el estado HTTP, o 0 si no hubo respuesta.
# --------------------------------------------------------------------------------------
function Set-DiagTls {
    try {
        [System.Net.ServicePointManager]::SecurityProtocol = [System.Net.SecurityProtocolType]'Tls12, Tls13'
        return 'TLS 1.2 o superior exigido (Tls12 y Tls13).'
    } catch { }
    try {
        [System.Net.ServicePointManager]::SecurityProtocol = [System.Net.SecurityProtocolType]'Tls12'
        return 'TLS 1.2 exigido.'
    } catch { }
    return 'AVISO: no se pudo fijar TLS 1.2 de forma explicita; se continua con el valor del sistema.'
}

function Send-DiagBody {
    param([string]$Endpoint, [string]$Body, [int]$TimeoutSec = 10)
    try {
        $bytes = $script:Utf8NoBom.GetBytes($Body)
        $resp = Invoke-WebRequest -Uri $Endpoint -Method Post -Body $bytes -ContentType 'application/json' `
            -UseBasicParsing -MaximumRedirection 0 -TimeoutSec $TimeoutSec -UserAgent 'Awawa-Diagnostico' -ErrorAction Stop
        return [int]$resp.StatusCode
    } catch {
        try { if ($null -ne $_.Exception.Response) { return [int]$_.Exception.Response.StatusCode } } catch { }
        return 0
    }
}

# --------------------------------------------------------------------------------------
# Sondas. Cada una devuelve datos crudos, o $null si no estan disponibles.
# --------------------------------------------------------------------------------------
function Get-DiagSystem32 {
    if ($env:PROCESSOR_ARCHITEW6432) { return (Join-Path $env:SystemRoot 'Sysnative') }
    return (Join-Path $env:SystemRoot 'System32')
}

function Get-DiagMissingDlls {
    $dir = Get-DiagSystem32
    $missing = New-Object System.Collections.Generic.List[string]
    foreach ($dll in $script:DelayLoadDlls) {
        if (-not (Test-Path -LiteralPath (Join-Path $dir $dll) -PathType Leaf)) { $missing.Add($dll) }
    }
    return , $missing.ToArray()
}

function Test-DiagElevated {
    try {
        $id = [System.Security.Principal.WindowsIdentity]::GetCurrent()
        return ([System.Security.Principal.WindowsPrincipal]$id).IsInRole([System.Security.Principal.WindowsBuiltInRole]::Administrator)
    } catch { return $false }
}

function Get-DiagOsInfo {
    $cv = $null
    try { $cv = Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' -ErrorAction Stop } catch { }
    $major = 0; $minor = 0; $build = 0
    if ($null -ne $cv -and $cv.PSObject.Properties['CurrentMajorVersionNumber']) {
        $major = [long]$cv.CurrentMajorVersionNumber
        $minor = [long]$cv.CurrentMinorVersionNumber
    } else {
        $v = [System.Environment]::OSVersion.Version
        $major = [long]$v.Major; $minor = [long]$v.Minor
    }
    if ($null -ne $cv -and $cv.PSObject.Properties['CurrentBuildNumber']) { $build = [long]$cv.CurrentBuildNumber }
    else { $build = [long][System.Environment]::OSVersion.Version.Build }
    $edition = ''; $install = ''
    if ($null -ne $cv) {
        if ($cv.PSObject.Properties['EditionID']) { $edition = [string]$cv.EditionID }
        if ($cv.PSObject.Properties['InstallationType']) { $install = [string]$cv.InstallationType }
    }
    $ptype = 'workstation'
    try {
        $po = (Get-ItemProperty -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Control\ProductOptions' -ErrorAction Stop).ProductType
        if ($po -eq 'ServerNT') { $ptype = 'server' } elseif ($po -eq 'LanmanNT') { $ptype = 'domain_controller' }
    } catch { }
    $archRaw = $env:PROCESSOR_ARCHITEW6432
    if (-not $archRaw) { $archRaw = $env:PROCESSOR_ARCHITECTURE }
    $arch = 'x64'
    if ($archRaw -eq 'ARM64') { $arch = 'arm64' } elseif ($archRaw -eq 'x86') { $arch = 'x86' }
    $utc = (Get-Date).ToUniversalTime().ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", [System.Globalization.CultureInfo]::InvariantCulture)
    return @{
        Major = $major; Minor = $minor; Build = $build; ProductType = $ptype
        InstallationType = $install; Edition = $edition; Arch = $arch
        Elevated = (Test-DiagElevated); Rdp = ([string]$env:SESSIONNAME -like 'RDP-*')
        Utc = $utc; MissingDlls = (Get-DiagMissingDlls)
    }
}

# Solo el ZoneId de la marca de descarga (Zone.Identifier). Nada mas de ese flujo se conserva.
function Get-DiagZoneId {
    param([string]$Path)
    try { $lines = Get-Content -LiteralPath $Path -Stream 'Zone.Identifier' -ErrorAction Stop } catch { return $null }
    foreach ($l in $lines) {
        $m = [regex]::Match([string]$l, '\A\s*ZoneId\s*=\s*([0-9]{1,9})\s*\z')
        if ($m.Success) { return [long]$m.Groups[1].Value }
    }
    return $null
}

function Get-DiagSignature {
    param([string]$Path)
    try {
        $sig = Get-AuthenticodeSignature -LiteralPath $Path -ErrorAction Stop
        $hash = (Get-FileHash -LiteralPath $Path -Algorithm SHA256 -ErrorAction Stop).Hash.ToLowerInvariant()
        return @{ Status = [string]$sig.Status; Sha256 = $hash; ZoneId = (Get-DiagZoneId -Path $Path) }
    } catch { return $null }
}

# Estado de Smart App Control (0 desactivado, 1 activo, 2 evaluacion). $null si no existe la clave.
function Get-DiagSacState {
    try {
        $v = (Get-ItemProperty -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Control\CI\Policy' -Name 'VerifiedAndReputablePolicyState' -ErrorAction Stop).VerifiedAndReputablePolicyState
        if ($null -eq $v) { return $null }
        return [long]$v
    } catch { return $null }
}

function Get-DiagVideo {
    try {
        $list = New-Object System.Collections.Generic.List[object]
        foreach ($c in @(Get-CimInstance -ClassName Win32_VideoController -ErrorAction Stop)) {
            if ($list.Count -ge 8) { break }
            $list.Add(@{ Desc = [string]$c.Name; Driver = [string]$c.DriverVersion })
        }
        return , $list.ToArray()
    } catch { return $null }
}

function ConvertTo-DiagU32 {
    param($V)
    if ($V -is [int] -and $V -lt 0) { return ([long]$V + 4294967296) }
    try { $d = [decimal]$V } catch { return $null }
    if ($d -lt 0 -or $d -gt 4294967295 -or [Math]::Floor($d) -ne $d) { return $null }
    return [long]$d
}

# Codigos que la sonda event envia en "codes", por proveedor e ID de evento. Seleccion explicita:
# cada entrada es 'posicion:tipo' (posicion 0 = primera propiedad de la plantilla del evento) y
# el orden de la lista es el orden de "codes". Solo estado/NTSTATUS, codigo de error, nivel de
# firma o de politica y accion; nunca longitudes, PID, GUID, rutas ni texto. Tipos: 'int' =
# propiedad entera, 'dec' = numero decimal en una cadena, 'hex' = hexadecimal en una cadena (con
# o sin 0x). Una propiedad ausente o que no cumple su tipo se omite. Proveedor/ID que no esta en
# la tabla: sin codigos. Posiciones tomadas de la plantilla de cada evento en Windows 11
# (Get-WinEvent -ListProvider); en CodeIntegrity 3076 a 3081 y 3119 son iguales en todas las
# versiones de la plantilla.
#   Microsoft-Windows-CodeIntegrity 3076 a 3081, 3119: Status (6), Requested Signing Level (4), Validated Signing Level (5)
#   Microsoft-Windows-CodeIntegrity 3033, 3034: Status (6), RequestedPolicy (4), ValidatedPolicy (5)
#   Microsoft-Windows-CodeIntegrity 3063, 3064: Status (5), RequirementType (4)
#   Microsoft-Windows-CodeIntegrity 3118 (Smart App Control): DefenderStatusCode (4), DefenderCatDbFailure (6)
#   Microsoft-Windows-Windows Defender 1116 a 1119: Action ID (29, decimal), Error Code (32, hexadecimal)
#   Application Error 1000: ExceptionCode (6, hexadecimal); se resuelve en ConvertTo-DiagEventRecord junto con modulo y desplazamiento.
#   AppLocker (8002 a 8007 y demas), Application Hang, Windows Error Reporting y los demas: sin codigos.
$script:DiagEventCodes = @{
    'Microsoft-Windows-CodeIntegrity|3033' = @('6:int', '4:int', '5:int')
    'Microsoft-Windows-CodeIntegrity|3034' = @('6:int', '4:int', '5:int')
    'Microsoft-Windows-CodeIntegrity|3063' = @('5:int', '4:int')
    'Microsoft-Windows-CodeIntegrity|3064' = @('5:int', '4:int')
    'Microsoft-Windows-CodeIntegrity|3118' = @('4:int', '6:int')
}
foreach ($diagId in 3076, 3077, 3078, 3079, 3080, 3081, 3119) {
    $script:DiagEventCodes['Microsoft-Windows-CodeIntegrity|' + $diagId] = @('6:int', '4:int', '5:int')
}
foreach ($diagId in 1116, 1117, 1118, 1119) {
    $script:DiagEventCodes['Microsoft-Windows-Windows Defender|' + $diagId] = @('29:dec', '32:hex')
}

# Un codigo de una propiedad del evento segun su entrada de la tabla, o $null si no aplica.
function Get-DiagEventCode {
    param($Props, [string]$Spec)
    $parts = $Spec.Split(':')
    $i = [int]$parts[0]
    if ($i -ge $Props.Count) { return $null }
    $v = $Props[$i].Value
    switch ($parts[1]) {
        'int' { if (Test-DiagInteger $v) { return (ConvertTo-DiagU32 $v) } }
        'dec' { if ($v -is [string] -and $v -match '\A[0-9]{1,10}\z') { return (ConvertTo-DiagU32 ([decimal]$v)) } }
        'hex' { if ($v -is [string] -and $v -match '\A(0[xX])?([0-9a-fA-F]{1,8})\z') { return [Convert]::ToInt64($Matches[2], 16) } }
    }
    return $null
}

# Un evento de Windows -> registro estructurado, o $null si no menciona el ejecutable.
function ConvertTo-DiagEventRecord {
    param($Ev, [string]$ExeName, $Now)
    $props = @($Ev.Properties)
    $mentions = $false
    foreach ($p in $props) {
        if ($p.Value -is [string] -and $p.Value.IndexOf($ExeName, [System.StringComparison]::OrdinalIgnoreCase) -ge 0) { $mentions = $true; break }
    }
    if (-not $mentions) { return $null }
    $module = ''; $offset = 0; $codes = New-Object System.Collections.Generic.List[long]
    if ($Ev.ProviderName -eq 'Application Error' -and $Ev.Id -eq 1000 -and $props.Count -ge 8) {
        if ($props[3].Value -is [string]) { $module = [string]$props[3].Value }
        $hex = [string]$props[6].Value
        if ($hex -match '\A[0-9a-fA-F]{1,8}\z') { $codes.Add([Convert]::ToInt64($hex, 16)) }
        $off = [string]$props[7].Value
        if ($off -match '\A[0-9a-fA-F]{1,13}\z') { $offset = [Convert]::ToInt64($off, 16) }
    } else {
        $specs = $script:DiagEventCodes[([string]$Ev.ProviderName + '|' + [string]$Ev.Id)]
        foreach ($spec in @($specs)) {
            if (-not $spec -or $codes.Count -ge 4) { continue }
            $c = Get-DiagEventCode -Props $props -Spec $spec
            if ($null -ne $c) { $codes.Add($c) }
        }
    }
    $level = 0
    if ($null -ne $Ev.Level) { $level = [long]$Ev.Level }
    $age = [Math]::Max(0, [long][Math]::Floor(($Now - $Ev.TimeCreated).TotalMinutes))
    return @{ Time = $Ev.TimeCreated; Provider = [string]$Ev.ProviderName; EventId = [long]$Ev.Id; Level = $level
              AgeMin = $age; Codes = $codes.ToArray(); Module = $module; Offset = $offset }
}

# Eventos de las ultimas 24 h que mencionan el ejecutable. SOLO campos estructurados: nunca el
# mensaje renderizado ni propiedades de texto libre (rutas, usuarios). El nombre del ejecutable
# se busca en las propiedades de cada evento, localmente; esas propiedades no se envian.
function Get-DiagWindowsEvents {
    param([string]$ExeName, [int]$MaxEvents = 20, [int]$Hours = 24)
    if (-not $ExeName) { return @() }
    $now = Get-Date
    $since = $now.AddHours(-$Hours)
    $sources = @(
        @{ Log = 'Microsoft-Windows-AppLocker/EXE and DLL'; Providers = $null },
        @{ Log = 'Microsoft-Windows-AppLocker/MSI and Script'; Providers = $null },
        @{ Log = 'Microsoft-Windows-CodeIntegrity/Operational'; Providers = $null },
        @{ Log = 'Microsoft-Windows-Windows Defender/Operational'; Providers = $null },
        @{ Log = 'Application'; Providers = @('Application Error', 'Application Hang', 'Windows Error Reporting') }
    )
    $found = New-Object System.Collections.Generic.List[object]
    foreach ($s in $sources) {
        $filter = @{ LogName = $s.Log; StartTime = $since }
        if ($s.Providers) { $filter['ProviderName'] = $s.Providers }
        try { $evs = @(Get-WinEvent -FilterHashtable $filter -MaxEvents 500 -ErrorAction Stop) } catch { continue }
        foreach ($ev in $evs) {
            try {
                $rec = ConvertTo-DiagEventRecord -Ev $ev -ExeName $ExeName -Now $now
                if ($null -ne $rec) { $found.Add($rec) }
            } catch { continue }
        }
    }
    return @($found | Sort-Object { $_.Time } -Descending | Select-Object -First $MaxEvents)
}

function Get-DiagWin32Code {
    param($Exception)
    $e = $Exception
    while ($null -ne $e) {
        if ($e -is [System.ComponentModel.Win32Exception]) { return [long]$e.NativeErrorCode }
        $e = $e.InnerException
    }
    return 0
}

# Lanza el Setup con --dry-run --uninstall (no abre la interfaz ni modifica nada) con espera
# acotada. Solo elevado: el Setup pide elevacion y sin ella el error 740 se confundiria con un
# bloqueo (observacion 9).
function Invoke-DiagLaunch {
    param([string]$Path, [bool]$Elevated, [int]$TimeoutMs = 15000)
    if (-not $Elevated) { return @{ Attempted = $false; ExitCode = 0; Win32Error = 0 } }
    $p = $null
    try {
        # Process.Start (y no Start-Process) para conservar el codigo de error de Windows si falla.
        $psi = New-Object System.Diagnostics.ProcessStartInfo
        $psi.FileName = $Path
        $psi.Arguments = '--dry-run --uninstall'
        $psi.UseShellExecute = $false
        $psi.CreateNoWindow = $true
        $p = [System.Diagnostics.Process]::Start($psi)
        if (-not $p.WaitForExit($TimeoutMs)) {
            try { $p.Kill() } catch { }
            return @{ Attempted = $true; ExitCode = 0; Win32Error = 258 }
        }
        return @{ Attempted = $true; ExitCode = ([long]$p.ExitCode -band 4294967295); Win32Error = 0 }
    } catch {
        return @{ Attempted = $true; ExitCode = 0; Win32Error = (Get-DiagWin32Code $_.Exception) }
    } finally {
        if ($null -ne $p) { $p.Dispose() }
    }
}

# --------------------------------------------------------------------------------------
# Presentacion
# --------------------------------------------------------------------------------------
function Format-DiagZone {
    param($ZoneId)
    if ($null -eq $ZoneId) { return 'sin marca de descarga' }
    $names = @{ 0 = 'Equipo local'; 1 = 'Intranet'; 2 = 'Sitio de confianza'; 3 = 'Internet'; 4 = 'Sitio restringido' }
    $label = 'desconocida'
    if ($names.ContainsKey([int]$ZoneId)) { $label = $names[[int]$ZoneId] }
    return ('ZoneId=' + $ZoneId + ' (' + $label + ')')
}

function Format-DiagSac {
    param($State)
    if ($null -eq $State) { return 'no disponible (clave inexistente: Windows sin Smart App Control o sin permiso de lectura)' }
    $label = 'valor desconocido'
    if ($State -eq 0) { $label = 'desactivado' } elseif ($State -eq 1) { $label = 'ACTIVO' } elseif ($State -eq 2) { $label = 'evaluacion' }
    return ([string]$State + ' (' + $label + ')')
}

function Save-DiagBodies {
    param([string]$Path, $Bodies)
    $text = (@($Bodies) -join "`n") + "`n"
    [System.IO.File]::WriteAllText($Path, $text, $script:Utf8NoBom)
}

# --------------------------------------------------------------------------------------
# Recoleccion completa
# --------------------------------------------------------------------------------------
function Invoke-DiagMain {
    param([string]$ExePath)
    $ErrorActionPreference = 'Stop'
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    $cfg = Get-DiagConfig
    $active = ($cfg.Endpoint -ne '' -and $cfg.Key -ne '')
    $run = [guid]::NewGuid().ToString('N')
    $code = $run.Substring(0, 8)
    $baseDir = $PSScriptRoot
    if (-not $baseDir) { $baseDir = (Get-Location).Path }

    Write-Host ''
    Write-Host 'Diagnostico de Awawa' -ForegroundColor Cyan
    Write-Host 'Reune datos tecnicos (version de Windows, firma y hash del ejecutable, adaptadores de video, DLL ausentes,'
    Write-Host 'eventos de Windows sobre el ejecutable). No envia usuario, nombre de equipo, IP, SID ni contenido de archivos.'
    if ($active) { Write-Host ('Destino: ' + $cfg.Endpoint) } else { Write-Host 'Envio DESACTIVADO en esta copia: nada sale del equipo.' -ForegroundColor Yellow }

    # Ejecutable a diagnosticar.
    $exe = $null
    $exeName = ''
    if ($ExePath) {
        $exeName = Split-Path -Leaf $ExePath
        if (Test-Path -LiteralPath $ExePath -PathType Leaf) { $exe = (Resolve-Path -LiteralPath $ExePath).ProviderPath }
    } else {
        $cand = @(Get-ChildItem -LiteralPath $baseDir -Filter 'Awawa-Setup-*.exe' -File -ErrorAction SilentlyContinue | Sort-Object LastWriteTime -Descending)
        if ($cand.Count -gt 0) { $exe = $cand[0].FullName; $exeName = $cand[0].Name }
    }
    $summary = New-Object System.Collections.Generic.List[string]
    if ($exe) { $exeSize = (Get-Item -LiteralPath $exe).Length }
    else {
        $summary.Add('Ejecutable: NO ENCONTRADO (' + $(if ($exeName) { $exeName } else { 'Awawa-Setup-*.exe junto a este script' }) + '). Si el antivirus lo elimino, revise el historial de proteccion.')
    }

    $events = New-Object System.Collections.Generic.List[object]
    $seq = 0

    # os
    $os = Get-DiagOsInfo
    $events.Add((New-DiagEvent -Seq ($seq++) -TMs ([long]$sw.ElapsedMilliseconds) -Kind 'probe' -Name 'os' -Data (New-DiagOsData $os)))
    $summary.Add(('Windows {0}.{1} compilacion {2} ({3}, {4}) {5}; elevado: {6}; escritorio remoto: {7}' -f $os.Major, $os.Minor, $os.Build,
        $os.InstallationType, $os.Edition, $os.Arch, $(if ($os.Elevated) { 'si' } else { 'no' }), $(if ($os.Rdp) { 'si' } else { 'no' })))
    if ($os.MissingDlls.Count -gt 0) { $summary.Add('DLL diferidas AUSENTES en System32: ' + ($os.MissingDlls -join ', ')) }
    else { $summary.Add('DLL diferidas en System32: las ' + $script:DelayLoadDlls.Count + ' presentes') }

    # signature
    if ($exe) {
        $sig = Get-DiagSignature -Path $exe
        if ($null -ne $sig) {
            $events.Add((New-DiagEvent -Seq ($seq++) -TMs ([long]$sw.ElapsedMilliseconds) -Kind 'probe' -Name 'signature' -Data (New-DiagSignatureData -Status $sig.Status -Sha256 $sig.Sha256 -ZoneId $sig.ZoneId)))
            $summary.Add(('Ejecutable {0}: {1:N0} bytes; firma Authenticode: {2}; {3}; SHA-256 {4}' -f $exeName, $exeSize, $sig.Status, (Format-DiagZone $sig.ZoneId), $sig.Sha256))
        } else { $summary.Add('Firma y hash del ejecutable: no se pudieron leer (acceso denegado o archivo bloqueado)') }
    }

    # sac_state
    $sac = Get-DiagSacState
    if ($null -ne $sac) { $events.Add((New-DiagEvent -Seq ($seq++) -TMs ([long]$sw.ElapsedMilliseconds) -Kind 'probe' -Name 'sac_state' -Data (New-DiagSacData -State $sac))) }
    $summary.Add('Smart App Control: ' + (Format-DiagSac $sac))

    # video
    $video = Get-DiagVideo
    if ($null -ne $video) {
        $events.Add((New-DiagEvent -Seq ($seq++) -TMs ([long]$sw.ElapsedMilliseconds) -Kind 'probe' -Name 'video' -Data (New-DiagVideoData -Controllers $video)))
        if ($video.Count -eq 0) { $summary.Add('Controladores de video: ninguno reportado') }
        foreach ($v in $video) { $summary.Add('Video: ' + (Protect-DiagText -Text $v.Desc -Limit 128) + ' (controlador ' + (Protect-DiagText -Text $v.Driver -Limit 32) + ')') }
    } else { $summary.Add('Controladores de video: no se pudieron consultar') }

    # event
    $wevents = @(Get-DiagWindowsEvents -ExeName $exeName)
    foreach ($w in $wevents) {
        $events.Add((New-DiagEvent -Seq ($seq++) -TMs ([long]$sw.ElapsedMilliseconds) -Kind 'probe' -Name 'event' -Data (New-DiagEventData -Provider $w.Provider -EventId $w.EventId -Level $w.Level -AgeMin $w.AgeMin -Codes $w.Codes -Module $w.Module -Offset $w.Offset)))
        $line = ('Evento: {0} id {1} nivel {2}, hace {3} min' -f (Protect-DiagText -Text $w.Provider -Limit 64), $w.EventId, $w.Level, $w.AgeMin)
        if ($w.Codes.Count -gt 0) { $line += ', codigos ' + (($w.Codes | ForEach-Object { '0x{0:X8}' -f [uint32]$_ }) -join ' ') }
        if ($w.Module) { $line += ', modulo ' + (Protect-DiagText -Text $w.Module -Limit 64 -FileName) + ' +0x' + ('{0:X}' -f [long]$w.Offset) }
        $summary.Add($line)
    }
    if ($exeName -and $wevents.Count -eq 0) { $summary.Add('Eventos de Windows (24 h) que mencionan ' + $exeName + ': ninguno (AppLocker, integridad de codigo, Defender, errores de aplicacion)') }

    # launch (solo el Setup)
    if ($exe -and $exeName -match '\AAwawa-Setup(-.*)?\.exe\z') {
        $l = Invoke-DiagLaunch -Path $exe -Elevated $os.Elevated
        $events.Add((New-DiagEvent -Seq ($seq++) -TMs ([long]$sw.ElapsedMilliseconds) -Kind 'probe' -Name 'launch' -Data (New-DiagLaunchData -Attempted $l.Attempted -ExitCode $l.ExitCode -Win32Error $l.Win32Error)))
        if (-not $l.Attempted) { $summary.Add('Lanzamiento de prueba: NO se intento (ejecute este script desde una consola elevada para probar el arranque del Setup)') }
        elseif ($l.Win32Error -ne 0) { $summary.Add('Lanzamiento de prueba: el sistema no pudo crear el proceso (error de Windows ' + $l.Win32Error + ')') }
        else { $summary.Add(('Lanzamiento de prueba (--dry-run --uninstall): codigo de salida {0} (0x{1:X8})' -f $l.ExitCode, [uint32]$l.ExitCode) + $(if ($l.ExitCode -eq 3221225781) { ' = DLL no encontrada' } else { '' })) }
    }

    # Mecanismo de envio.
    $bodiesToKeep = New-Object System.Collections.Generic.List[string]
    $tlsNote = ''
    $netStatus = New-Object System.Collections.Generic.List[int]
    if ($active) { $tlsNote = Set-DiagTls }
    $postBody = {
        param($b)
        $bodiesToKeep.Add($b)
        if (-not $active) { return 204 }
        $st = Send-DiagBody -Endpoint $cfg.Endpoint -Body $b
        $netStatus.Add($st)
        return $st
    }.GetNewClosure()

    # pendientes (rastros de awawa-diag de esta cuenta)
    $pending = Invoke-DiagPendingUpload -Directory ([System.IO.Path]::GetTempPath()) -Key $(if ($active) { $cfg.Key } else { 'EXAMPLE-KEY-NOT-REAL-0000' }) -PostBody $postBody -KeepFiles:(-not $active)
    $runs = @($pending.Runs | Select-Object -First 8)
    if ($runs.Count -gt 0) {
        $events.Add((New-DiagEvent -Seq ($seq++) -TMs ([long]$sw.ElapsedMilliseconds) -Kind 'probe' -Name 'pending_runs' -Data (New-DiagPendingRunsData -Runs $runs)))
    }
    $summary.Add('Rastros pendientes de awawa-diag en la carpeta temporal: ' + $pending.Found + '; subidos: ' + $pending.Runs.Count)
    foreach ($n in $pending.Notes) { $summary.Add('  ' + $n) }
    foreach ($r in $runs) { $summary.Add('  corrida subida: ' + $r.Substring(0, 8)) }

    # Envio propio.
    $batches = New-DiagBatches -Key $(if ($active) { $cfg.Key } else { 'EXAMPLE-KEY-NOT-REAL-0000' }) -Run $run -Product 'script' -Version $script:DiagVersion -Events $events
    $ownOk = $true
    foreach ($b in $batches.Bodies) {
        $st = [int](& $postBody $b)
        if ($st -ne 204) { $ownOk = $false }
    }

    Write-Host ''
    Write-Host 'Resumen' -ForegroundColor Cyan
    foreach ($line in $summary) { Write-Host ('  ' + $line) }
    Write-Host ''
    if ($active) {
        Write-Host $tlsNote
        if ($ownOk) { Write-Host 'Envio: confirmado por el colector.' -ForegroundColor Green }
        else { Write-Host 'Envio: NO se pudo confirmar (sin red, proxy o colector no disponible).' -ForegroundColor Yellow }
    } else {
        Write-Host 'Envio: desactivado (esta copia no trae endpoint); no se envio nada.' -ForegroundColor Yellow
    }
    if (-not $active -or -not $ownOk) {
        $outPath = Join-Path $baseDir ('Awawa-Diagnostico-' + $code + '.jsonl')
        try { Save-DiagBodies -Path $outPath -Bodies $bodiesToKeep } catch {
            $outPath = Join-Path ([System.IO.Path]::GetTempPath()) ('Awawa-Diagnostico-' + $code + '.jsonl')
            Save-DiagBodies -Path $outPath -Bodies $bodiesToKeep
        }
        Write-Host ('Lo que se habria enviado quedo en: ' + $outPath)
        Write-Host 'Puede entregar ese archivo a quien da soporte (contiene solo los datos tecnicos del resumen).'
    }
    Write-Host ''
    Write-Host ('CODIGO DE DIAGNOSTICO: ' + $code) -ForegroundColor Green
    Write-Host 'Dicte este codigo a quien da soporte.'
    return 0
}

if ($LoadOnly) { return }

$diagExit = 1
try {
    $diagExit = Invoke-DiagMain -ExePath $ExePath
} catch {
    Write-Host ''
    Write-Host ('El diagnostico se interrumpio: ' + (Protect-DiagText -Text $_.Exception.Message -Limit 300)) -ForegroundColor Red
    Write-Host 'Use el respaldo manual de docs\diagnostico.md.'
}
exit $diagExit
