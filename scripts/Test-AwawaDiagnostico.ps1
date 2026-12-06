# Prueba del recolector de diagnostico (plan, seccion 8). Windows PowerShell 5.1, ASCII.
# No usa la red ni envia nada. Sale con codigo distinto de 0 si algo falla.
#
#   powershell.exe -NoProfile -ExecutionPolicy Bypass -File scripts\Test-AwawaDiagnostico.ps1
#
# Cubre: escritor JSON canonico contra las muestras del contrato, vectores de depuracion y de
# truncado, decision y peticiones de cada rastro, lista de DLL, analizador de endpoint.txt,
# inyeccion del endpoint en la copia, subida de pendientes (con un envio simulado), sondas en vivo
# y una corrida completa con el envio desactivado.

[CmdletBinding()]
param()

$ErrorActionPreference = 'Stop'
$here = $PSScriptRoot
$repo = (Resolve-Path (Join-Path $here '..')).Path
$contract = Join-Path $repo 'diag-collector\contract'
$samples = Join-Path $contract 'samples'
$collector = Join-Path $here 'Awawa-Diagnostico.ps1'
$endpointLib = Join-Path $here 'Awawa-DiagEndpoint.ps1'
$packageScript = Join-Path $here 'package.ps1'
$testKey = 'EXAMPLE-KEY-NOT-REAL-0000'

. $collector -LoadOnly
. $endpointLib

$script:Total = 0
$script:Skipped = 0
$script:Failures = New-Object System.Collections.Generic.List[string]

function Assert-That {
    param([bool]$Condition, [string]$Name, [string]$Detail = '')
    $script:Total++
    if (-not $Condition) {
        $script:Failures.Add($Name + $(if ($Detail) { ' -> ' + $Detail } else { '' }))
        Write-Host ('  FALLA: ' + $Name + $(if ($Detail) { ' -> ' + $Detail } else { '' })) -ForegroundColor Red
    }
}

function Assert-Same {
    param($Actual, $Expected, [string]$Name)
    $a = if ($Actual -is [array]) { ($Actual -join ',') } else { [string]$Actual }
    $e = if ($Expected -is [array]) { ($Expected -join ',') } else { [string]$Expected }
    $ok = ($a -ceq $e)
    $detail = ''
    if (-not $ok) {
        $cut = { param($s) if ($s.Length -gt 200) { $s.Substring(0, 200) + '...' } else { $s } }
        $detail = 'obtenido [' + (& $cut $a) + '] esperado [' + (& $cut $e) + ']'
    }
    Assert-That -Condition $ok -Name $Name -Detail $detail
}

function Skip-Check {
    param([string]$Name, [string]$Why)
    $script:Skipped++
    Write-Host ('  OMITIDA: ' + $Name + ' (' + $Why + ')') -ForegroundColor Yellow
}

function Read-Utf8 {
    param([string]$Path)
    return [System.IO.File]::ReadAllText($Path, (New-Object System.Text.UTF8Encoding($false)))
}

function Read-JsonFile {
    param([string]$Path)
    $obj = ConvertFrom-Json -InputObject (Read-Utf8 $Path)
    return , $obj
}

function Test-AsciiFile {
    param([string]$Path)
    foreach ($b in [System.IO.File]::ReadAllBytes($Path)) {
        if (-not ($b -eq 9 -or $b -eq 10 -or $b -eq 13 -or ($b -ge 32 -and $b -le 126))) { return $false }
    }
    return $true
}

$savedScrubEnv = $script:ScrubEnv
$script:ScrubEnv = @{ User = 'alice'; Host = 'DESKTOP-EXAMPLE' }
$work = Join-Path ([System.IO.Path]::GetTempPath()) ('awawa-diag-test-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $work | Out-Null

try {
    # ---------------------------------------------------------------- 1. Estatica
    Write-Host '1. Archivos: ASCII, sintaxis y comandos prohibidos'
    $forbidden = @('Add-Type', 'Invoke-Expression', 'iex', 'Start-BitsTransfer', 'Invoke-RestMethod', 'Import-Module', 'Set-ExecutionPolicy')
    foreach ($f in @($collector, $endpointLib, $MyInvocation.MyCommand.Path, $packageScript)) {
        $leaf = Split-Path -Leaf $f
        Assert-That (Test-AsciiFile $f) ($leaf + ' es ASCII puro')
        $tokens = $null; $errs = $null
        $ast = [System.Management.Automation.Language.Parser]::ParseFile($f, [ref]$tokens, [ref]$errs)
        Assert-That ($errs.Count -eq 0) ($leaf + ' analiza sin errores de sintaxis') (($errs | ForEach-Object { $_.Message }) -join '; ')
        if ($f -eq $collector) {
            $cmds = @($ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] }, $true) |
                ForEach-Object { $_.GetCommandName() } | Where-Object { $_ })
            foreach ($bad in $forbidden) {
                Assert-That (-not ($cmds -contains $bad)) ('el recolector no invoca ' + $bad)
            }
            $web = @($cmds | Where-Object { $_ -eq 'Invoke-WebRequest' })
            Assert-That ($web.Count -eq 1) 'el recolector usa Invoke-WebRequest en un solo lugar' ([string]$web.Count)
        }
    }

    # ---------------------------------------------------------------- 2. DLL
    Write-Host '2. Lista de DLL diferidas'
    $dllFile = @((Read-Utf8 (Join-Path $contract 'delay-load-dlls.txt')).Split([char]10) | Where-Object { $_ -ne '' })
    Assert-That ($dllFile.Count -eq 17) 'delay-load-dlls.txt trae 17 nombres' ([string]$dllFile.Count)
    Assert-Same $script:DelayLoadDlls $dllFile 'la lista embebida es igual a delay-load-dlls.txt (mismo orden)'

    # ---------------------------------------------------------------- 3. Depuracion
    Write-Host '3. Vectores de depuracion'
    $vectors = Read-JsonFile (Join-Path $contract 'scrub-vectors.json')
    Assert-That ($vectors.Count -ge 100) 'se cargaron los vectores' ([string]$vectors.Count)
    foreach ($v in $vectors) {
        $isName = ($v.PSObject.Properties['field'] -and $v.field -eq 'filename')
        if ($v.scope -eq 'client') {
            $got = Protect-DiagText -Text $v.input -FileName:$isName -EnvUser ([string]$v.env_user) -EnvHost ([string]$v.env_host)
            Assert-Same $got $v.expected ('vector client ' + $v.name)
        } else {
            $got = Protect-DiagText -Text $v.input -FileName:$isName -CommonOnly
            Assert-Same $got $v.expected ('vector all ' + $v.name)
            $got = Protect-DiagText -Text $v.input -FileName:$isName -EnvUser 'alice' -EnvHost 'DESKTOP-EXAMPLE'
            Assert-Same $got $v.expected ('vector all con cliente ' + $v.name)
            $again = Protect-DiagText -Text $v.expected -CommonOnly
            Assert-Same $again $v.expected ('vector all es punto fijo ' + $v.name)
        }
    }
    $trunc = Read-JsonFile (Join-Path $contract 'truncate-vectors.json')
    foreach ($t in $trunc) {
        Assert-Same (Limit-DiagText -Text $t.input -Limit ([int]$t.limit)) $t.expected ('truncado ' + $t.name)
    }

    # ---------------------------------------------------------------- 4. Peticiones
    Write-Host '4. Escritor canonico y validacion de eventos contra las muestras'
    $index = Read-JsonFile (Join-Path $samples 'index.json')
    foreach ($r in $index.requests) {
        $path = Join-Path $samples ($r.file -replace '/', '\')
        $name = $r.file
        $text = Read-Utf8 $path
        $parsed = ConvertFrom-DiagJsonText -Text $text
        if ($r.accept -ne $true) { continue }
        Assert-That $parsed.Ok ('lectura de ' + $name)
        if (-not $parsed.Ok) { continue }
        $root = $parsed.Value
        if ($r.file -like 'requests/valid/*') {
            Assert-Same (ConvertTo-DiagJson $root) $text ('el escritor reproduce byte a byte ' + $name)
            Assert-That ($script:Utf8NoBom.GetByteCount($text) -eq [int]$r.bytes) ('tamano en bytes de ' + $name)
        }
        $dropped = @($r.dropped_index)
        for ($i = 0; $i -lt $root['events'].Count; $i++) {
            $ok = Test-DiagEvent $root['events'][$i]
            $expectOk = -not ($dropped -contains $i)
            Assert-That ($ok -eq $expectOk) ('validacion del evento ' + $i + ' de ' + $name) ('obtenido ' + $ok)
        }
    }

    Write-Host '4b. Las sondas del script producen las muestras canonicas'
    function Get-SampleEvent {
        param([string]$File)
        $text = Read-Utf8 (Join-Path $samples ('requests\valid\' + $File))
        $root = (ConvertFrom-DiagJsonText -Text $text).Value
        return @{ Text = $text; Root = $root; Event = $root['events'][0]; Data = $root['events'][0]['data'] }
    }
    $probeCases = @(
        @{ File = 'probe-os-script.json'; Name = 'os'; Build = {
                param($d)
                New-DiagOsData @{ Major = $d['os_major']; Minor = $d['os_minor']; Build = $d['os_build']; ProductType = $d['os_product_type']
                    InstallationType = $d['os_installation_type']; Edition = $d['os_edition']; Arch = $d['arch']; Elevated = $d['elevated']
                    Rdp = $d['rdp']; Utc = $d['utc']; MissingDlls = $d['missing_dlls'] } } },
        @{ File = 'probe-signature-script.json'; Name = 'signature'; Build = {
                param($d) New-DiagSignatureData -Status $d['status'] -Sha256 $d['sha256'] -ZoneId $d['zone_id'] } },
        @{ File = 'probe-sac-state-script.json'; Name = 'sac_state'; Build = { param($d) New-DiagSacData -State $d['state'] } },
        @{ File = 'probe-video-script.json'; Name = 'video'; Build = {
                param($d) New-DiagVideoData -Controllers @($d['controllers'] | ForEach-Object { @{ Desc = $_['desc']; Driver = $_['driver_version'] } }) } },
        @{ File = 'probe-event-script.json'; Name = 'event'; Build = {
                param($d) New-DiagEventData -Provider $d['provider'] -EventId $d['event_id'] -Level $d['level'] -AgeMin $d['age_min'] `
                    -Codes $d['codes'] -Module $d['module'] -Offset $d['offset'] } },
        @{ File = 'probe-launch-script.json'; Name = 'launch'; Build = {
                param($d) New-DiagLaunchData -Attempted $d['attempted'] -ExitCode $d['exit_code'] -Win32Error $d['win32_error'] } },
        @{ File = 'probe-launch-skipped-script.json'; Name = 'launch (no intentado)'; Build = {
                param($d) New-DiagLaunchData -Attempted $d['attempted'] -ExitCode $d['exit_code'] -Win32Error $d['win32_error'] } },
        @{ File = 'probe-pending-runs-script.json'; Name = 'pending_runs'; Build = { param($d) New-DiagPendingRunsData -Runs $d['runs'] } }
    )
    foreach ($c in $probeCases) {
        $s = Get-SampleEvent $c.File
        $data = & $c.Build $s.Data
        $ev = New-DiagEvent -Seq $s.Event['seq'] -TMs $s.Event['t_ms'] -Kind $s.Event['kind'] -Name $s.Event['name'] -Data $data
        $b = New-DiagBatches -Key $s.Root['key'] -Run $s.Root['run'] -Product $s.Root['product'] -Version $s.Root['version'] -Events @($ev)
        Assert-That ($b.Bodies.Count -eq 1) ('una peticion para ' + $c.Name)
        Assert-Same $b.Bodies[0] $s.Text ('la sonda ' + $c.Name + ' reproduce la muestra byte a byte')
        Assert-That (Test-DiagEvent $ev) ('el evento de la sonda ' + $c.Name + ' cumple el contrato')
    }

    # ---------------------------------------------------------------- 5. Rastros
    Write-Host '5. Rastros: decision y peticiones esperadas'
    foreach ($t in $index.trails) {
        $leaf = Split-Path -Leaf $t.file
        $bytes = [System.IO.File]::ReadAllBytes((Join-Path $samples ($t.file -replace '/', '\')))
        $r = Read-DiagTrail -Bytes $bytes -FileName $leaf -Key $testKey
        $label = $leaf.Substring($leaf.Length - 11, 5) + ' (' + $t.name + ')'
        Assert-That ($r.Valid -eq [bool]$t.trail_valid) ('rastro ' + $label + ': validez') $r.Reason
        Assert-Same $r.Action $t.action ('rastro ' + $label + ': decision')
        if ($t.trail_valid) {
            Assert-Same $r.Mode $t.mode ('rastro ' + $label + ': mode')
            Assert-That ($r.HasEnd -eq [bool]$t.has_end) ('rastro ' + $label + ': has_end')
            Assert-That ($r.HasFatalOrCrash -eq [bool]$t.has_fatal_or_crash) ('rastro ' + $label + ': has_fatal_or_crash')
            Assert-Same $r.LastStage $t.last_stage ('rastro ' + $label + ': ultima etapa')
            Assert-That ($r.EventCount -eq [int]$t.event_count) ('rastro ' + $label + ': cantidad de eventos')
        }
        Assert-Same @($r.UploadSeq) @($t.upload_seq) ('rastro ' + $label + ': seq subidos')
        $expected = @($t.requests)
        Assert-That ($r.Requests.Count -eq $expected.Count) ('rastro ' + $label + ': cantidad de peticiones') ([string]$r.Requests.Count)
        for ($i = 0; $i -lt [Math]::Min($expected.Count, $r.Requests.Count); $i++) {
            $exp = Read-Utf8 (Join-Path $samples ($expected[$i] -replace '/', '\'))
            Assert-Same $r.Requests[$i] $exp ('rastro ' + $label + ': peticion ' + ($i + 1) + ' byte a byte')
            Assert-That ($script:Utf8NoBom.GetByteCount($r.Requests[$i]) -le 16384) ('rastro ' + $label + ': peticion ' + ($i + 1) + ' cabe en 16384 bytes')
        }
    }

    # ---------------------------------------------------------------- 6. Pendientes
    Write-Host '6. Subida de pendientes (envio simulado)'
    $trailDir = Join-Path $samples 'trails'
    function New-PendingDir {
        param([string[]]$Suffixes)
        $d = Join-Path $work ('pend-' + [guid]::NewGuid().ToString('N').Substring(0, 8))
        New-Item -ItemType Directory -Path $d | Out-Null
        foreach ($s in $Suffixes) {
            Copy-Item -LiteralPath (Join-Path $trailDir ('Awawa-Diag-a1b2c3d4e5f60718293a4b5c6d7e' + $s + '.jsonl')) -Destination $d
        }
        return $d
    }
    $sent = New-Object System.Collections.Generic.List[string]
    $ok204 = { param($b) $sent.Add($b); return 204 }.GetNewClosure()

    # 0065 termino bien; 0066 y 0067 se suben; 0068 se descarta; 0071 es invalido.
    $d1 = New-PendingDir @('0065', '0066', '0067', '0068', '0071')
    $sent.Clear()
    $res = Invoke-DiagPendingUpload -Directory $d1 -Key $testKey -PostBody $ok204
    Assert-Same (@($res.Runs | Sort-Object) -join ',') 'a1b2c3d4e5f60718293a4b5c6d7e0066,a1b2c3d4e5f60718293a4b5c6d7e0067' 'se suben los rastros 0066 y 0067'
    Assert-That ($sent.Count -eq 2) 'una peticion por rastro subido' ([string]$sent.Count)
    $left = @(Get-ChildItem -LiteralPath $d1 -Name | Sort-Object)
    Assert-Same ($left -join ',') 'Awawa-Diag-a1b2c3d4e5f60718293a4b5c6d7e0065.jsonl,Awawa-Diag-a1b2c3d4e5f60718293a4b5c6d7e0068.jsonl,Awawa-Diag-a1b2c3d4e5f60718293a4b5c6d7e0071.jsonl' 'solo se borran los rastros subidos con 204'

    $d2 = New-PendingDir @('0066')
    $res = Invoke-DiagPendingUpload -Directory $d2 -Key $testKey -PostBody { param($b) return 400 }
    Assert-That ($res.Runs.Count -eq 0 -and @(Get-ChildItem -LiteralPath $d2).Count -eq 1) 'con estado 400 el rastro se conserva'

    $d3 = New-PendingDir @('0066', '0067')
    $calls = New-Object System.Collections.Generic.List[int]
    $noNet = { param($b) $calls.Add(1); return 0 }.GetNewClosure()
    $res = Invoke-DiagPendingUpload -Directory $d3 -Key $testKey -PostBody $noNet
    Assert-That ($calls.Count -eq 1 -and @(Get-ChildItem -LiteralPath $d3).Count -eq 2 -and $res.Runs.Count -eq 0) 'sin red: un solo intento y todo se conserva'

    $d4 = New-PendingDir @('0066')
    $sent.Clear()
    $res = Invoke-DiagPendingUpload -Directory $d4 -Key $testKey -PostBody $ok204 -KeepFiles
    Assert-That ($res.Runs.Count -eq 1 -and $sent.Count -eq 1 -and @(Get-ChildItem -LiteralPath $d4).Count -eq 1) 'sin envio real (KeepFiles) no se borra nada'

    # Rastro 0066 con tres peticiones (70 eventos): se borra solo tras la ultima 204.
    $d5 = New-PendingDir @('006f')
    $statuses = New-Object System.Collections.Generic.Queue[int]
    foreach ($s in @(204, 500)) { $statuses.Enqueue($s) }
    $seqStatus = { param($b) return $statuses.Dequeue() }.GetNewClosure()
    $res = Invoke-DiagPendingUpload -Directory $d5 -Key $testKey -PostBody $seqStatus
    Assert-That ($res.Runs.Count -eq 0 -and @(Get-ChildItem -LiteralPath $d5).Count -eq 1) 'si una de varias peticiones falla, el rastro no se borra'

    # Escritor vivo: abierto compartiendo solo lectura, como awawa-diag.
    $d6 = New-PendingDir @('0066')
    $liveFile = Join-Path $d6 'Awawa-Diag-a1b2c3d4e5f60718293a4b5c6d7e0066.jsonl'
    $fs = [System.IO.File]::Open($liveFile, [System.IO.FileMode]::Open, [System.IO.FileAccess]::ReadWrite, [System.IO.FileShare]::Read)
    try {
        $sent.Clear()
        $res = Invoke-DiagPendingUpload -Directory $d6 -Key $testKey -PostBody $ok204
        Assert-That ($sent.Count -eq 0 -and $res.Runs.Count -eq 0) 'un rastro con escritor vivo se salta'
    } finally { $fs.Dispose() }
    Assert-That (Test-Path -LiteralPath $liveFile) 'el rastro con escritor vivo sigue en su sitio'

    # Sobredimensionado y nombres ajenos.
    $d7 = Join-Path $work 'pend-big'
    New-Item -ItemType Directory -Path $d7 | Out-Null
    [System.IO.File]::WriteAllBytes((Join-Path $d7 'Awawa-Diag-a1b2c3d4e5f60718293a4b5c6d7e0066.jsonl'), (New-Object byte[] 65537))
    [System.IO.File]::WriteAllText((Join-Path $d7 'Awawa-Diag-nombre-ajeno.jsonl'), 'x')
    $sent.Clear()
    $res = Invoke-DiagPendingUpload -Directory $d7 -Key $testKey -PostBody $ok204
    Assert-That ($sent.Count -eq 0 -and $res.Found -eq 1) 'un rastro de mas de 65536 bytes se salta y los nombres ajenos se ignoran' ([string]$res.Found)

    # Punto de reanalisis (requiere permiso para crear enlaces simbolicos).
    $d8 = Join-Path $work 'pend-link'
    New-Item -ItemType Directory -Path $d8 | Out-Null
    $target = Join-Path $trailDir 'Awawa-Diag-a1b2c3d4e5f60718293a4b5c6d7e0066.jsonl'
    $linkOk = $false
    try {
        New-Item -ItemType SymbolicLink -Path (Join-Path $d8 'Awawa-Diag-a1b2c3d4e5f60718293a4b5c6d7e0066.jsonl') -Target $target -ErrorAction Stop | Out-Null
        $linkOk = $true
    } catch { }
    if ($linkOk) {
        $sent.Clear()
        $res = Invoke-DiagPendingUpload -Directory $d8 -Key $testKey -PostBody $ok204
        Assert-That ($sent.Count -eq 0 -and $res.Runs.Count -eq 0 -and (Test-Path -LiteralPath $target)) 'un rastro con punto de reanalisis se salta'
    } else {
        Skip-Check 'rastro con punto de reanalisis' 'esta cuenta no puede crear enlaces simbolicos'
    }

    Write-Host '6b. Guardado local de lo que se habria enviado'
    $savePath = Join-Path $work 'saved.jsonl'
    Save-DiagBodies -Path $savePath -Bodies @('{"a":1}', '{"b":"x"}')
    $savedBytes = [System.IO.File]::ReadAllBytes($savePath)
    Assert-That ($savedBytes.Count -gt 3 -and -not ($savedBytes[0] -eq 239 -and $savedBytes[1] -eq 187)) 'el archivo guardado no lleva BOM'
    Assert-Same (Read-Utf8 $savePath) ("{`"a`":1}`n{`"b`":`"x`"}`n") 'una peticion por linea, terminada en salto de linea'

    # ---------------------------------------------------------------- 7. endpoint.txt
    Write-Host '7. Analizador de endpoint.txt'
    $cases = Read-JsonFile (Join-Path $samples 'endpoint-cases.json')
    foreach ($c in $cases) {
        $bytes = (New-Object System.Text.UTF8Encoding($false)).GetBytes([string]$c.content)
        $got = Read-AwawaDiagEndpoint -Bytes $bytes
        Assert-That ($got.Active -eq [bool]$c.active) ('endpoint ' + $c.name + ': activo') $got.Reason
        Assert-Same $got.Endpoint $c.endpoint ('endpoint ' + $c.name + ': URL')
        Assert-Same $got.Key $c.key ('endpoint ' + $c.name + ': clave')
    }
    $long = 'endpoint=https://' + ('a' * 235) + '.example/v1/events' + "`nkey=kkkkkkkkkkkkkkkk`n"
    Assert-That ($long.Split([char]10)[0].Length - 9 -gt 256) 'caso de URL de mas de 256 caracteres bien armado'
    Assert-That (-not (Read-AwawaDiagEndpoint -Bytes ([System.Text.Encoding]::ASCII.GetBytes($long))).Active) 'una URL de mas de 256 caracteres desactiva el diagnostico'
    $real = Read-AwawaDiagEndpointFile (Join-Path $repo 'diag-collector\endpoint.txt')
    Assert-That ($real.Reason -notlike 'linea mal formada*' -and $real.Reason -notlike '*no son ASCII*' -and $real.Reason -notlike 'no existe*') 'endpoint.txt del repositorio es analizable' $real.Reason
    Write-Host ('   (estado actual de diag-collector\endpoint.txt: ' + $(if ($real.Active) { 'ACTIVO' } else { 'DESACTIVADO' }) + ')')

    # ---------------------------------------------------------------- 8. Inyeccion
    Write-Host '8. Inyeccion del endpoint en la copia del recolector'
    $srcText = [System.IO.File]::ReadAllText($collector, [System.Text.Encoding]::ASCII)
    $copy1 = Join-Path $work 'Awawa-Diagnostico-on.ps1'
    Copy-AwawaDiagCollector -Source $collector -Destination $copy1 -Endpoint 'https://diag-example.invalid/v1/events' -Key $testKey
    $copyText = [System.IO.File]::ReadAllText($copy1, [System.Text.Encoding]::ASCII)
    Assert-That (Test-AsciiFile $copy1) 'la copia inyectada es ASCII puro'
    $tk = $null; $er = $null
    $ast = [System.Management.Automation.Language.Parser]::ParseFile($copy1, [ref]$tk, [ref]$er)
    Assert-That ($er.Count -eq 0) 'la copia inyectada analiza sin errores de sintaxis'
    foreach ($pair in @(@('$diagEndpoint', "'https://diag-example.invalid/v1/events'"), @('$diagKey', ("'" + $testKey + "'")))) {
        $hits = @($ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.AssignmentStatementAst] -and $n.Left.Extent.Text -eq $pair[0] }, $true))
        Assert-That ($hits.Count -eq 1) ('una sola asignacion de ' + $pair[0]) ([string]$hits.Count)
        if ($hits.Count -eq 1) { Assert-Same $hits[0].Right.Extent.Text $pair[1] ('valor inyectado en ' + $pair[0]) }
    }
    $reverted = $copyText.Replace("`$diagEndpoint = 'https://diag-example.invalid/v1/events'", "`$diagEndpoint = ''").Replace("`$diagKey = '" + $testKey + "'", "`$diagKey = ''")
    Assert-That ($reverted -ceq $srcText) 'la copia solo difiere del original en esas dos lineas'
    $copy2 = Join-Path $work 'Awawa-Diagnostico-off.ps1'
    Copy-AwawaDiagCollector -Source $collector -Destination $copy2
    Assert-That ((Get-FileHash -LiteralPath $copy2 -Algorithm SHA256).Hash -eq (Get-FileHash -LiteralPath $collector -Algorithm SHA256).Hash) 'sin endpoint la copia es identica al original'
    $threw = $false
    try { Copy-AwawaDiagCollector -Source $collector -Destination (Join-Path $work 'x.ps1') -Endpoint "https://a.example/v1/events'; evil" -Key $testKey } catch { $threw = $true }
    Assert-That $threw 'un valor con comillas no se inyecta'
    $cfgOff = Get-DiagConfig
    Assert-That ($cfgOff.Endpoint -eq '' -and $cfgOff.Key -eq '') 'el original no trae endpoint ni clave'

    Write-Host '8b. package.ps1 fija las variables y copia el recolector'
    $pkgTokens = $null; $pkgErrs = $null
    $pkgAst = [System.Management.Automation.Language.Parser]::ParseFile($packageScript, [ref]$pkgTokens, [ref]$pkgErrs)
    foreach ($var in @('env:AWAWA_DIAG_ENDPOINT', 'env:AWAWA_DIAG_KEY')) {
        $assigns = @($pkgAst.FindAll({ param($n) $n -is [System.Management.Automation.Language.AssignmentStatementAst] -and $n.Left.Extent.Text -eq ('$' + $var) }, $true))
        Assert-That ($assigns.Count -ge 1) ('package.ps1 asigna $' + $var)
    }
    $pkgText = [System.IO.File]::ReadAllText($packageScript)
    Assert-That ($pkgText -match 'Copy-AwawaDiagCollector') 'package.ps1 copia el recolector con la inyeccion'

    # ---------------------------------------------------------------- 8c. Codigos de la sonda event
    Write-Host '8c. Codigos de la sonda event por proveedor e ID (eventos simulados)'
    $simExe = 'Awawa-Setup-0.0.0-prueba.exe'
    $simPath = 'C:\Ejemplo\' + $simExe
    $simNow = Get-Date
    function New-SimEvent {
        param([string]$Provider, [int]$Id, $Values)
        $props = New-Object System.Collections.Generic.List[object]
        foreach ($v in $Values) { $props.Add([pscustomobject]@{ Value = $v }) }
        return [pscustomobject]@{ ProviderName = $Provider; Id = $Id; Level = 2; TimeCreated = $simNow.AddMinutes(-5); Properties = $props.ToArray() }
    }
    function New-SimSlots {
        param([int]$Count)
        $a = New-Object object[] $Count
        for ($i = 0; $i -lt $Count; $i++) { $a[$i] = '' }
        return , $a
    }
    $simStatusInt = [BitConverter]::ToInt32([BitConverter]::GetBytes([uint32]3221226536), 0)

    # AppLocker 8004: tres longitudes y el PID (UInt32) no son codigos; sin codigos.
    $v = New-SimSlots 18
    $v[0] = [uint16]10; $v[3] = [uint16]12; $v[5] = [uint16]200; $v[8] = [uint32]4321; $v[9] = [uint16]60; $v[10] = $simPath; $v[11] = [uint16]32; $v[15] = [long]7; $v[16] = [uint16]60; $v[17] = $simPath
    $r = ConvertTo-DiagEventRecord -Ev (New-SimEvent 'Microsoft-Windows-AppLocker' 8004 $v) -ExeName $simExe -Now $simNow
    Assert-That ($null -ne $r) 'AppLocker 8004 simulado menciona el ejecutable'
    Assert-Same $r.Codes @() 'AppLocker 8004: sin codigos (longitudes y PID no cuentan)'
    Assert-That ($r.EventId -eq 8004 -and $r.Provider -eq 'Microsoft-Windows-AppLocker') 'AppLocker 8004: proveedor e ID'

    # CodeIntegrity 3077 (plantilla actual): Status (HexInt32 negativo) es el quinto entero.
    $v = New-SimSlots 12
    $v[0] = [uint16]80; $v[1] = $simPath; $v[2] = [uint16]40; $v[3] = 'C:\Ejemplo\otro.exe'; $v[4] = [byte]8; $v[5] = [byte]1; $v[6] = $simStatusInt; $v[7] = [uint32]20; $v[11] = [uint64]99
    $r = ConvertTo-DiagEventRecord -Ev (New-SimEvent 'Microsoft-Windows-CodeIntegrity' 3077 $v) -ExeName $simExe -Now $simNow
    Assert-Same $r.Codes @(3221226536, 8, 1) 'CodeIntegrity 3077: Status, nivel solicitado y nivel validado'
    $evData = New-DiagEventData -Provider $r.Provider -EventId $r.EventId -Level $r.Level -AgeMin $r.AgeMin -Codes $r.Codes -Module $r.Module -Offset $r.Offset
    Assert-That (Test-DiagEvent (New-DiagEvent -Seq 0 -TMs 0 -Kind 'probe' -Name 'event' -Data $evData)) 'CodeIntegrity 3077: el evento cumple el contrato'

    # CodeIntegrity 3033 con los tipos reales de ese evento (UInt16, texto, UInt16, texto, Byte, Byte, UInt32).
    $v = @([uint16]80, $simPath, [uint16]40, 'C:\Ejemplo\otro.exe', [byte]3, [byte]2, [uint32]3221225506)
    $r = ConvertTo-DiagEventRecord -Ev (New-SimEvent 'Microsoft-Windows-CodeIntegrity' 3033 $v) -ExeName $simExe -Now $simNow
    Assert-Same $r.Codes @(3221225506, 3, 2) 'CodeIntegrity 3033: Status y niveles de politica'

    # CodeIntegrity 3063: Status en la posicion 5 y tipo de requisito en la 4.
    $v = @([uint16]80, $simPath, [uint16]40, 'C:\Ejemplo\otro.exe', [byte]6, $simStatusInt)
    $r = ConvertTo-DiagEventRecord -Ev (New-SimEvent 'Microsoft-Windows-CodeIntegrity' 3063 $v) -ExeName $simExe -Now $simNow
    Assert-Same $r.Codes @(3221226536, 6) 'CodeIntegrity 3063: Status y tipo de requisito'

    # CodeIntegrity 3118 (Smart App Control).
    $v = New-SimSlots 8
    $v[0] = [uint16]80; $v[1] = $simPath; $v[2] = [uint32]32; $v[4] = $simStatusInt; $v[5] = [byte]1; $v[6] = [int]5
    $r = ConvertTo-DiagEventRecord -Ev (New-SimEvent 'Microsoft-Windows-CodeIntegrity' 3118 $v) -ExeName $simExe -Now $simNow
    Assert-Same $r.Codes @(3221226536, 5) 'CodeIntegrity 3118: codigo de estado de Defender y fallo del catalogo'

    # Defender 1116: sin enteros; Action ID (decimal) y Error Code (hexadecimal) son cadenas. Otras cadenas
    # numericas (ID de amenaza, severidad) y los textos no entran.
    $v = New-SimSlots 42
    $v[6] = '2147519003'; $v[7] = 'Amenaza de ejemplo'; $v[8] = '5'; $v[13] = '1'; $v[21] = 'file:_' + $simPath; $v[29] = '9'; $v[32] = '0x80508023'; $v[33] = 'texto libre'
    $r = ConvertTo-DiagEventRecord -Ev (New-SimEvent 'Microsoft-Windows-Windows Defender' 1116 $v) -ExeName $simExe -Now $simNow
    Assert-Same $r.Codes @(9, 2152759331) 'Defender 1116: solo accion y codigo de error'
    $v[32] = '80508023'
    $r = ConvertTo-DiagEventRecord -Ev (New-SimEvent 'Microsoft-Windows-Windows Defender' 1119 $v) -ExeName $simExe -Now $simNow
    Assert-Same $r.Codes @(9, 2152759331) 'Defender 1119: el hexadecimal sin 0x tambien vale'

    # Propiedad ausente o no numerica: ese codigo se omite y la sonda no se rompe.
    $v = @([uint16]80, $simPath, [uint16]40, 'C:\Ejemplo\otro.exe', [byte]8, [byte]1)
    $r = ConvertTo-DiagEventRecord -Ev (New-SimEvent 'Microsoft-Windows-CodeIntegrity' 3077 $v) -ExeName $simExe -Now $simNow
    Assert-Same $r.Codes @(8, 1) 'CodeIntegrity 3077 sin la propiedad Status: se omite solo ese codigo'
    $v = @([uint16]80, $simPath, [uint16]40, 'C:\Ejemplo\otro.exe', [byte]8, [byte]1, 'no numerico')
    $r = ConvertTo-DiagEventRecord -Ev (New-SimEvent 'Microsoft-Windows-CodeIntegrity' 3077 $v) -ExeName $simExe -Now $simNow
    Assert-Same $r.Codes @(8, 1) 'CodeIntegrity 3077 con Status de texto: se omite solo ese codigo'
    $v = @([uint16]80, $simPath)
    $r = ConvertTo-DiagEventRecord -Ev (New-SimEvent 'Microsoft-Windows-CodeIntegrity' 3077 $v) -ExeName $simExe -Now $simNow
    Assert-Same $r.Codes @() 'CodeIntegrity 3077 con solo dos propiedades: sin codigos'
    $v = New-SimSlots 30
    $v[18] = $simExe; $v[29] = '9'
    $r = ConvertTo-DiagEventRecord -Ev (New-SimEvent 'Microsoft-Windows-Windows Defender' 1116 $v) -ExeName $simExe -Now $simNow
    Assert-Same $r.Codes @(9) 'Defender 1116 sin la propiedad Error Code: queda la accion'
    $v = New-SimSlots 42
    $v[21] = $simPath; $v[29] = 'abc'; $v[32] = '0x1FFFFFFFF'
    $r = ConvertTo-DiagEventRecord -Ev (New-SimEvent 'Microsoft-Windows-Windows Defender' 1116 $v) -ExeName $simExe -Now $simNow
    Assert-Same $r.Codes @() 'Defender 1116 con valores que no son numeros de 32 bits: sin codigos'

    # Application Error 1000 conserva modulo, codigo de excepcion y desplazamiento.
    $v = New-SimSlots 15
    $v[0] = $simExe; $v[3] = 'libejemplo.dll'; $v[6] = 'c0000005'; $v[7] = '0000000012ab4'; $v[8] = [int]4321; $v[10] = $simPath
    $r = ConvertTo-DiagEventRecord -Ev (New-SimEvent 'Application Error' 1000 $v) -ExeName $simExe -Now $simNow
    Assert-Same $r.Codes @(3221225477) 'Application Error 1000: codigo de excepcion'
    Assert-That ($r.Module -ceq 'libejemplo.dll' -and $r.Offset -eq 76468) 'Application Error 1000: modulo y desplazamiento'

    # Proveedores o IDs fuera de la tabla: sin codigos aunque traigan enteros.
    $v = @([uint16]80, $simPath, [byte]8, [byte]1, [int]7, [uint32]4321)
    foreach ($pair in @(@('Microsoft-Windows-CodeIntegrity', 3002), @('Microsoft-Windows-CodeIntegrity', 3004), @('Application Hang', 1002), @('Windows Error Reporting', 1001), @('Microsoft-Windows-AppLocker', 8029))) {
        $r = ConvertTo-DiagEventRecord -Ev (New-SimEvent $pair[0] $pair[1] $v) -ExeName $simExe -Now $simNow
        Assert-Same $r.Codes @() ('sin codigos para ' + $pair[0] + ' ' + $pair[1])
    }
    $r = ConvertTo-DiagEventRecord -Ev (New-SimEvent 'Microsoft-Windows-CodeIntegrity' 3077 @([uint16]80, 'C:\Ejemplo\otro.exe', [uint16]40, 'C:\Ejemplo\otro.exe', [byte]8, [byte]1, [int]5)) -ExeName $simExe -Now $simNow
    Assert-That ($null -eq $r) 'un evento que no menciona el ejecutable no se registra'

    # ---------------------------------------------------------------- 9. Sondas en vivo
    Write-Host '9. Sondas en este equipo (sin lanzar nada)'
    $os = Get-DiagOsInfo
    $evOs = New-DiagEvent -Seq 0 -TMs 0 -Kind 'probe' -Name 'os' -Data (New-DiagOsData $os)
    Assert-That (Test-DiagEvent $evOs) 'la sonda os cumple el contrato'
    $liveEvents = New-Object System.Collections.Generic.List[object]
    $liveEvents.Add($evOs)
    $sig = Get-DiagSignature -Path $collector
    Assert-That ($null -ne $sig) 'la sonda signature lee estado, hash y marca de un archivo'
    if ($null -ne $sig) {
        $e = New-DiagEvent -Seq 1 -TMs 1 -Kind 'probe' -Name 'signature' -Data (New-DiagSignatureData -Status $sig.Status -Sha256 $sig.Sha256 -ZoneId $sig.ZoneId)
        Assert-That (Test-DiagEvent $e) 'la sonda signature cumple el contrato'
        Assert-Same $sig.Sha256 ((Get-FileHash -LiteralPath $collector -Algorithm SHA256).Hash.ToLowerInvariant()) 'el SHA-256 de la sonda coincide con Get-FileHash'
        $liveEvents.Add($e)
    }
    $sac = Get-DiagSacState
    if ($null -ne $sac) {
        $e = New-DiagEvent -Seq 2 -TMs 2 -Kind 'probe' -Name 'sac_state' -Data (New-DiagSacData -State $sac)
        Assert-That (Test-DiagEvent $e) 'la sonda sac_state cumple el contrato'
        $liveEvents.Add($e)
    }
    $video = Get-DiagVideo
    if ($null -ne $video) {
        $e = New-DiagEvent -Seq 3 -TMs 3 -Kind 'probe' -Name 'video' -Data (New-DiagVideoData -Controllers $video)
        Assert-That (Test-DiagEvent $e) 'la sonda video cumple el contrato'
        $liveEvents.Add($e)
    }
    $launch = Invoke-DiagLaunch -Path (Join-Path $work 'no-existe.exe') -Elevated $false
    Assert-That ($launch.Attempted -eq $false -and $launch.ExitCode -eq 0 -and $launch.Win32Error -eq 0) 'sin elevacion la sonda launch no intenta lanzar'
    $e = New-DiagEvent -Seq 4 -TMs 4 -Kind 'probe' -Name 'launch' -Data (New-DiagLaunchData -Attempted $launch.Attempted -ExitCode $launch.ExitCode -Win32Error $launch.Win32Error)
    Assert-That (Test-DiagEvent $e) 'la sonda launch cumple el contrato'
    $liveEvents.Add($e)
    $winEvents = @(Get-DiagWindowsEvents -ExeName 'Awawa-Setup-0.0.0-prueba.exe')
    Assert-That ($winEvents.Count -eq 0) 'sin ejecutable con ese nombre no hay eventos de Windows'
    $seqN = 5
    foreach ($w in $winEvents) {
        $e = New-DiagEvent -Seq ($seqN++) -TMs 5 -Kind 'probe' -Name 'event' -Data (New-DiagEventData -Provider $w.Provider -EventId $w.EventId -Level $w.Level -AgeMin $w.AgeMin -Codes $w.Codes -Module $w.Module -Offset $w.Offset)
        Assert-That (Test-DiagEvent $e) 'un evento de Windows cumple el contrato'
    }
    $b = New-DiagBatches -Key $testKey -Run ([guid]::NewGuid().ToString('N')) -Product 'script' -Version $script:DiagVersion -Events $liveEvents
    Assert-That ($b.Bodies.Count -ge 1) 'las sondas en vivo arman al menos una peticion'
    foreach ($body in $b.Bodies) {
        $reparsed = $body | ConvertFrom-Json
        Assert-That ($reparsed.v -eq 1 -and $reparsed.product -eq 'script') 'la peticion armada es JSON valido para ConvertFrom-Json'
    }

    # ---------------------------------------------------------------- 10. Corrida completa sin envio
    Write-Host '10. Corrida completa con el envio desactivado (proceso hijo)'
    $runDir = Join-Path $work 'run'
    New-Item -ItemType Directory -Path $runDir | Out-Null
    $runCopy = Join-Path $runDir 'Awawa-Diagnostico.ps1'
    Copy-Item -LiteralPath $collector -Destination $runCopy
    $oldTemp = $env:TEMP; $oldTmp = $env:TMP
    $env:TEMP = $runDir; $env:TMP = $runDir
    try {
        $ErrorActionPreference = 'Continue'
        $ps51 = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
        $out = & $ps51 -NoProfile -ExecutionPolicy Bypass -File $runCopy -ExePath (Join-Path $runDir 'Awawa-Setup-0.0.0-prueba.exe') 2>&1 | Out-String
        $childExit = $LASTEXITCODE
    } finally { $ErrorActionPreference = 'Stop'; $env:TEMP = $oldTemp; $env:TMP = $oldTmp }
    Assert-That ($childExit -eq 0) 'el recolector termina con codigo 0' ([string]$childExit)
    $m = [regex]::Match($out, 'CODIGO DE DIAGNOSTICO: ([0-9a-f]{8})')
    Assert-That $m.Success 'muestra el codigo de diagnostico de 8 caracteres hexadecimales'
    Assert-That ($out -match 'Envio DESACTIVADO') 'dice que el envio esta desactivado'
    if ($m.Success) {
        $saved = Join-Path $runDir ('Awawa-Diagnostico-' + $m.Groups[1].Value + '.jsonl')
        Assert-That (Test-Path -LiteralPath $saved) 'guarda junto al script lo que habria enviado'
        if (Test-Path -LiteralPath $saved) {
            $lines = @((Read-Utf8 $saved).Split([char]10) | Where-Object { $_ -ne '' })
            Assert-That ($lines.Count -ge 1) 'el archivo guardado trae al menos una peticion'
            foreach ($ln in $lines) {
                $p = ConvertFrom-DiagJsonText -Text $ln
                Assert-That ($p.Ok -and $script:Utf8NoBom.GetByteCount($ln) -le 16384) 'cada linea guardada es una peticion JSON de a lo mas 16384 bytes'
                if ($p.Ok) {
                    $allValid = $true
                    foreach ($ev in $p.Value['events']) { if (-not (Test-DiagEvent $ev)) { $allValid = $false } }
                    Assert-That $allValid 'todos los eventos guardados cumplen el contrato'
                    Assert-That ($p.Value['run'].StartsWith($m.Groups[1].Value)) 'el codigo de diagnostico son los 8 primeros caracteres del run'
                }
            }
            $dump = Read-Utf8 $saved
            foreach ($secret in @($env:USERNAME, $env:COMPUTERNAME)) {
                if ($secret -and $secret.Length -ge 4) {
                    Assert-That ($dump.IndexOf($secret, [System.StringComparison]::OrdinalIgnoreCase) -lt 0) 'el archivo guardado no contiene el usuario ni el equipo actuales'
                }
            }
        }
    }
} finally {
    $script:ScrubEnv = $savedScrubEnv
    if (Test-Path -LiteralPath $work) { Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue }
}

Write-Host ''
if ($script:Failures.Count -eq 0) {
    Write-Host ('RESULTADO: OK - ' + $script:Total + ' comprobaciones, ' + $script:Skipped + ' omitidas') -ForegroundColor Green
    exit 0
}
Write-Host ('RESULTADO: FALLO - ' + $script:Failures.Count + ' de ' + $script:Total + ' comprobaciones fallaron') -ForegroundColor Red
foreach ($f in $script:Failures) { Write-Host ('  - ' + $f) }
exit 1
