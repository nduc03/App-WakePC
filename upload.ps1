<#
.SYNOPSIS
  Independent release pipeline for WakePC:
    1) Server (Go linux/<arch>): clean release build -> SSH connectivity + SHA-256 hash check -> SCP + restart systemd --user service only if changed (or restart when -RestartServer is set).
       If SSH/deploy fails, logs the error and continues to step 2. -SkipServer takes precedence over -RestartServer.
    2) Android (APK): clean release build -> duplicate version check -> create GitHub Release via gh CLI.
    -Parallel runs Server and APK concurrently in child processes (10-minute timeout each), waits for exit codes, prints preserved logs, then summarizes. Automatically disabled if any -Skip* flag is set.

  Server deployment settings are loaded from .env (see .env.example), environment variables, or CLI parameters.

.EXAMPLE
  .\upload.ps1
  .\upload.ps1 -Parallel
  .\upload.ps1 -Version 0.2.1 -Parallel
  .\upload.ps1 -RestartServer
  .\upload.ps1 -SkipServer
  .\upload.ps1 -SkipApk
#>
param(
    [string]$Version = '',
    [string]$EnvFile = '',
    [string]$RemoteHost = '',
    [string]$RemoteBin = '',
    [string]$RemoteService = '',
    [string]$GoArch = '',
    [string]$GitRemote = '',
    [int]$SshTimeoutSec = 0,
    [int]$ParallelTimeoutSec = 0,
    [switch]$Parallel,
    [switch]$SkipBuild,
    [switch]$SkipServer,
    [switch]$RestartServer,
    [switch]$SkipApk,
    [switch]$ChildWorker
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

$repoRoot = $PSScriptRoot
Set-Location $repoRoot

# Sanitize stray quotes in Windows PATH
$env:Path = $env:Path.Replace('"', '')
if (-not (Get-Command go -ErrorAction SilentlyContinue) -and (Test-Path 'C:\Program Files\Go\bin')) {
    $env:Path = "C:\Program Files\Go\bin;$env:Path"
}

function Write-Step([string]$msg) {
    Write-Host "`n==> $msg" -ForegroundColor Cyan
}

# ------------------------------------------------------------- Load .env file
if ([string]::IsNullOrWhiteSpace($EnvFile)) {
    $EnvFile = Join-Path $repoRoot '.env'
}
$dotEnv = @{}
if (Test-Path $EnvFile) {
    foreach ($rawLine in Get-Content -Path $EnvFile) {
        $line = $rawLine.Trim()
        if ([string]::IsNullOrWhiteSpace($line) -or $line.StartsWith('#')) { continue }
        $eq = $line.IndexOf('=')
        if ($eq -lt 1) { continue }
        $k = $line.Substring(0, $eq).Trim()
        $v = $line.Substring($eq + 1).Trim()
        if (($v.StartsWith('"') -and $v.EndsWith('"') -and $v.Length -ge 2) -or
            ($v.StartsWith("'") -and $v.EndsWith("'") -and $v.Length -ge 2)) {
            $v = $v.Substring(1, $v.Length - 2)
        }
        $dotEnv[$k] = $v
    }
}

function Resolve-ConfigString([string]$paramVal, [string]$envKey, [string]$defaultVal = '') {
    if (-not [string]::IsNullOrWhiteSpace($paramVal)) { return $paramVal.Trim() }
    $procVal = [System.Environment]::GetEnvironmentVariable($envKey)
    if (-not [string]::IsNullOrWhiteSpace($procVal)) { return $procVal.Trim() }
    if ($dotEnv.ContainsKey($envKey) -and -not [string]::IsNullOrWhiteSpace($dotEnv[$envKey])) {
        return $dotEnv[$envKey].Trim()
    }
    return $defaultVal
}

function Resolve-ConfigInt([int]$paramVal, [string]$envKey, [int]$defaultVal) {
    if ($paramVal -gt 0) { return $paramVal }
    $raw = Resolve-ConfigString '' $envKey ''
    $parsed = 0
    if ($raw -and [int]::TryParse($raw, [ref]$parsed) -and $parsed -gt 0) {
        return $parsed
    }
    return $defaultVal
}

$RemoteHost         = Resolve-ConfigString $RemoteHost    'UPLOAD_REMOTE_HOST'
$RemoteBin          = Resolve-ConfigString $RemoteBin     'UPLOAD_REMOTE_BIN'
$RemoteService      = Resolve-ConfigString $RemoteService 'UPLOAD_REMOTE_SERVICE'
$GoArch             = Resolve-ConfigString $GoArch        'UPLOAD_GOARCH' 'amd64'
$GitRemote          = Resolve-ConfigString $GitRemote     'UPLOAD_GIT_REMOTE' 'origin'
$SshTimeoutSec      = Resolve-ConfigInt    $SshTimeoutSec      'UPLOAD_SSH_TIMEOUT_SEC' 5
$ParallelTimeoutSec = Resolve-ConfigInt    $ParallelTimeoutSec 'UPLOAD_PARALLEL_TIMEOUT_SEC' 600

# ------------------------------------------------------------------ 0. Version
$gradleFile = Join-Path $repoRoot 'android\app\build.gradle.kts'
$gradleContent = Get-Content -Raw -Path $gradleFile
$gradleVersion = if ($gradleContent -match 'versionName\s*=\s*"([^"]+)"') { $Matches[1] } else { '' }

if ([string]::IsNullOrWhiteSpace($Version)) {
    if ([string]::IsNullOrWhiteSpace($gradleVersion)) {
        throw "Khong doc duoc versionName trong $gradleFile. Hay truyen -Version <x.y.z>."
    }
    $Version = $gradleVersion
}

$cleanVer = $Version.Trim().TrimStart('v', 'V')
$tag = "v$cleanVer"

if (-not $ChildWorker) {
    Write-Host "WakePC Release Pipeline — version: $tag" -ForegroundColor Green
    if ($gradleVersion -and $cleanVer -ne $gradleVersion) {
        Write-Warning "Tag ($tag) khac versionName trong android/app/build.gradle.kts ($gradleVersion)."
    }
}

# Auto-cancel -Parallel if any skip flag is present
if ($Parallel -and ($SkipServer -or $SkipApk -or $SkipBuild)) {
    $skipFlags = @()
    if ($SkipServer) { $skipFlags += '-SkipServer' }
    if ($SkipApk)    { $skipFlags += '-SkipApk' }
    if ($SkipBuild)  { $skipFlags += '-SkipBuild' }
    Write-Warning "Tu dong huy -Parallel vi co flag skip ($($skipFlags -join ', ')). Chuyen sang chay tuan tu."
    $Parallel = $false
}

# ============================================================= PARALLEL MODE
if ($Parallel -and -not $ChildWorker) {
    $timeoutMin = [math]::Round($ParallelTimeoutSec / 60.0, 1)
    Write-Warning "Che do -Parallel dang bat: log cua [Server] va [APK] se bi tre (chi in ra sau khi process con ket thuc, khong bi mat log). Timeout moi process con: $timeoutMin phut."

    $pwshExe = (Get-Process -Id $PID).Path
    if ([string]::IsNullOrWhiteSpace($pwshExe)) { $pwshExe = 'pwsh' }

    $tmpPrefix = Join-Path ([System.IO.Path]::GetTempPath()) ("wakepc-upload-" + [guid]::NewGuid().ToString('N'))

    $serverArgs = @(
        '-NoProfile', '-File', "`"$PSCommandPath`"",
        '-Version', $cleanVer,
        '-EnvFile', "`"$EnvFile`"",
        '-GoArch', $GoArch,
        '-SshTimeoutSec', $SshTimeoutSec.ToString(),
        '-SkipApk', '-ChildWorker'
    )
    if ($RemoteHost)    { $serverArgs += @('-RemoteHost', $RemoteHost) }
    if ($RemoteBin)     { $serverArgs += @('-RemoteBin', $RemoteBin) }
    if ($RemoteService) { $serverArgs += @('-RemoteService', $RemoteService) }
    if ($RestartServer) { $serverArgs += @('-RestartServer') }

    $apkArgs = @(
        '-NoProfile', '-File', "`"$PSCommandPath`"",
        '-Version', $cleanVer,
        '-EnvFile', "`"$EnvFile`"",
        '-GitRemote', $GitRemote,
        '-SkipServer', '-ChildWorker'
    )

    $jobs = @(
        [ordered]@{
            Name     = 'Server'
            OutFile  = "$tmpPrefix-server.out.log"
            ErrFile  = "$tmpPrefix-server.err.log"
            Args     = $serverArgs
            Proc     = $null
            Done     = $false
            TimedOut = $false
            Elapsed  = 0.0
            ExitCode = -1
            Status   = ''
        },
        [ordered]@{
            Name     = 'APK'
            OutFile  = "$tmpPrefix-apk.out.log"
            ErrFile  = "$tmpPrefix-apk.err.log"
            Args     = $apkArgs
            Proc     = $null
            Done     = $false
            TimedOut = $false
            Elapsed  = 0.0
            ExitCode = -1
            Status   = ''
        }
    )

    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    try {
        foreach ($j in $jobs) {
            Write-Step "Khoi chay process con [$($j.Name)]..."
            $j.Proc = Start-Process -FilePath $pwshExe `
                -ArgumentList $j.Args `
                -WorkingDirectory $repoRoot `
                -NoNewWindow `
                -PassThru `
                -RedirectStandardOutput $j.OutFile `
                -RedirectStandardError $j.ErrFile
        }

        while ($true) {
            $allDone = $true
            foreach ($j in $jobs) {
                if (-not $j.Done) {
                    if ($j.Proc.HasExited) {
                        $j.Done = $true
                        $j.Elapsed = [math]::Round($sw.Elapsed.TotalSeconds, 1)
                        $j.ExitCode = $j.Proc.ExitCode
                        Write-Host "[$($j.Name)] hoan thanh sau $($j.Elapsed)s (exit code $($j.ExitCode))." -ForegroundColor Gray
                    } elseif ($sw.Elapsed.TotalSeconds -ge $ParallelTimeoutSec) {
                        $j.TimedOut = $true
                        $j.Done = $true
                        $j.Elapsed = [math]::Round($sw.Elapsed.TotalSeconds, 1)
                        $j.ExitCode = 124
                        try { $j.Proc.Kill($true) } catch {}
                        Write-Host "[$($j.Name)] TIMEOUT qua $timeoutMin phut — da kill process con." -ForegroundColor Red
                    } else {
                        $allDone = $false
                    }
                }
            }
            if ($allDone) { break }
            Start-Sleep -Milliseconds 200
        }

        $hasError = $false
        foreach ($j in $jobs) {
            Write-Host "`n-------------------- LOG [$($j.Name)] --------------------" -ForegroundColor DarkCyan
            $outText = if (Test-Path $j.OutFile) { Get-Content -Raw -Path $j.OutFile } else { '' }
            $errText = if (Test-Path $j.ErrFile) { Get-Content -Raw -Path $j.ErrFile } else { '' }

            if (-not [string]::IsNullOrWhiteSpace($outText)) {
                $displayLines = ($outText -split "`r?`n") | Where-Object { $_ -notmatch '^__CHILD_STATUS__:' }
                Write-Host ($displayLines -join "`n").TrimEnd()
            }
            if (-not [string]::IsNullOrWhiteSpace($errText)) {
                Write-Host $errText.TrimEnd() -ForegroundColor Red
            }

            if ($j.TimedOut) {
                $j.Status = "TIMEOUT (>$timeoutMin phut, exit 124)"
                $hasError = $true
            } else {
                $parsed = ''
                if ($outText -match '(?m)^__CHILD_STATUS__:(.+)$') {
                    $parsed = $Matches[1].Trim()
                }
                if ([string]::IsNullOrWhiteSpace($parsed)) {
                    $parsed = if ($j.ExitCode -eq 0) { 'OK' } else { 'FAILED' }
                }
                $j.Status = "$parsed (exit $($j.ExitCode), $($j.Elapsed)s)"
                if ($j.ExitCode -ne 0) { $hasError = $true }
            }
        }

        Write-Host "`n==================== TONG KET (PARALLEL) ====================" -ForegroundColor Cyan
        Write-Host "Version : $tag"
        Write-Host "Server  : $($jobs[0].Status)"
        Write-Host "APK     : $($jobs[1].Status)"
        Write-Host "Tong    : $([math]::Round($sw.Elapsed.TotalSeconds, 1))s"
        Write-Host "=============================================================" -ForegroundColor Cyan

        if ($hasError) { exit 1 }
        exit 0
    } finally {
        foreach ($j in $jobs) {
            if ($j.Proc -and -not $j.Proc.HasExited) {
                try { $j.Proc.Kill($true) } catch {}
            }
            Remove-Item -Force -ErrorAction SilentlyContinue $j.OutFile, $j.ErrFile
        }
    }
}

# =========================================================== SEQUENTIAL / WORKER
$serverBin = Join-Path $repoRoot "server\bin\wakepc-linux-$GoArch"
$apkPath = Join-Path $repoRoot 'android\app\build\outputs\apk\release\app-release.apk'

$serverStatus = 'SKIPPED'
$apkStatus = 'SKIPPED'
$exitCode = 0

# ======================================================== 1. SERVER (INDEPENDENT)
if (-not $SkipServer) {
    try {
        $missing = @()
        if (-not $RemoteHost)    { $missing += 'UPLOAD_REMOTE_HOST' }
        if (-not $RemoteBin)     { $missing += 'UPLOAD_REMOTE_BIN' }
        if (-not $RemoteService) { $missing += 'UPLOAD_REMOTE_SERVICE' }
        if ($missing.Count -gt 0) {
            throw "Thieu cau hinh deploy ($($missing -join ', ')). Hay tao file .env tu .env.example hoac truyen tham so tuong ung."
        }

        if (-not $SkipBuild) {
            Write-Step "[Server] Clean release build — Go (linux/$GoArch)"
            $serverDir = Join-Path $repoRoot 'server'
            $binDir = Join-Path $serverDir 'bin'
            if (Test-Path $binDir) {
                Remove-Item -Recurse -Force $binDir
            }
            New-Item -ItemType Directory -Force -Path $binDir | Out-Null

            Push-Location $serverDir
            try {
                $commit = (git rev-parse --short HEAD 2>$null)
                $serverVersion = if ($commit) { "$tag-$commit" } else { $tag }

                $env:CGO_ENABLED = '0'
                $env:GOOS = 'linux'
                $env:GOARCH = $GoArch
                go build -a -trimpath -ldflags "-s -w -X main.version=$serverVersion" -o "bin/wakepc-linux-$GoArch" ./cmd/wakepc
                if ($LASTEXITCODE -ne 0) { throw "Go build that bai (exit code $LASTEXITCODE)" }
                Write-Host "Built: $serverBin ($serverVersion)"
            } finally {
                Remove-Item Env:GOOS, Env:GOARCH, Env:CGO_ENABLED -ErrorAction SilentlyContinue
                Pop-Location
            }
        }

        if (-not (Test-Path $serverBin)) {
            throw "Khong tim thay binary server: $serverBin"
        }

        $localHash = (Get-FileHash -Algorithm SHA256 -Path $serverBin).Hash.ToLowerInvariant()
        Write-Step "[Server] Kiem tra ket noi SSH & SHA-256 tren ${RemoteHost}:${RemoteBin}"
        Write-Host "Local  SHA-256: $localHash"

        $hashCmd = "if [ -f $RemoteBin ]; then sha256sum $RemoteBin | cut -d' ' -f1; else echo MISSING; fi"
        $prevEap = $ErrorActionPreference
        $ErrorActionPreference = 'Continue'
        $remoteOut = & ssh -o "ConnectTimeout=$SshTimeoutSec" $RemoteHost $hashCmd 2>&1
        $sshExit = $LASTEXITCODE
        $ErrorActionPreference = $prevEap

        if ($sshExit -ne 0) {
            $detail = ($remoteOut | Out-String).Trim()
            throw "Khong ket noi SSH duoc toi $RemoteHost (exit code $sshExit): $detail"
        }

        $remoteHash = (($remoteOut | Select-Object -Last 1) -as [string]).Trim().ToLowerInvariant()
        Write-Host "Remote SHA-256: $remoteHash"

        if ($remoteHash -eq $localHash) {
            if ($RestartServer) {
                Write-Host "Binary tren server da khop SHA-256 — bo qua SCP, van restart $RemoteService do co -RestartServer." -ForegroundColor Yellow
                $restartCmd = "systemctl --user restart $RemoteService && systemctl --user is-active $RemoteService"
                & ssh -o "ConnectTimeout=$SshTimeoutSec" $RemoteHost $restartCmd
                if ($LASTEXITCODE -ne 0) { throw "SSH restart $RemoteService that bai (exit code $LASTEXITCODE)" }
                Write-Host "Restart $RemoteService thanh cong." -ForegroundColor Green
                $serverStatus = 'RESTARTED (hash unchanged)'
            } else {
                Write-Host "Binary tren server da khop SHA-256 — bo qua SCP & restart." -ForegroundColor Yellow
                $serverStatus = 'UP-TO-DATE (hash unchanged)'
            }
        } else {
            Write-Step "[Server] Upload binary qua SCP va restart $RemoteService"
            $remoteTmp = "${RemoteBin}.new"
            & scp -o "ConnectTimeout=$SshTimeoutSec" $serverBin "${RemoteHost}:${remoteTmp}"
            if ($LASTEXITCODE -ne 0) { throw "SCP that bai (exit code $LASTEXITCODE)" }

            $restartCmd = "chmod +x $remoteTmp && mv -f $remoteTmp $RemoteBin && systemctl --user restart $RemoteService && systemctl --user is-active $RemoteService"
            & ssh -o "ConnectTimeout=$SshTimeoutSec" $RemoteHost $restartCmd
            if ($LASTEXITCODE -ne 0) { throw "SSH restart $RemoteService that bai (exit code $LASTEXITCODE)" }

            Write-Host "Deploy & restart $RemoteService thanh cong." -ForegroundColor Green
            $serverStatus = 'DEPLOYED'
        }
    } catch {
        $exitCode = 1
        $serverStatus = "FAILED ($($_.Exception.Message))"
        Write-Host "LOI [Server]: $($_.Exception.Message)" -ForegroundColor Red
        if (-not $SkipApk) {
            Write-Host "Chuyen tiep sang buoc APK..." -ForegroundColor Yellow
        }
    }
}

# =========================================================== 2. APK (INDEPENDENT)
if (-not $SkipApk) {
    try {
        if (-not $SkipBuild) {
            Write-Step "[APK] Clean release build — Android APK"
            Push-Location (Join-Path $repoRoot 'android')
            try {
                & .\gradlew.bat clean :app:assembleRelease
                if ($LASTEXITCODE -ne 0) { throw "Gradle assembleRelease that bai (exit code $LASTEXITCODE)" }
                if (-not (Test-Path $apkPath)) { throw "Khong tim thay APK sau khi build: $apkPath" }
                Write-Host "Built: $apkPath"
            } finally {
                Pop-Location
            }
        }

        if (-not (Test-Path $apkPath)) {
            throw "Khong tim thay APK: $apkPath"
        }
        if (-not (Get-Command gh -ErrorAction SilentlyContinue)) {
            throw "Khong tim thay gh CLI trong PATH."
        }

        Write-Step "[APK] Kiem tra trung version va tao GitHub Release ($tag)"

        $duplicates = @()
        $prevEap = $ErrorActionPreference
        $ErrorActionPreference = 'Continue'
        & gh release view $tag --json tagName *> $null
        $ghReleaseExists = ($LASTEXITCODE -eq 0)

        $localTag = (& git tag -l $tag 2>$null)
        $localTagExists = -not [string]::IsNullOrWhiteSpace(($localTag | Out-String))

        $remoteTag = (& git ls-remote --tags $GitRemote "refs/tags/$tag" 2>$null)
        $remoteTagExists = -not [string]::IsNullOrWhiteSpace(($remoteTag | Out-String))
        $ErrorActionPreference = $prevEap

        if ($ghReleaseExists) { $duplicates += "GitHub Release '$tag'" }
        if ($localTagExists)  { $duplicates += "Local git tag '$tag'" }
        if ($remoteTagExists) { $duplicates += "Remote git tag '$tag' ($GitRemote)" }

        if ($duplicates.Count -gt 0) {
            Write-Host "LOI: Trung version '$tag'! Da ton tai tai:" -ForegroundColor Red
            foreach ($d in $duplicates) {
                Write-Host "  - $d" -ForegroundColor Red
            }
            Write-Host "Hay tang versionName & versionCode trong android/app/build.gradle.kts (hoac truyen -Version <x.y.z>) roi chay lai." -ForegroundColor Yellow
            $exitCode = 2
            $apkStatus = "DUPLICATE ($tag)"
        } else {
            $commit = (git rev-parse --short HEAD 2>$null).Trim()
            $notes = "WakePC Android release APK $tag"
            if ($commit) { $notes += " (commit $commit)" }

            & gh release create $tag $apkPath --title $tag --notes $notes
            if ($LASTEXITCODE -ne 0) { throw "gh release create that bai (exit code $LASTEXITCODE)" }
            Write-Host "Da tao GitHub Release $tag thanh cong!" -ForegroundColor Green
            $apkStatus = "RELEASED ($tag)"
        }
    } catch {
        $exitCode = 1
        $apkStatus = "FAILED ($($_.Exception.Message))"
        Write-Host "LOI [APK]: $($_.Exception.Message)" -ForegroundColor Red
    }
}

# ==================================================================== SUMMARY
if ($ChildWorker) {
    $myStatus = if (-not $SkipServer) { $serverStatus } else { $apkStatus }
    Write-Output "__CHILD_STATUS__:$myStatus"
    exit $exitCode
}

Write-Host "`n==================== TONG KET ====================" -ForegroundColor Cyan
Write-Host "Version : $tag"
Write-Host "Server  : $serverStatus"
Write-Host "APK     : $apkStatus"
Write-Host "==================================================" -ForegroundColor Cyan

if ($exitCode -ne 0) { exit $exitCode }
