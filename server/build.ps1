# Build static Linux binaries from Windows (no CGO needed).
#   .\build.ps1            -> bin\wakepc-linux-amd64, bin\wakepc-linux-arm64
#   .\build.ps1 -Test      -> also run go vet + go test first
param([switch]$Test)
$ErrorActionPreference = 'Stop'
Set-Location $PSScriptRoot

if (-not (Get-Command go -ErrorAction SilentlyContinue)) {
    $env:Path = "C:\Program Files\Go\bin;$env:Path"
}

$version = (git describe --tags --always --dirty 2>$null)
if (-not $version) { $version = '0.1.0-dev' }

if ($Test) {
    go vet ./...
    if ($LASTEXITCODE) { exit $LASTEXITCODE }
    go test ./... -count=1
    if ($LASTEXITCODE) { exit $LASTEXITCODE }
}

$env:CGO_ENABLED = '0'
$env:GOOS = 'linux'
foreach ($arch in 'amd64', 'arm64') {
    $env:GOARCH = $arch
    go build -trimpath -ldflags "-s -w -X main.version=$version" -o "bin/wakepc-linux-$arch" ./cmd/wakepc
    if ($LASTEXITCODE) { exit $LASTEXITCODE }
    Write-Host "built bin/wakepc-linux-$arch ($version)"
}
Remove-Item Env:GOOS, Env:GOARCH, Env:CGO_ENABLED
