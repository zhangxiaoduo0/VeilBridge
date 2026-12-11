param(
    [switch]$Installer,
    [string]$IsccPath
)

$ErrorActionPreference = 'Stop'
Push-Location $PSScriptRoot
$previous = @{ GOOS = $env:GOOS; GOARCH = $env:GOARCH; CGO_ENABLED = $env:CGO_ENABLED }
try {
    $target = & go env -json GOOS GOARCH | ConvertFrom-Json
    if ($LASTEXITCODE -ne 0) { throw 'Cannot determine the Go build target' }
    if ($Installer) {
        if ($env:OS -ne 'Windows_NT' -or $target.GOOS -ne 'windows' -or $target.GOARCH -ne 'amd64') {
            throw 'The Inno Setup package must be built on Windows for windows/amd64'
        }
        if (-not $IsccPath) {
            $IsccPath = (Get-Command ISCC.exe -CommandType Application -ErrorAction SilentlyContinue).Source
        }
        if (-not $IsccPath) {
            throw 'Install Inno Setup, then pass the full path to ISCC.exe using -IsccPath'
        }
        $IsccPath = (Get-Item -LiteralPath $IsccPath).FullName
    }
    $env:GOOS = 'linux'
    $env:CGO_ENABLED = '0'
    foreach ($architecture in @('amd64', 'arm64')) {
        $env:GOARCH = $architecture
        & go build -trimpath -ldflags '-s -w' -o "helperbin/veilbridge-helper-linux-$architecture" ./cmd/veilbridge-helper
        if ($LASTEXITCODE -ne 0) { throw "Linux $architecture helper build failed" }
    }
    foreach ($name in $previous.Keys) { [Environment]::SetEnvironmentVariable($name, $previous[$name], 'Process') }
    $extension = if ($target.GOOS -eq 'windows') { '.exe' } else { '' }
    & go build -trimpath -o "dist/veilbridge$extension" .
    if ($LASTEXITCODE -ne 0) { throw 'VeilBridge build failed' }
    if ($target.GOOS -eq 'windows') {
        Copy-Item -LiteralPath "dist/veilbridge.exe" -Destination "dist/veilbridgectl.exe" -Force
    }
    if ($Installer) {
        & $IsccPath 'installer.iss'
        if ($LASTEXITCODE -ne 0) { throw 'VeilBridge installer build failed' }
    }
} finally {
    foreach ($name in $previous.Keys) { [Environment]::SetEnvironmentVariable($name, $previous[$name], 'Process') }
    Pop-Location
}
