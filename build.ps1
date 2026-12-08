$ErrorActionPreference = 'Stop'
Push-Location $PSScriptRoot
$previous = @{ GOOS = $env:GOOS; GOARCH = $env:GOARCH; CGO_ENABLED = $env:CGO_ENABLED }
try {
    $env:GOOS = 'linux'
    $env:CGO_ENABLED = '0'
    foreach ($architecture in @('amd64', 'arm64')) {
        $env:GOARCH = $architecture
        & go build -trimpath -ldflags '-s -w' -o "helperbin/veilbridge-helper-linux-$architecture" ./cmd/veilbridge-helper
        if ($LASTEXITCODE -ne 0) { throw "Linux $architecture helper build failed" }
    }
    foreach ($name in $previous.Keys) { [Environment]::SetEnvironmentVariable($name, $previous[$name], 'Process') }
    $extension = if ((& go env GOOS) -eq 'windows') { '.exe' } else { '' }
    & go build -trimpath -o "dist/veilbridge$extension" .
    if ($LASTEXITCODE -ne 0) { throw 'VeilBridge build failed' }
} finally {
    foreach ($name in $previous.Keys) { [Environment]::SetEnvironmentVariable($name, $previous[$name], 'Process') }
    Pop-Location
}
