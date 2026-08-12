$ErrorActionPreference = "Stop"

$Root = Split-Path -Parent $PSScriptRoot
$Python = Join-Path $env:USERPROFILE ".cache\codex-runtimes\codex-primary-runtime\dependencies\python\python.exe"
$Proxy = Join-Path $Root "work\redmine_proxy.py"
$Port = 8787
$Url = "http://127.0.0.1:$Port/"

function Test-PortalListening {
    $lines = netstat -ano | Select-String ":$Port"
    return [bool]($lines | Where-Object { $_ -match "\sLISTENING\s" })
}

if (-not (Test-Path -LiteralPath $Python)) {
    throw "Python runtime was not found: $Python"
}

if (-not (Test-Path -LiteralPath $Proxy)) {
    throw "Redmine proxy was not found: $Proxy"
}

if (-not (Test-PortalListening)) {
    Start-Process `
        -FilePath $Python `
        -ArgumentList @($Proxy, "--host", "127.0.0.1", "--port", "$Port") `
        -WorkingDirectory $Root `
        -WindowStyle Hidden

    $deadline = (Get-Date).AddSeconds(8)
    while ((Get-Date) -lt $deadline -and -not (Test-PortalListening)) {
        Start-Sleep -Milliseconds 250
    }
}

Start-Process $Url
