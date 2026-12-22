param(
    [Parameter(Mandatory = $true)]
    [int]$Port
)

$ErrorActionPreference = "Stop"
$listeners = @()
try {
    $listeners = @(Get-NetTCPConnection -LocalPort $Port -State Listen -ErrorAction Stop)
} catch {
    $listeners = @()
}

if ($listeners.Count -eq 0) {
    $pattern = "[:.]$Port\s+\S+\s+LISTENING"
    $netstat = netstat -ano -p tcp | Select-String -Pattern $pattern
    if (-not $netstat) {
        exit 0
    }
}

try {
    $response = Invoke-WebRequest -Uri "http://127.0.0.1:$Port/healthz" -UseBasicParsing -TimeoutSec 3
    if ($response.StatusCode -eq 200 -and $response.Content -match "zidsvault-admin") {
        Write-Output "already-running"
        exit 2
    }
} catch {
    # Port is taken, but it is not the management screen.
}

Write-Output "A porta $Port do Windows ja esta em uso por outro processo. Feche esse processo ou defina ADMIN_PORT com uma porta livre. O launcher nao abre o navegador para nao cair no aplicativo errado."
exit 1
