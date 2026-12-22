param(
    [Parameter(Mandatory = $true)]
    [int]$Port
)

$ErrorActionPreference = "Stop"
for ($i = 0; $i -lt 20; $i++) {
    try {
        $response = Invoke-WebRequest -Uri "http://127.0.0.1:$Port/healthz" -UseBasicParsing -TimeoutSec 2
        if ($response.StatusCode -eq 200 -and $response.Content -match "zidsvault-admin") {
            exit 0
        }
    } catch {
        Start-Sleep -Milliseconds 250
    }
}

Write-Output "A gestao nao respondeu em http://127.0.0.1:$Port/healthz. O navegador nao foi aberto."
exit 1
