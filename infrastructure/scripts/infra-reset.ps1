[CmdletBinding()]
param()

. (Join-Path $PSScriptRoot 'common.ps1')

$repoRoot = Get-SecureVaultRepoRoot
Assert-DockerRunning

Write-Warning 'DESTRUCTIVE OPERATION: This stops all SecureVault containers AND permanently deletes all PostgreSQL and SonarQube Docker volumes.'
$confirmation = Read-Host 'Type `RESET SECUREVAULT VOLUMES` to confirm permanent deletion'

if ($confirmation -cne 'RESET SECUREVAULT VOLUMES') {
  Write-Host 'Confirmation phrase did not match. Aborting without modifying containers or volumes.'
  exit 1
}

Push-Location $repoRoot
try {
  docker compose down -v
  if ($LASTEXITCODE -ne 0) {
    throw 'docker compose down -v failed.'
  }
  Write-Host 'Containers stopped and persistent infrastructure volumes deleted.'
} finally {
  Pop-Location
}

