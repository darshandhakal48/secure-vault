[CmdletBinding()]
param()

. (Join-Path $PSScriptRoot 'common.ps1')

$repoRoot = Get-SecureVaultRepoRoot
Assert-DockerRunning

Push-Location $repoRoot
try {
  Write-Host 'Stopping SecureVault infrastructure containers (persistent volumes will be preserved)...'
  docker compose stop
  if ($LASTEXITCODE -ne 0) {
    throw 'docker compose stop failed.'
  }
  Write-Host 'All infrastructure containers stopped cleanly with volumes preserved.'
} finally {
  Pop-Location
}

