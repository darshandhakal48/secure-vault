[CmdletBinding()]
param()

. (Join-Path $PSScriptRoot 'common.ps1')

$repoRoot = Get-SecureVaultRepoRoot
Assert-DockerRunning

Push-Location $repoRoot
try {
  Write-Host '=== Compose Services ==='
  docker compose ps -a

  Write-Host "`n=== Persistent Volumes ==="
  docker volume ls --filter 'name=securevault'

  $sonarPort = 9000
  if (Test-Path (Join-Path $repoRoot '.env')) {
    $envMap = Read-DotEnvMap -RepoRoot $repoRoot
    if ($envMap.ContainsKey('SONARQUBE_PORT')) {
      $sonarPort = [int]$envMap['SONARQUBE_PORT']
    }
  }

  Write-Host "`n=== SonarQube Readiness ==="
  $status = Get-SonarQubeStatus -Port $sonarPort
  if ($null -eq $status) {
    Write-Host "SonarQube endpoint http://127.0.0.1:$sonarPort/api/system/status is not currently reachable."
  } else {
    $status | ConvertTo-Json -Compress | Write-Host
  }
} finally {
  Pop-Location
}

