[CmdletBinding()]
param()

. (Join-Path $PSScriptRoot 'common.ps1')

$repoRoot = Get-SecureVaultRepoRoot
Assert-DockerRunning
$envMap = Read-DotEnvMap -RepoRoot $repoRoot
Assert-RequiredInfraEnv -EnvMap $envMap

Push-Location $repoRoot
try {
  docker compose config --quiet
  if ($LASTEXITCODE -ne 0) {
    throw 'docker compose config validation failed.'
  }

  Write-Host 'Starting SecureVault local infrastructure containers...'
  docker compose up -d
  if ($LASTEXITCODE -ne 0) {
    throw 'docker compose up -d failed.'
  }

  $dbContainers = @('securevault_app_db', 'securevault_sonarqube_db')
  foreach ($container in $dbContainers) {
    Write-Host "Waiting for $container to report healthy..."
    $ready = $false
    for ($i = 0; $i -lt 24; $i++) {
      $health = docker inspect --format '{{if .State.Health}}{{.State.Health.Status}}{{else}}{{.State.Status}}{{end}}' $container 2>$null
      if ($health -eq 'healthy') {
        $ready = $true
        break
      }
      Start-Sleep -Seconds 2
    }
    if (-not $ready) {
      throw "$container did not become healthy within timeout. Inspect logs via infrastructure/scripts/infra-logs.ps1."
    }
    Write-Host "$container is healthy."
  }

  $sonarPort = [int]$envMap['SONARQUBE_PORT']
  Write-Host "Checking SonarQube readiness at http://127.0.0.1:$sonarPort/api/system/status (first startup may take 1-2 minutes)..."
  $sonarUp = $false
  for ($i = 0; $i -lt 45; $i++) {
    $status = Get-SonarQubeStatus -Port $sonarPort
    if ($null -ne $status -and $status.status -eq 'UP') {
      Write-Host "SonarQube is UP (version $($status.version))."
      $sonarUp = $true
      break
    }
    Start-Sleep -Seconds 3
  }

  if (-not $sonarUp) {
    Write-Warning "SonarQube container started, but /api/system/status did not report UP yet. Check progress via infra-logs.ps1 -Service sonarqube and infra-status.ps1."
  }
} finally {
  Pop-Location
}

