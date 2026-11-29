[CmdletBinding()]
param()

. (Join-Path $PSScriptRoot 'common.ps1')

$repoRoot = Get-SecureVaultRepoRoot
Write-Host 'Running SecureVault infrastructure preflight and health checks...'

Assert-DockerRunning
$dockerVer = docker --version
$composeVer = docker compose version
Write-Host "[OK] $dockerVer"
Write-Host "[OK] $composeVer"

$envMap = Read-DotEnvMap -RepoRoot $repoRoot
Assert-RequiredInfraEnv -EnvMap $envMap
Write-Host '[OK] .env present with all required infrastructure variables populated (values redacted)'

Push-Location $repoRoot
try {
  docker compose config --quiet
  if ($LASTEXITCODE -ne 0) {
    throw 'docker compose config --quiet failed.'
  }
  Write-Host '[OK] docker-compose.yml passes Compose validation'

  $maxMapCountRaw = wsl -d docker-desktop -- cat /proc/sys/vm/max_map_count 2>$null
  if ($LASTEXITCODE -eq 0 -and [int]$maxMapCountRaw -ge 262144) {
    Write-Host "[OK] WSL2 docker-desktop vm.max_map_count = $maxMapCountRaw (>= 262144)"
  } else {
    Write-Warning "WSL2 docker-desktop vm.max_map_count could not be confirmed >= 262144 (value: $maxMapCountRaw)"
  }

  $portsToCheck = @([int]$envMap['POSTGRES_PORT'], [int]$envMap['SONARQUBE_PORT'])
  foreach ($port in $portsToCheck) {
    $client = [System.Net.Sockets.TcpClient]::new()
    try {
      $task = $client.ConnectAsync('127.0.0.1', $port)
      if ($task.Wait(500) -and $client.Connected) {
        Write-Host "[INFO] 127.0.0.1:$port is accepting TCP connections (expected if SecureVault containers are running)."
      } else {
        Write-Host "[OK] 127.0.0.1:$port is available."
      }
    } catch {
      Write-Host "[OK] 127.0.0.1:$port is available."
    } finally {
      $client.Dispose()
    }
  }

  foreach ($container in @('securevault_app_db', 'securevault_sonarqube_db')) {
    $health = docker inspect --format '{{if .State.Health}}{{.State.Health.Status}}{{else}}{{.State.Status}}{{end}}' $container 2>$null
    if ([string]::IsNullOrWhiteSpace($health)) {
      $health = 'not_created'
    }
    Write-Host "[STATUS] ${container}: $health"
  }

  $sonarPort = [int]$envMap['SONARQUBE_PORT']
  $sonarStatus = Get-SonarQubeStatus -Port $sonarPort
  if ($null -eq $sonarStatus) {
    Write-Host "[STATUS] securevault_sonarqube: HTTP endpoint on port $sonarPort not reachable (container may be stopped or starting)"
  } else {
    Write-Host "[STATUS] securevault_sonarqube: $($sonarStatus.status) (version $($sonarStatus.version))"
  }
} finally {
  Pop-Location
}
