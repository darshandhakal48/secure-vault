Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Get-SecureVaultRepoRoot {
  return (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
}

function Ensure-DockerInPath {
  if (Get-Command docker -ErrorAction SilentlyContinue) {
    return
  }

  $candidates = @(
    (Join-Path $env:USERPROFILE 'AppData\Local\Programs\DockerDesktop\resources\bin'),
    'C:\Program Files\Docker\Docker\resources\bin'
  )

  foreach ($dir in $candidates) {
    if (Test-Path (Join-Path $dir 'docker.exe')) {
      $env:PATH = "$dir;$env:PATH"
      return
    }
  }

  throw 'Docker CLI was not found on PATH or standard Docker Desktop locations.'
}

function Assert-DockerRunning {
  Ensure-DockerInPath
  $null = docker info --format '{{.ServerVersion}}' 2>&1
  if ($LASTEXITCODE -ne 0) {
    throw 'Docker Desktop engine is not running. Start Docker Desktop and wait until it reports ready.'
  }
}

function Read-DotEnvMap {
  param([Parameter(Mandatory)][string]$RepoRoot)

  $envPath = Join-Path $RepoRoot '.env'
  if (-not (Test-Path $envPath)) {
    throw "Missing `.env` at `$envPath`. Copy `.env.example` to `.env` and replace placeholder secrets first."
  }

  $map = @{}
  foreach ($line in Get-Content -Path $envPath) {
    $trimmed = $line.Trim()
    if ([string]::IsNullOrWhiteSpace($trimmed) -or $trimmed.StartsWith('#')) {
      continue
    }
    $eqIndex = $trimmed.IndexOf('=')
    if ($eqIndex -lt 1) {
      continue
    }
    $key = $trimmed.Substring(0, $eqIndex).Trim()
    $value = $trimmed.Substring($eqIndex + 1).Trim()
    $map[$key] = $value
  }
  return $map
}

function Assert-RequiredInfraEnv {
  param([Parameter(Mandatory)][hashtable]$EnvMap)

  $requiredKeys = @(
    'POSTGRES_IMAGE',
    'POSTGRES_SUPERUSER',
    'POSTGRES_SUPERUSER_PASSWORD',
    'POSTGRES_USER',
    'POSTGRES_PASSWORD',
    'POSTGRES_DB',
    'POSTGRES_PORT',
    'SONARQUBE_IMAGE',
    'SONARQUBE_DB_USER',
    'SONARQUBE_DB_PASSWORD',
    'SONARQUBE_DB_NAME',
    'SONARQUBE_PORT'
  )

  foreach ($key in $requiredKeys) {
    if (-not $EnvMap.ContainsKey($key) -or [string]::IsNullOrWhiteSpace($EnvMap[$key])) {
      throw "Missing required environment variable `$key` in `.env`."
    }
    if ($EnvMap[$key].StartsWith('REPLACE_WITH_')) {
      throw "Environment variable `$key` in `.env` still contains a placeholder value."
    }
  }
}

function Get-SonarQubeStatus {
  param([int]$Port = 9000)

  try {
    $resp = Invoke-RestMethod -Uri "http://127.0.0.1:$Port/api/system/status" -TimeoutSec 3
    return $resp
  } catch {
    return $null
  }
}

