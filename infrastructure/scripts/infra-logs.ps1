[CmdletBinding()]
param(
  [ValidateSet('all', 'app_db', 'sonarqube_db', 'sonarqube')]
  [string]$Service = 'all',

  [ValidateRange(1, 2000)]
  [int]$Tail = 100,

  [switch]$Follow
)

. (Join-Path $PSScriptRoot 'common.ps1')

$repoRoot = Get-SecureVaultRepoRoot
Assert-DockerRunning

Push-Location $repoRoot
try {
  $argsList = @('compose', 'logs', '--tail', "$Tail")
  if ($Follow) {
    $argsList += '-f'
  }
  if ($Service -ne 'all') {
    $argsList += $Service
  }
  & docker @argsList
} finally {
  Pop-Location
}

