<#
.SYNOPSIS
    detection-lab runner for Windows (PowerShell 5.1+). Same verbs as the Makefile.
.EXAMPLE
    ./lab.ps1 up
    ./lab.ps1 report
    ./lab.ps1 logs victim
#>
[CmdletBinding()]
param(
    [Parameter(Position = 0)]
    [ValidateSet('help', 'up', 'down', 'report', 'check', 'logs', 'status', 'clean', 'test', 'lint')]
    [string]$Verb = 'help',

    [Parameter(Position = 1)]
    [string]$Service = ''
)

$ErrorActionPreference = 'Stop'
Set-Location -Path $PSScriptRoot

function Invoke-Compose {
    param([string[]]$Arguments)
    & docker compose @Arguments
    if ($LASTEXITCODE -ne 0) { throw "docker compose $($Arguments -join ' ') failed ($LASTEXITCODE)" }
}

function Get-Python {
    foreach ($name in 'python', 'py') {
        if (Get-Command $name -ErrorAction SilentlyContinue) { return $name }
    }
    throw 'Python 3.10+ is needed for check/test/lint.'
}

switch ($Verb) {
    'help' {
        @'
  ./lab.ps1 up              build images and start the lab in the background
  ./lab.ps1 down            stop the lab (keeps volumes, so logs survive)
  ./lab.ps1 report          run the analyst job: reports/lab-report.{md,html,json}
  ./lab.ps1 check           assert every detection fired (what CI runs)
  ./lab.ps1 logs [service]  follow logs
  ./lab.ps1 status          show containers and health
  ./lab.ps1 clean           stop the lab, delete its volumes and generated reports
  ./lab.ps1 test            unit tests for the helper scripts
  ./lab.ps1 lint            ruff + mypy + compose validation
'@ | Write-Output
    }
    'up' {
        Invoke-Compose @('up', '-d', '--build')
        Write-Output 'Lab is up. Give it ~4 minutes of traffic, then: ./lab.ps1 report'
    }
    'down' { Invoke-Compose @('down') }
    'report' {
        New-Item -ItemType Directory -Force -Path reports | Out-Null
        Invoke-Compose @('--profile', 'tools', 'build', 'analyst')
        Invoke-Compose @('--profile', 'tools', 'run', '--rm', 'analyst')
    }
    'check' {
        $py = Get-Python
        & $py tests/check_lab.py reports/lab-report.json
        exit $LASTEXITCODE
    }
    'logs' {
        $logArgs = @('logs', '-f', '--tail=100')
        if ($Service) { $logArgs += $Service }
        Invoke-Compose $logArgs
    }
    'status' { Invoke-Compose @('ps') }
    'clean' {
        Invoke-Compose @('--profile', 'tools', 'down', '-v', '--remove-orphans')
        Get-ChildItem -Path reports -Force | Where-Object { $_.Name -ne '.gitkeep' } |
            Remove-Item -Recurse -Force
    }
    'test' {
        $py = Get-Python
        & $py -m unittest discover -s tests -t . -v
        exit $LASTEXITCODE
    }
    'lint' {
        $py = Get-Python
        & $py -m ruff check .
        if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
        & $py -m mypy
        if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
        Invoke-Compose @('--profile', 'tools', 'config', '-q')
    }
}
