#requires -Version 5.1
<#
.SYNOPSIS
Runs the Pester suite for the N-central compromise hunter.

.DESCRIPTION
Requires Pester 5.x:

    Install-Module Pester -MinimumVersion 5.5.0 -Scope CurrentUser -Force -SkipPublisherCheck

The suite is read-only and uses synthetic fixtures under TestDrive:, so it is
safe to run on a workstation. It does not need administrative rights.

.PARAMETER CI
Emit NUnit XML results to tests/testResults.xml and fail the process on any
failed test.
#>
[CmdletBinding()]
param([switch]$CI)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

$pester = Get-Module -ListAvailable Pester |
    Where-Object { $_.Version.Major -ge 5 } |
    Sort-Object Version -Descending |
    Select-Object -First 1

if (-not $pester) {
    throw 'Pester 5.x is required. Run: Install-Module Pester -MinimumVersion 5.5.0 -Scope CurrentUser -Force -SkipPublisherCheck'
}
Import-Module $pester.Path -Force

$config = New-PesterConfiguration
$config.Run.Path = $PSScriptRoot
$config.Output.Verbosity = 'Detailed'
if ($CI) {
    $config.Run.Exit = $true
    $config.TestResult.Enabled = $true
    $config.TestResult.OutputPath = Join-Path $PSScriptRoot 'testResults.xml'
}

Invoke-Pester -Configuration $config
