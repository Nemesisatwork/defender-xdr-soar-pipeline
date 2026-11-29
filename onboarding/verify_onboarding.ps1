<#
.SYNOPSIS
    Validates local Microsoft Defender for Endpoint (MDE) onboarding and sensor readiness.
.DESCRIPTION
    Checks the Windows Defender Advanced Threat Protection (Sense) service state,
    registry onboarding flag, and Microsoft Defender Antivirus real-time protection status,
    emitting a clean JSON status object for pilot deployment verification.
#>

[CmdletBinding()]
param(
    # Tunable parameters
    [string]$SenseServiceName = "Sense",
    [string]$OnboardingRegPath = "HKLM:\SOFTWARE\Microsoft\Windows Advanced Threat Protection\Status",
    [string]$OnboardingValueName = "OnboardingState",
    [int]$ExpectedOnboardingState = 1,
    [string]$OutputPath = ""
)

$ErrorActionPreference = "Stop"

function Get-SenseServiceStatus {
    param([string]$ServiceName)
    $svc = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
    if ($null -eq $svc) {
        return @{ Installed = $false; Status = "NotInstalled" }
    }
    return @{ Installed = $true; Status = $svc.Status.ToString() }
}

function Get-OnboardingFlag {
    param([string]$RegPath, [string]$ValueName)
    if (-not (Test-Path $RegPath)) {
        return @{ Present = $false; Value = $null }
    }
    $props = Get-ItemProperty -Path $RegPath -Name $ValueName -ErrorAction SilentlyContinue
    if ($null -eq $props) {
        return @{ Present = $false; Value = $null }
    }
    return @{ Present = $true; Value = $props.$ValueName }
}

$sense = Get-SenseServiceStatus -ServiceName $SenseServiceName
$onboarding = Get-OnboardingFlag -RegPath $OnboardingRegPath -ValueName $OnboardingValueName

$mpStatus = $null
if (Get-Command Get-MpComputerStatus -ErrorAction SilentlyContinue) {
    try {
        $mp = Get-MpComputerStatus
        $mpStatus = @{
            AMServiceEnabled         = $mp.AMServiceEnabled
            RealTimeProtectionEnabled = $mp.RealTimeProtectionEnabled
            AntivirusSignatureVersion = $mp.AntivirusSignatureVersion
        }
    } catch {
        $mpStatus = $null
    }
}

$isReady = ($sense.Installed -and $sense.Status -eq "Running" -and $onboarding.Present -and $onboarding.Value -eq $ExpectedOnboardingState)

$report = [ordered]@{
    ComputerName = $env:COMPUTERNAME
    TimestampUtc = (Get-Date).ToUniversalTime().ToString("o")
    ReadyForSoar = $isReady
    SenseService = $sense
    Onboarding   = $onboarding
    DefenderAV   = $mpStatus
}

$json = $report | ConvertTo-Json -Depth 4
if ($OutputPath -ne "") {
    $json | Out-File -FilePath $OutputPath -Encoding utf8
}
Write-Output $json
exit ([int](-not $isReady))
