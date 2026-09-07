# Forward-SysmonToSplunk.ps1
# Polls Sysmon Operational log and forwards new events to Splunk HEC.
#
# Lab context: Windows 11 ARM64 (UTM/QEMU on Apple Silicon) cannot use the
# standard Splunk Universal Forwarder (no ARM64 build exists), so this script
# substitutes for it, run on a 2-minute interval via Windows Scheduled Task.
#
# Known fixes baked into this version (see project debugging log for full story):
#   - No manual epoch 'time' field in the payload. An earlier version computed
#     Unix time via `Get-Date -UFormat %s`, which introduced a ~9 hour offset
#     on this system (UTC-vs-local ambiguity in .NET DateTime handling under
#     PowerShell 5.1). Letting Splunk parse the embedded XML SystemTime
#     attribute natively (via the XmlWinEventLog sourcetype) avoids this
#     entirely and is the more reliable approach.
#
# SETUP — required before first run:
#   This script reads the HEC token from the SPLUNK_HEC_TOKEN environment
#   variable rather than hardcoding it, since this repo is public. Set it
#   once (per machine/user) before running or scheduling this script:
#
#     [System.Environment]::SetEnvironmentVariable('SPLUNK_HEC_TOKEN', '<your-token-here>', 'User')
#
#   Then restart any open PowerShell session (or the Scheduled Task service)
#   so the new variable is picked up. Get/regenerate your token in Splunk
#   under Settings > Data Inputs > HTTP Event Collector.

# --- Trust self-signed cert (PowerShell 5.1 compatible; no -SkipCertificateCheck flag exists in 5.1) ---
add-type @"
using System.Net;
using System.Security.Cryptography.X509Certificates;
public class TrustAllCertsPolicy : ICertificatePolicy {
    public bool CheckValidationResult(
        ServicePoint srvPoint, X509Certificate certificate,
        WebRequest request, int certificateProblem) {
        return true;
    }
}
"@
[System.Net.ServicePointManager]::CertificatePolicy = New-Object TrustAllCertsPolicy
[System.Net.ServicePointManager]::SecurityProtocol = [System.Net.SecurityProtocolType]::Tls12

# --- Configuration ---
$hecUrl = "https://192.168.100.35:8088/services/collector"   # Mac host running Splunk, bridged network
$hecToken = $env:SPLUNK_HEC_TOKEN
$logName = "Microsoft-Windows-Sysmon/Operational"
$stateFile = "C:\Tools\Sysmon\last_record_id.txt"
$computerName = $env:COMPUTERNAME

if ([string]::IsNullOrWhiteSpace($hecToken)) {
    Write-Error "SPLUNK_HEC_TOKEN environment variable is not set. See header comment for setup instructions."
    exit 1
}

$headers = @{ "Authorization" = "Splunk $hecToken" }

# --- Determine starting point (avoids re-sending already-forwarded events) ---
if (Test-Path $stateFile) {
    $lastRecordId = [int64](Get-Content $stateFile -Raw)
} else {
    $lastRecordId = 0
}

# --- Get new events since last run ---
try {
    $events = Get-WinEvent -LogName $logName -MaxEvents 500 -ErrorAction Stop |
               Where-Object { $_.RecordId -gt $lastRecordId } |
               Sort-Object RecordId
} catch {
    Write-Host "No events found or error reading log: $_"
    $events = @()
}

if ($events.Count -eq 0) {
    Write-Host "No new events to forward."
    exit
}

Write-Host "Forwarding $($events.Count) new Sysmon events..."

foreach ($event in $events) {
    # NOTE: deliberately no 'time' field here - see header comment.
    $payload = @{
        host       = $computerName
        sourcetype = "XmlWinEventLog:Microsoft-Windows-Sysmon/Operational"
        index      = "sysmon-logs"
        event      = $event.ToXml()
    } | ConvertTo-Json -Depth 5 -Compress

    try {
        Invoke-RestMethod -Uri $hecUrl -Method Post -Headers $headers -Body $payload | Out-Null
    } catch {
        Write-Host "Failed to send event RecordId $($event.RecordId): $_"
    }
}

# --- Save progress ---
$maxRecordId = ($events | Measure-Object -Property RecordId -Maximum).Maximum
Set-Content -Path $stateFile -Value $maxRecordId

Write-Host "Done. Last RecordId forwarded: $maxRecordId"
