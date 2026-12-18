<#
.SYNOPSIS
    Quick check of Microsoft's WSUS offline scan file (wsusscn2.cab). Runs every 5 minutes.

.DESCRIPTION
    Sends a HEAD request (no download) to Microsoft's published link for wsusscn2.cab and
    reads Last-Modified, Content-Length, ETag and which CDN edge answered.

    Outputs (paths relative to the repo root):
      modifications.csv   - one row each time a new file modification date/time is seen
      failures.csv        - one row per failed check, or per stale CDN edge (older copy served)
      $env:LAST_CHECK_FILE (default last-check.json) - the latest successful check, overwritten
                            each run. The workflow keeps it on the 'status' branch so routine
                            checks never add commits to main.

    When a new modification is recorded and GITHUB_OUTPUT is set, writes changed=true so the
    workflow runs the full analysis (download, hash, signature, update list diff).

    A modification is recorded only when Last-Modified is newer than any value already in
    modifications.csv, so a stale CDN edge cannot create a false change.
#>

$ErrorActionPreference = 'Stop'
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

$SourceUrl     = 'https://go.microsoft.com/fwlink/?LinkID=74689'
$Root          = Split-Path -Parent $MyInvocation.MyCommand.Path
$ModsLog       = Join-Path $Root 'modifications.csv'
$FailLog       = Join-Path $Root 'failures.csv'
$LastCheckFile = if ($env:LAST_CHECK_FILE) { $env:LAST_CHECK_FILE } else { Join-Path $Root 'last-check.json' }
$CheckedUtc    = [DateTime]::UtcNow

function Format-Utc([DateTime]$d)   { $d.ToString('yyyy-MM-ddTHH:mm:ssZ') }
function Format-Local([DateTime]$d) { $d.ToLocalTime().ToString('yyyy-MM-dd HH:mm:ss zzz') }

function Get-ScanCabHeaders {
    param([string]$Url)
    $lastError = $null
    foreach ($attempt in 1..2) {
        try {
            $sw = [Diagnostics.Stopwatch]::StartNew()
            $r  = Invoke-WebRequest -Method Head -UseBasicParsing -Uri $Url -TimeoutSec 60
            $sw.Stop()
            # Windows PowerShell 5.1 returns header strings; PowerShell 7 returns string arrays,
            # and puts content headers on the content object.
            $hdr = {
                param($n)
                $v = @($r.Headers[$n]) -join ','
                if (-not $v -and $r.BaseResponse.Content) {
                    $ch = $r.BaseResponse.Content.Headers
                    switch ($n) {
                        'Content-Length' { $v = [string]$ch.ContentLength }
                        'Last-Modified'  { if ($ch.LastModified) { $v = $ch.LastModified.UtcDateTime.ToString('R') } }
                    }
                }
                $v
            }
            $resolved = if ($r.BaseResponse.PSObject.Properties['ResponseUri']) { $r.BaseResponse.ResponseUri } else { $r.BaseResponse.RequestMessage.RequestUri }
            return [pscustomobject]@{
                StatusCode    = [int]$r.StatusCode
                ResolvedUrl   = [string]$resolved
                LastModified  = [DateTime]::Parse((& $hdr 'Last-Modified'), [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::AdjustToUniversal -bor [Globalization.DateTimeStyles]::AssumeUniversal)
                ContentLength = [int64](& $hdr 'Content-Length')
                ETag          = & $hdr 'ETag'
                EdgeServer    = & $hdr 'X-Served-By'
                CacheStatus   = & $hdr 'X-Cache'
                AgeSeconds    = & $hdr 'Age'
                ElapsedMs     = $sw.ElapsedMilliseconds
            }
        } catch {
            $lastError = $_.Exception.Message
            if ($attempt -eq 1) { Start-Sleep -Seconds 20 }
        }
    }
    throw $lastError
}

function Add-Failure([string]$result, [string]$message, $h) {
    [pscustomobject][ordered]@{
        CheckedUtc      = Format-Utc $CheckedUtc
        CheckedLocal    = Format-Local $CheckedUtc
        Result          = $result
        StatusCode      = if ($h) { $h.StatusCode } else { '' }
        LastModifiedUtc = if ($h) { Format-Utc $h.LastModified } else { '' }
        ContentLength   = if ($h) { $h.ContentLength } else { '' }
        EdgeServer      = if ($h) { $h.EdgeServer } else { '' }
        Detail          = $message -replace '[\r\n]+', ' '
    } | Export-Csv -Path $FailLog -Append -NoTypeInformation -Encoding UTF8
}

# The previous status (the workflow restores it from the status branch) supplies
# LastSuccessUtc and the last known file details when this check fails.
$prevStatus = $null
if (Test-Path $LastCheckFile) {
    try { $prevStatus = Get-Content $LastCheckFile -Raw | ConvertFrom-Json } catch { }
}

try {
    $h = Get-ScanCabHeaders -Url $SourceUrl
} catch {
    $msg = $_.Exception.Message -replace '[\r\n]+', ' '
    Add-Failure 'Error' $msg $null
    $lastSuccess = ''
    if ($prevStatus) {
        $lastSuccess = if ($prevStatus.PSObject.Properties['LastSuccessUtc']) { $prevStatus.LastSuccessUtc }
                       else { $prevStatus.CheckedUtc }   # older format: only successes were written
    }
    [ordered]@{
        Success         = $false
        CheckedUtc      = Format-Utc $CheckedUtc
        CheckedLocal    = Format-Local $CheckedUtc
        Result          = 'Error'
        Error           = $msg
        LastSuccessUtc  = $lastSuccess
        # Last known file details, from the last successful check
        LastModifiedUtc = if ($prevStatus) { $prevStatus.LastModifiedUtc } else { '' }
        ContentLength   = if ($prevStatus) { $prevStatus.ContentLength } else { '' }
        ETag            = if ($prevStatus) { $prevStatus.ETag } else { '' }
    } | ConvertTo-Json | Set-Content -Path $LastCheckFile -Encoding UTF8
    if ($env:GITHUB_OUTPUT) { 'changed=false' | Add-Content -Path $env:GITHUB_OUTPUT }
    Write-Host "Check failed: $msg"
    exit 0   # the failure is logged; let the workflow commit it
}

$mods = @()
if (Test-Path $ModsLog) { $mods = @(Import-Csv $ModsLog) }

$result = 'OK'
$note   = ''
if ($mods.Count -eq 0) {
    $note = 'Initial observation (tracking started; not necessarily the release time)'
} else {
    $last  = $mods[-1]
    $maxLm = ($mods | ForEach-Object { [DateTime]::Parse($_.LastModifiedUtc, $null, [Globalization.DateTimeStyles]::AdjustToUniversal) } | Measure-Object -Maximum).Maximum
    if ($h.LastModified -gt $maxLm) {
        $note = 'New file modification date/time'
    } elseif ($h.LastModified -lt $maxLm) {
        $result = 'StaleEdge'
        Add-Failure 'StaleEdge' "Edge served an older copy than $(Format-Utc $maxLm)" $h
    } elseif ($h.ContentLength -ne [int64]$last.ContentLength -or $h.ETag -ne $last.ETag) {
        $note = 'Same Last-Modified but size or ETag changed'
    }
}

$newMod = [bool]$note
if ($newMod) {
    $prev = if ($mods.Count -gt 0) { $mods[-1] } else { $null }
    [pscustomobject][ordered]@{
        LastModifiedUtc       = Format-Utc $h.LastModified
        LastModifiedLocal     = Format-Local $h.LastModified
        FirstSeenUtc          = Format-Utc $CheckedUtc
        DetectionLagHours     = [math]::Round(($CheckedUtc - $h.LastModified).TotalHours, 2)
        ContentLength         = $h.ContentLength
        SizeMB                = [math]::Round($h.ContentLength / 1MB, 1)
        ETag                  = $h.ETag
        PreviousLastModified  = if ($prev) { $prev.LastModifiedUtc } else { '' }
        PreviousContentLength = if ($prev) { $prev.ContentLength } else { '' }
        Note                  = $note
    } | Export-Csv -Path $ModsLog -Append -NoTypeInformation -Encoding UTF8
}

[ordered]@{
    Success         = $true
    CheckedUtc      = Format-Utc $CheckedUtc
    CheckedLocal    = Format-Local $CheckedUtc
    Result          = $result
    Error           = ''
    LastSuccessUtc  = Format-Utc $CheckedUtc
    StatusCode      = $h.StatusCode
    LastModifiedUtc = Format-Utc $h.LastModified
    ContentLength   = $h.ContentLength
    ETag            = $h.ETag
    EdgeServer      = $h.EdgeServer
    CacheStatus     = $h.CacheStatus
    AgeSeconds      = $h.AgeSeconds
    ElapsedMs       = $h.ElapsedMs
    ResolvedUrl     = $h.ResolvedUrl
    NewModification = $newMod
} | ConvertTo-Json | Set-Content -Path $LastCheckFile -Encoding UTF8

if ($env:GITHUB_OUTPUT) { "changed=$($newMod.ToString().ToLower())" | Add-Content -Path $env:GITHUB_OUTPUT }
Write-Host "Result=$result LastModified=$(Format-Utc $h.LastModified) NewModification=$newMod Edge=$($h.EdgeServer)"
