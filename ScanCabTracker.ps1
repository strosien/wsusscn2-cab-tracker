<#
.SYNOPSIS
    Hourly tracker for Microsoft's WSUS offline scan file (wsusscn2.cab).

.DESCRIPTION
    Sends a HEAD request (no download) to Microsoft's published link for wsusscn2.cab
    and records the server's Last-Modified, Content-Length and ETag.

    Writes two CSV logs next to this script:
      checks.csv         - one row per run (every check, success or failure)
      modifications.csv  - one row each time a new file modification date/time is seen

    A modification is recorded only when Last-Modified is newer than any value already
    in modifications.csv, so a stale CDN edge serving an older copy will not create
    false "changes" (it is flagged as StaleEdge in checks.csv instead). A same-date
    change in size or ETag is also recorded.
#>

$ErrorActionPreference = 'Stop'
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

$SourceUrl  = 'https://go.microsoft.com/fwlink/?LinkID=74689'
$Root       = Split-Path -Parent $MyInvocation.MyCommand.Path
$ChecksLog  = Join-Path $Root 'checks.csv'
$ModsLog    = Join-Path $Root 'modifications.csv'
$CheckedUtc = [DateTime]::UtcNow

function Get-ScanCabHeaders {
    param([string]$Url)
    $lastError = $null
    foreach ($attempt in 1..2) {
        try {
            $sw = [Diagnostics.Stopwatch]::StartNew()
            $r  = Invoke-WebRequest -Method Head -UseBasicParsing -Uri $Url -TimeoutSec 60
            $sw.Stop()
            # Windows PowerShell 5.1 returns header strings; PowerShell 7 returns string arrays.
            $hdr = { param($n) (@($r.Headers[$n]) -join ',') }
            $resolved = if ($r.BaseResponse.PSObject.Properties['ResponseUri']) { $r.BaseResponse.ResponseUri } else { $r.BaseResponse.RequestMessage.RequestUri }
            $lenText = & $hdr 'Content-Length'
            if (-not $lenText -and $r.BaseResponse.Content) { $lenText = $r.BaseResponse.Content.Headers.ContentLength }
            $lmText = & $hdr 'Last-Modified'
            if (-not $lmText -and $r.BaseResponse.Content) { $lmText = $r.BaseResponse.Content.Headers.LastModified.UtcDateTime.ToString('R') }
            return [pscustomobject]@{
                StatusCode    = [int]$r.StatusCode
                ResolvedUrl   = [string]$resolved
                LastModified  = [DateTime]::Parse($lmText, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::AdjustToUniversal -bor [Globalization.DateTimeStyles]::AssumeUniversal)
                ContentLength = [int64]$lenText
                ETag          = & $hdr 'ETag'
                ElapsedMs     = $sw.ElapsedMilliseconds
            }
        } catch {
            $lastError = $_.Exception.Message
            if ($attempt -eq 1) { Start-Sleep -Seconds 30 }
        }
    }
    throw $lastError
}

function Format-Utc([DateTime]$d) { $d.ToString('yyyy-MM-ddTHH:mm:ssZ') }
function Format-Local([DateTime]$d) { $d.ToLocalTime().ToString('yyyy-MM-dd HH:mm:ss zzz') }

$check = [ordered]@{
    CheckedUtc        = Format-Utc $CheckedUtc
    CheckedLocal      = Format-Local $CheckedUtc
    Result            = ''
    StatusCode        = ''
    LastModifiedUtc   = ''
    ContentLength     = ''
    ETag              = ''
    NewModification   = 'False'
    ElapsedMs         = ''
    ResolvedUrl       = ''
    Error             = ''
}

try {
    $h = Get-ScanCabHeaders -Url $SourceUrl
    $check.Result          = 'OK'
    $check.StatusCode      = $h.StatusCode
    $check.LastModifiedUtc = Format-Utc $h.LastModified
    $check.ContentLength   = $h.ContentLength
    $check.ETag            = $h.ETag
    $check.ElapsedMs       = $h.ElapsedMs
    $check.ResolvedUrl     = $h.ResolvedUrl

    $mods = @()
    if (Test-Path $ModsLog) { $mods = @(Import-Csv $ModsLog) }

    $record = $false
    $note   = ''
    if ($mods.Count -eq 0) {
        $record = $true
        $note   = 'Initial observation (tracking started; not necessarily the release time)'
    } else {
        $last  = $mods[-1]
        $maxLm = ($mods | ForEach-Object { [DateTime]::Parse($_.LastModifiedUtc, $null, [Globalization.DateTimeStyles]::AdjustToUniversal) } | Measure-Object -Maximum).Maximum
        if ($h.LastModified -gt $maxLm) {
            $record = $true
            $note   = 'New file modification date/time'
        } elseif ($h.LastModified -lt $maxLm) {
            $check.Result = 'StaleEdge'
        } elseif ($h.ContentLength -ne [int64]$last.ContentLength -or $h.ETag -ne $last.ETag) {
            $record = $true
            $note   = 'Same Last-Modified but size or ETag changed'
        }
    }

    if ($record) {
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
        $check.NewModification = 'True'
    }
} catch {
    $check.Result = 'Error'
    $check.Error  = ($_.Exception.Message -replace '[\r\n]+', ' ')
}

[pscustomobject]$check | Export-Csv -Path $ChecksLog -Append -NoTypeInformation -Encoding UTF8
