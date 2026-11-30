<#
.SYNOPSIS
    Downloads Lenovo update catalogs and all referenced package descriptors
    into a local corpus used for offline parser and rule-engine tests.

.DESCRIPTION
    For every MTM/OS pair the catalog https://download.lenovo.com/catalog/<MTM>_<OS>.xml
    is fetched. Missing catalogs (HTTP 404) are skipped. Each descriptor is
    downloaded once (deduplicated by URL) and its SHA-256 is compared with the
    catalog checksum. A summary is written to <OutDir>\index.csv.
#>
param(
    [Parameter(Mandatory)] [string[]] $Mtm,
    [string[]] $Os = @('Win10', 'Win11'),
    [string] $OutDir = (Join-Path $PSScriptRoot '..\testdata\corpus'),
    [int] $ThrottleLimit = 16
)

$ErrorActionPreference = 'Stop'
$catDir  = Join-Path $OutDir 'catalogs'
$descDir = Join-Path $OutDir 'descriptors'
New-Item -ItemType Directory -Force $catDir, $descDir | Out-Null

$rows = [System.Collections.Generic.List[object]]::new()

foreach ($m in $Mtm) {
    foreach ($o in $Os) {
        $name = "${m}_${o}.xml"
        $url  = "https://download.lenovo.com/catalog/$name"
        $path = Join-Path $catDir $name
        try {
            Invoke-WebRequest -Uri $url -OutFile $path -UseBasicParsing | Out-Null
        } catch {
            Write-Host "skip $name ($($_.Exception.Response.StatusCode.value__))"
            continue
        }
        [xml] $cat = Get-Content -Raw -LiteralPath $path
        foreach ($p in $cat.packages.package) {
            $rows.Add([pscustomobject]@{
                Mtm = $m; Os = $o
                Url = $p.location.Trim()
                Category = $p.category
                Sha256 = $p.checksum.'#text'
            })
        }
        Write-Host ("{0}: {1} packages" -f $name, @($cat.packages.package).Count)
    }
}

$unique = $rows | Sort-Object Url -Unique
$results = $unique | ForEach-Object -ThrottleLimit $ThrottleLimit -Parallel {
    $file = Join-Path $using:descDir ([IO.Path]::GetFileName($_.Url))
    $status = 'ok'
    try {
        if (-not (Test-Path -LiteralPath $file)) {
            Invoke-WebRequest -Uri $_.Url -OutFile $file -UseBasicParsing | Out-Null
        }
        $hash = (Get-FileHash -LiteralPath $file -Algorithm SHA256).Hash
        if ($_.Sha256 -and $hash -ne $_.Sha256.ToUpperInvariant()) { $status = 'hash-mismatch' }
    } catch {
        $status = "error: $($_.Exception.Message)"
    }
    [pscustomobject]@{ Url = $_.Url; Status = $status }
}

$statusByUrl = @{}
foreach ($r in $results) { $statusByUrl[$r.Url] = $r.Status }
$rows | ForEach-Object { $_ | Add-Member Status $statusByUrl[$_.Url] -PassThru } |
    Export-Csv -LiteralPath (Join-Path $OutDir 'index.csv')

$results | Group-Object Status | ForEach-Object { Write-Host ("{0}: {1}" -f $_.Name, $_.Count) }
