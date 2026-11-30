<#
.SYNOPSIS
    Summarizes the descriptor corpus: element paths, rule nodes and their
    children, attribute value distributions and signature details.
    Output is plain text intended for docs/descriptor-format.md research.
#>
param(
    [string] $CorpusDir = (Join-Path $PSScriptRoot '..\testdata\corpus')
)

$ErrorActionPreference = 'Stop'
$ruleContainers = 'DetectInstall', 'Dependencies', 'DetectVersion', 'SeverityOverride'

$paths      = @{}   # element path (outside rule trees) -> count
$ruleNodes  = @{}   # rule node -> count
$ruleKids   = @{}   # "rule node/child" -> count
$attrValues = @{}   # "element@attr" -> value -> count
$sigAlgs    = @{}
$certs      = @{}
$rootTags   = @{}
$pi         = @{}

function Add-Count($table, $key) { $table[$key] = 1 + [int]$table[$key] }

function Walk-Rule($node) {
    foreach ($c in $node.ChildNodes) {
        if ($c.NodeType -ne 'Element') { continue }
        Add-Count $ruleNodes $c.LocalName
        if ($c.LocalName -in 'And', 'Or', 'Not') { Walk-Rule $c; continue }
        foreach ($k in $c.ChildNodes) {
            if ($k.NodeType -eq 'Element') { Add-Count $ruleKids "$($c.LocalName)/$($k.LocalName)" }
        }
        foreach ($a in $c.Attributes) { Add-Count $ruleKids "$($c.LocalName)@$($a.Name)" }
    }
}

function Walk-Doc($node, $path) {
    foreach ($c in $node.ChildNodes) {
        if ($c.NodeType -ne 'Element') { continue }
        $p = "$path/$($c.LocalName)"
        if ($c.NamespaceURI -like '*xmldsig*') { continue }
        Add-Count $paths $p
        foreach ($a in $c.Attributes) {
            $key = "$($c.LocalName)@$($a.Name)"
            if (-not $attrValues[$key]) { $attrValues[$key] = @{} }
            Add-Count $attrValues[$key] $a.Value
        }
        if ($c.LocalName -in $ruleContainers) { Walk-Rule $c } else { Walk-Doc $c $p }
    }
}

$files = Get-ChildItem (Join-Path $CorpusDir 'descriptors') -Filter *.xml
foreach ($f in $files) {
    $doc = [xml]::new()
    $doc.PreserveWhitespace = $true
    try { $doc.Load($f.FullName) } catch { Write-Host "PARSE ERROR $($f.Name): $_"; continue }
    Add-Count $rootTags $doc.DocumentElement.LocalName
    foreach ($n in $doc.ChildNodes) { if ($n.NodeType -eq 'ProcessingInstruction') { Add-Count $pi "$($n.Name) $($n.Value)" } }
    Walk-Doc $doc ''
    $sig = $doc.GetElementsByTagName('Signature', 'http://www.w3.org/2000/09/xmldsig#')
    if ($sig.Count -eq 0) { Add-Count $sigAlgs '(none)'; continue }
    $sm = $sig[0].GetElementsByTagName('SignatureMethod', 'http://www.w3.org/2000/09/xmldsig#')[0].Algorithm
    $dm = $sig[0].GetElementsByTagName('DigestMethod', 'http://www.w3.org/2000/09/xmldsig#')[0].Algorithm
    Add-Count $sigAlgs "$sm | $dm"
    $certB64 = $sig[0].GetElementsByTagName('X509Certificate', 'http://www.w3.org/2000/09/xmldsig#')
    if ($certB64.Count -gt 0) {
        $cert = [System.Security.Cryptography.X509Certificates.X509Certificate2]::new([Convert]::FromBase64String($certB64[0].InnerText))
        Add-Count $certs ("{0} | issuer={1} | {2:yyyy-MM-dd}..{3:yyyy-MM-dd} | thumb={4}" -f $cert.Subject, $cert.Issuer, $cert.NotBefore, $cert.NotAfter, $cert.Thumbprint)
    }
}

function Show($title, $table) {
    "`n=== $title ==="
    $table.GetEnumerator() | Sort-Object Value -Descending | ForEach-Object { "{0,6}  {1}" -f $_.Value, $_.Key }
}

"Descriptors: $($files.Count)"
Show 'Root elements' $rootTags
Show 'Processing instructions' $pi
Show 'Element paths (outside rule trees)' $paths
Show 'Rule nodes' $ruleNodes
Show 'Rule node children / attributes' $ruleKids
"`n=== Attribute values (top 15 each) ==="
foreach ($k in ($attrValues.Keys | Sort-Object)) {
    $vals = $attrValues[$k].GetEnumerator() | Sort-Object Value -Descending | Select-Object -First 15 |
        ForEach-Object { "$($_.Key)=$($_.Value)" }
    "{0}: {1}{2}" -f $k, ($vals -join ', '), $(if ($attrValues[$k].Count -gt 15) { " ... ($($attrValues[$k].Count) distinct)" })
}
Show 'Signature algorithms' $sigAlgs
Show 'Signing certificates' $certs
