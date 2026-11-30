<#
.SYNOPSIS
    Verifies the enveloped XMLDSig of every descriptor in the corpus with
    .NET SignedXml (reference implementation to compare the Rust verifier against).
    Must run in Windows PowerShell 5.1 (System.Security assembly).
#>
param(
    [string] $CorpusDir = (Join-Path $PSScriptRoot '..\testdata\corpus'),
    [string] $OutCsv = (Join-Path $PSScriptRoot '..\testdata\corpus\signatures.csv')
)

$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Security

$rows = foreach ($f in Get-ChildItem (Join-Path $CorpusDir 'descriptors') -Filter *.xml) {
    $doc = New-Object System.Xml.XmlDocument
    $doc.PreserveWhitespace = $true
    $doc.Load($f.FullName)
    $sigNode = $doc.GetElementsByTagName('Signature', 'http://www.w3.org/2000/09/xmldsig#')
    $result = 'no-signature'
    $chain = ''
    if ($sigNode.Count -gt 0) {
        $signed = New-Object System.Security.Cryptography.Xml.SignedXml($doc)
        $signed.LoadXml([System.Xml.XmlElement]$sigNode[0])
        $cert = $null
        foreach ($clause in $signed.KeyInfo) {
            if ($clause -is [System.Security.Cryptography.Xml.KeyInfoX509Data]) { $cert = $clause.Certificates[0] }
        }
        try {
            $ok = $signed.CheckSignature($cert, $true)   # signature only, no chain/time check
            $result = if ($ok) { 'valid' } else { 'INVALID' }
        } catch { $result = "error: $($_.Exception.Message)" }
        if ($cert) {
            $ch = New-Object System.Security.Cryptography.X509Certificates.X509Chain
            $ch.ChainPolicy.RevocationMode = 'NoCheck'
            $ch.ChainPolicy.VerificationFlags = 'IgnoreNotTimeValid'
            $chainOk = $ch.Build($cert)
            $root = $ch.ChainElements[$ch.ChainElements.Count - 1].Certificate.Subject
            $chain = "{0}; root={1}" -f $chainOk, $root
        }
    }
    [pscustomobject]@{ File = $f.Name; Signature = $result; Chain = $chain }
}

$rows | Export-Csv -NoTypeInformation -Path $OutCsv
$rows | Group-Object Signature | ForEach-Object { "{0}: {1}" -f $_.Name, $_.Count }
$rows | Group-Object Chain | ForEach-Object { "chain {0}: {1}" -f $_.Name, $_.Count }
