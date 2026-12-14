param(
    [Parameter(Mandatory = $true)]
    [string]$Path
)

$signature = Get-AuthenticodeSignature -LiteralPath $Path
[pscustomobject]@{
    Status = [string]$signature.Status
    Subject = if ($null -eq $signature.SignerCertificate) { "" } else { [string]$signature.SignerCertificate.Subject }
} | ConvertTo-Json -Compress
