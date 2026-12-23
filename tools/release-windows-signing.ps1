# Run only on ephemeral Windows release runners.
$ErrorActionPreference = 'Stop'
$certificate = Join-Path $env:RUNNER_TEMP 'signing.pfx'
try {
    [IO.File]::WriteAllBytes($certificate, [Convert]::FromBase64String($env:WINDOWS_PFX))
    $password = ConvertTo-SecureString $env:WINDOWS_PFX_PASSWORD -AsPlainText -Force
    $identity = @(Import-PfxCertificate -FilePath $certificate -Password $password -CertStoreLocation Cert:\CurrentUser\My |
        Where-Object { $_.HasPrivateKey })
    if ($identity.Count -ne 1) { throw 'Expected one Windows signing identity' }
    $tool = Get-ChildItem "${env:ProgramFiles(x86)}\Windows Kits\10\bin\*\x64\signtool.exe" |
        Sort-Object FullName -Descending | Select-Object -First 1
    if (!$tool) { throw 'Missing Windows SDK SignTool' }
    $tool.DirectoryName >> $env:GITHUB_PATH
    "WINDOWS_CERTIFICATE=$($identity[0].Thumbprint)" >> $env:GITHUB_ENV
} finally {
    Remove-Item $certificate -Force -ErrorAction SilentlyContinue
}
