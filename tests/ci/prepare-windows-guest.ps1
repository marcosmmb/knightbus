# Prepare only the downloaded evaluation disk; never modify the runner's OS disk.
$ErrorActionPreference = 'Stop'
$imageUrl = 'https://software-download.microsoft.com/download/pr/20348.169.amd64fre.fe_release_svc_refresh.210806-2348_server_serverdatacentereval_en-us.vhd'
$imageBytes = 10208214528
$minimumOsPartitionBytes = 1GB
$downloadTimeoutSeconds = 900
$root = Join-Path $env:RUNNER_TEMP 'windows-guest'
New-Item -ItemType Directory -Force $root | Out-Null
$image = Join-Path $root 'windows.vhd'
& curl.exe --fail --location --retry 3 --max-time $downloadTimeoutSeconds --output $image $imageUrl
if ($LASTEXITCODE -ne 0 -or (Get-Item $image).Length -ne $imageBytes) { throw 'Evaluation VHD download failed or changed size' }
$baseHash = (Get-FileHash -Algorithm SHA256 $image).Hash
$mounted = $null
try {
    $mounted = Mount-DiskImage -ImagePath $image -Access ReadWrite -PassThru
    $disk = $mounted | Get-Disk
    if ($disk.IsBoot -or $disk.IsSystem) { throw 'Refusing to modify a host boot or system disk' }
    $osRoot = $null
    foreach ($partition in @($disk | Get-Partition | Where-Object Size -gt $minimumOsPartitionBytes)) {
        if (-not $partition.DriveLetter) {
            $partition | Add-PartitionAccessPath -AssignDriveLetter
            $partition = Get-Partition -DiskNumber $disk.Number -PartitionNumber $partition.PartitionNumber
        }
        $candidate = "$($partition.DriveLetter):\"
        if (Test-Path (Join-Path $candidate 'Windows\System32\kernel32.dll')) { $osRoot = $candidate; break }
    }
    if (-not $osRoot) { throw 'No Windows installation found on evaluation disk' }
    $payload = Join-Path $osRoot 'KnightBus'
    New-Item -ItemType Directory -Force $payload | Out-Null
    Copy-Item tests/ci/windows-guest.ps1 $payload
    # This disposable guest has no public listener and contains no account secrets.
    $guestPassword = 'KBus!' + [Guid]::NewGuid().ToString('N')
    $answer = @"
<?xml version="1.0" encoding="utf-8"?>
<unattend xmlns="urn:schemas-microsoft-com:unattend" xmlns:wcm="http://schemas.microsoft.com/WMIConfig/2002/State">
  <settings pass="specialize">
    <component name="Microsoft-Windows-Shell-Setup" processorArchitecture="amd64" publicKeyToken="31bf3856ad364e35" language="neutral" versionScope="nonSxS">
      <ComputerName>KnightBus-CI</ComputerName><TimeZone>UTC</TimeZone>
    </component>
  </settings>
  <settings pass="oobeSystem">
    <component name="Microsoft-Windows-International-Core" processorArchitecture="amd64" publicKeyToken="31bf3856ad364e35" language="neutral" versionScope="nonSxS">
      <InputLocale>en-US</InputLocale><SystemLocale>en-US</SystemLocale><UILanguage>en-US</UILanguage><UserLocale>en-US</UserLocale>
    </component>
    <component name="Microsoft-Windows-Shell-Setup" processorArchitecture="amd64" publicKeyToken="31bf3856ad364e35" language="neutral" versionScope="nonSxS">
      <OOBE><HideEULAPage>true</HideEULAPage><HideOnlineAccountScreens>true</HideOnlineAccountScreens><HideWirelessSetupInOOBE>true</HideWirelessSetupInOOBE><ProtectYourPC>3</ProtectYourPC></OOBE>
      <UserAccounts><AdministratorPassword><Value>$guestPassword</Value><PlainText>true</PlainText></AdministratorPassword></UserAccounts>
      <AutoLogon><Password><Value>$guestPassword</Value><PlainText>true</PlainText></Password><Enabled>true</Enabled><LogonCount>1</LogonCount><Username>Administrator</Username></AutoLogon>
      <FirstLogonCommands><SynchronousCommand wcm:action="add"><Order>1</Order><CommandLine>powershell.exe -NoProfile -ExecutionPolicy Bypass -File C:\KnightBus\windows-guest.ps1</CommandLine><Description>Native KnightBus CI</Description></SynchronousCommand></FirstLogonCommands>
    </component>
  </settings>
</unattend>
"@
    $panther = Join-Path $osRoot 'Windows\Panther'
    New-Item -ItemType Directory -Force $panther | Out-Null
    [IO.File]::WriteAllText((Join-Path $panther 'Unattend.xml'), $answer)
} finally {
    if ($mounted) { Dismount-DiskImage -ImagePath $image }
}
@{ url = $imageUrl; bytes = $imageBytes; sha256 = $baseHash } | ConvertTo-Json | Set-Content (Join-Path $root 'base-image.json')
"WINDOWS_IMAGE_DIR=$root" | Out-File -FilePath $env:GITHUB_ENV -Encoding utf8 -Append
