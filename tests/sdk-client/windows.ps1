# Run the real SDK clients as a disposable ordinary account. Hosted Windows
# runners use the built-in Administrator, which cannot be a network worker.
param(
    [string]$Binaries,
    [string]$Include,
    [string]$DesktopInstaller,
    [switch]$TestDesktopInstall,
    [string]$Python = 'python',
    [string]$Fixture,
    [string]$ExpectedSid,
    [switch]$Worker
)
$ErrorActionPreference = 'Stop'
$startupSeconds = 30
$pollMilliseconds = 100
$shutdownMilliseconds = 10000
$testMilliseconds = 120000
# Keep the account name below the Windows 20-character limit.
$accountTagLength = 12
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = [Security.Principal.WindowsPrincipal]::new($identity)
$administrator = [Security.Principal.WindowsBuiltInRole]::Administrator
if ($Worker) {
    if ($identity.User.Value -ne $ExpectedSid -or $principal.IsInRole($administrator)) {
        throw 'SDK fixture must run as its ordinary, non-administrator account'
    }
    $env:TEMP = $Fixture
    $env:TMP = $Fixture
    $endpoint = '\\.\pipe\kb-sdk-' + [Guid]::NewGuid().ToString('N')
    $cli = Join-Path $Fixture 'knightbus.exe'
    $daemon = Start-Process -FilePath (Join-Path $Fixture 'knightbusd.exe') -ArgumentList @(
        '--desktop', ('"' + (Join-Path $Fixture 'state') + '"'), $endpoint,
        '--identity-protection', 'owner-only'
    ) -WorkingDirectory $Fixture -PassThru -RedirectStandardOutput (Join-Path $Fixture 'daemon.out') -RedirectStandardError (Join-Path $Fixture 'daemon.err')
    $null = $daemon.Handle # Retain the handle so ExitCode survives process exit.
    try {
        $deadline = [DateTime]::UtcNow.AddSeconds($startupSeconds)
        $ready = $false
        while ([DateTime]::UtcNow -lt $deadline) {
            if ($daemon.HasExited) { throw "Daemon exited before readiness: $($daemon.ExitCode)" }
            $ErrorActionPreference = 'Continue'
            & $cli manage $endpoint info 2>$null
            $code = $LASTEXITCODE
            $ErrorActionPreference = 'Stop'
            if ($code -eq 0) { $ready = $true; break }
            Start-Sleep -Milliseconds $pollMilliseconds
        }
        if (!$ready) { throw 'Daemon did not become ready' }
        & (Join-Path $Fixture 'control.exe') $endpoint
        if ($LASTEXITCODE -ne 0) { throw 'C SDK client failed' }
        & (Join-Path $Fixture 'client.exe') (Join-Path $Fixture 'knightbus.dll') $endpoint
        if ($LASTEXITCODE -ne 0) { throw 'C++ SDK client failed' }
        if ($TestDesktopInstall) {
            $desktopPath=Join-Path $env:LOCALAPPDATA 'KnightBus Desktop'
            if (Test-Path $desktopPath) {throw 'Disposable account already has a desktop installation'}
            $setup=Start-Process -FilePath (Join-Path $Fixture 'desktop-setup.exe') -ArgumentList '/S' -Wait -PassThru
            if ($setup.ExitCode -ne 0 -or !(Test-Path "$desktopPath/knightbus-desktop.exe")) {throw 'Desktop-only install failed'}
            & $cli manage $endpoint info
            if ($LASTEXITCODE -ne 0) {throw 'Desktop install interrupted the separate service'}
            $uninstall=Start-Process -FilePath "$desktopPath/Uninstall.exe" -ArgumentList '/S' -Wait -PassThru
            if ($uninstall.ExitCode -ne 0) {throw 'Desktop-only uninstall failed'}
            $deadline=[DateTime]::UtcNow.AddSeconds($startupSeconds)
            while (Test-Path "$desktopPath/knightbus-desktop.exe") {
                if ([DateTime]::UtcNow -ge $deadline) {throw 'Desktop executable was not removed'}
                Start-Sleep -Milliseconds $pollMilliseconds
            }
            & $cli manage $endpoint info
            if ($LASTEXITCODE -ne 0 -or $daemon.HasExited) {throw 'GUI-only uninstall interrupted the separate service'}
        }
        & $cli manage $endpoint shutdown
        if ($LASTEXITCODE -ne 0) { throw 'Authenticated shutdown failed' }
        if (!$daemon.WaitForExit($shutdownMilliseconds) -or $daemon.ExitCode -ne 0) {
            throw 'Daemon did not shut down successfully'
        }
        Write-Output 'C and C++ SDK client regression tests passed as an ordinary Windows account'
    } finally {
        if (!$daemon.HasExited) {
            $daemon.Kill()
            if (!$daemon.WaitForExit($shutdownMilliseconds)) { throw 'Fixture daemon did not exit' }
        }
        Get-Content (Join-Path $Fixture 'daemon.err')
        # Identity files intentionally exclude Administrators. Their owning
        # account must remove them before the parent removes that account.
        $state = Join-Path $Fixture 'state'
        if (Test-Path $state) {
            # Direct deletion avoids the PowerShell provider's forced attribute rewrite.
            [IO.Directory]::Delete($state, $true)
        }
    }
    exit 0
}
if (!$principal.IsInRole($administrator)) { throw 'Account fixture setup requires an elevated test runner' }
$root = Split-Path (Split-Path $PSScriptRoot -Parent) -Parent
if (!$Binaries) { $Binaries = Join-Path $root 'target/debug' }
$Binaries = (Resolve-Path $Binaries).Path
$tag = [Guid]::NewGuid().ToString('N')
$account = 'kb-sdk-' + $tag.Substring(0, $accountTagLength)
$Fixture = Join-Path $root ('lab/sdk-client-' + $tag)
$user = $null
$task = $null
$batchGranted = $false
try {
    New-Item -ItemType Directory -Path $Fixture | Out-Null
    $includeArguments=@()
    if ($Include) {$includeArguments=@("--include",$Include)}
    & $Python (Join-Path $PSScriptRoot 'run.py') --binaries $Binaries --prepare $Fixture @includeArguments
    if ($LASTEXITCODE -ne 0) { throw 'SDK fixture compilation failed' }
    Copy-Item $PSCommandPath (Join-Path $Fixture 'worker.ps1')
    if ($DesktopInstaller) {Copy-Item $DesktopInstaller (Join-Path $Fixture 'desktop-setup.exe')}
    $passwordText = 'Kb!' + [Guid]::NewGuid().ToString('N') + '9a'
    $password = ConvertTo-SecureString $passwordText -AsPlainText -Force
    $user = New-LocalUser -Name $account -Password $password -Description 'Temporary KnightBus SDK regression fixture'
    Add-LocalGroupMember -SID 'S-1-5-32-545' -Member $user
    $sid = $user.SID.Value
    Add-Type -Path (Join-Path $PSScriptRoot 'batch-logon.cs')
    [SdkBatchLogon]::Set($sid, $true)
    $batchGranted = $true
    & icacls $Fixture /grant:r '*S-1-5-18:(OI)(CI)(F)' '*S-1-5-32-544:(OI)(CI)(F)' "*${sid}:(OI)(CI)(F)" /Q
    if ($LASTEXITCODE -ne 0) { throw 'SDK fixture ACL setup failed' }
    & icacls $Fixture /inheritance:r /Q
    if ($LASTEXITCODE -ne 0) { throw 'SDK fixture inheritance setup failed' }
    & icacls $Fixture /setintegritylevel '(OI)(CI)M' /Q
    if ($LASTEXITCODE -ne 0) { throw 'SDK fixture integrity setup failed' }
    Write-Output "Runner SID: $($identity.User.Value); SDK fixture SID: $sid"
    # Task Scheduler provides a noninteractive desktop and batch logon for the
    # fixture account, including when the runner itself is in service session 0.
    $workerPath = (Join-Path $Fixture 'worker.ps1').Replace("'", "''")
    $fixturePath = $Fixture.Replace("'", "''")
    $desktopArgument=if ($DesktopInstaller) {' -TestDesktopInstall'} else {''}
    $command = "& '$workerPath' -Worker -Fixture '$fixturePath' -ExpectedSid '$sid'$desktopArgument *> '$fixturePath/worker.log'; if (!`$?) { exit 1 }"
    $encoded = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($command))
    $taskCommand = "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -EncodedCommand $encoded > `"$Fixture\task.log`" 2>&1"
    $action = New-ScheduledTaskAction -Execute "$env:SystemRoot\System32\cmd.exe" -Argument "/d /c $taskCommand" -WorkingDirectory $Fixture
    $settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit ([TimeSpan]::FromMilliseconds($testMilliseconds))
    $task = Register-ScheduledTask -TaskName $account -Action $action -Settings $settings -User "$env:COMPUTERNAME\$account" -Password $passwordText -RunLevel Limited
    $initialRun = ($task | Get-ScheduledTaskInfo).LastRunTime
    Start-ScheduledTask -TaskName $account
    $deadline = [DateTime]::UtcNow.AddMilliseconds($testMilliseconds)
    $completed = $false
    while ([DateTime]::UtcNow -lt $deadline) {
        $current = Get-ScheduledTask -TaskName $account
        $info = $current | Get-ScheduledTaskInfo
        if ($info.LastRunTime -gt $initialRun -and $current.State -notin @('Running', 'Queued')) {
            Write-Output "SDK task result: $($info.LastTaskResult)"
            if ($info.LastTaskResult -ne 0) { throw "SDK account fixture failed: $($info.LastTaskResult)" }
            $completed = $true
            break
        }
        Start-Sleep -Milliseconds $pollMilliseconds
    }
    if (!$completed) { throw 'SDK account fixture timed out' }
} catch {
    Write-Output $_
    throw
} finally {
    $cleanupFailures = [Collections.Generic.List[string]]::new()
    function Invoke-FixtureCleanup([scriptblock]$Action) {
        try { & $Action } catch { $cleanupFailures.Add($_.ToString()) }
    }
    if ($task) {
        Invoke-FixtureCleanup { $task | Stop-ScheduledTask }
        Invoke-FixtureCleanup { $task | Unregister-ScheduledTask -Confirm:$false }
    }
    foreach ($name in @('task.log', 'worker.log', 'daemon.err')) {
        Invoke-FixtureCleanup {
            $path = Join-Path $Fixture $name
            if (Test-Path $path) { Get-Content $path }
        }
    }
    if ($user) {
        Invoke-FixtureCleanup {
            # Retain a handle and match WMI's microsecond-resolution creation time
            # before terminating a process identified as belonging to this account.
            $timestampFormat = 'yyyyMMddHHmmssffffff'
            Get-CimInstance Win32_Process | Where-Object {
                $owner = Invoke-CimMethod -InputObject $_ -MethodName GetOwnerSid -ErrorAction SilentlyContinue
                $owner.Sid -eq $user.SID.Value
            } | ForEach-Object {
                $observed = $_
                Invoke-FixtureCleanup {
                    $owned = Get-Process -Id $observed.ProcessId -ErrorAction SilentlyContinue
                    if ($owned) {
                        try {
                            $null = $owned.Handle
                            if (!$owned.HasExited -and $owned.StartTime.ToUniversalTime().ToString($timestampFormat) -eq $observed.CreationDate.ToUniversalTime().ToString($timestampFormat)) {
                                $owned.Kill()
                                if (!$owned.WaitForExit($shutdownMilliseconds)) { throw 'Fixture process did not exit' }
                            }
                        } catch {
                            if (!$owned.HasExited) { throw }
                        } finally { $owned.Dispose() }
                    }
                }
            }
        }
        if ($batchGranted) { Invoke-FixtureCleanup { [SdkBatchLogon]::Set($user.SID.Value, $false) } }
        Invoke-FixtureCleanup { Remove-LocalUser -SID $user.SID }
        Invoke-FixtureCleanup {
            $profileDeadline = [DateTime]::UtcNow.AddMilliseconds($shutdownMilliseconds)
            while ($profile = Get-CimInstance Win32_UserProfile -Filter "SID='$($user.SID.Value)'") {
                try { $profile | Remove-CimInstance; break } catch {
                    # Windows may retain profile files after task/account removal.
                    if ([DateTime]::UtcNow -ge $profileDeadline) { Write-Warning $_; break }
                    Start-Sleep -Milliseconds $pollMilliseconds
                }
            }
        }
    }
    Invoke-FixtureCleanup { if (Test-Path $Fixture) { Remove-Item $Fixture -Recurse -Force } }
    if ($cleanupFailures.Count) { throw ($cleanupFailures -join [Environment]::NewLine) }
}
