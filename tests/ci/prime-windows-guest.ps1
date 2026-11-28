# Invoked inside the disposable guest during its first boot, before capture.
param([string]$HostUrl, $Configuration)
$ErrorActionPreference = 'Stop'
$action = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument '-NoProfile -ExecutionPolicy Bypass -File C:\KnightBus\windows-guest.ps1'
$trigger = New-ScheduledTaskTrigger -AtStartup
Register-ScheduledTask -TaskName 'KnightBusNativeCI' -Action $action -Trigger $trigger -User SYSTEM -RunLevel Highest -Force | Out-Null
return 'windows_startup_test_task_installed'
