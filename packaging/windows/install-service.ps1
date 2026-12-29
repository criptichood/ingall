#Requires -RunAsAdministrator
param(
    [string]$InstallDir = "$env:ProgramFiles\Ingall"
)

$ErrorActionPreference = "Stop"
$BinPath = Join-Path $InstallDir "ingalld.exe"
$DataDir = "$env:ProgramData\Ingall"
New-Item -ItemType Directory -Force -Path $DataDir | Out-Null

sc.exe create IngallFirewallService binPath= "`"$BinPath`" --backend windows --db `"$DataDir\ingall.db`"" start= auto DisplayName= "Ingall Firewall Daemon"
sc.exe failure IngallFirewallService reset= 86400 actions= restart/2000/restart/5000/restart/10000
Start-Service -Name IngallFirewallService
Write-Host "IngallFirewallService installed and started."
