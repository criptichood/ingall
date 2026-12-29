#Requires -RunAsAdministrator
$ErrorActionPreference = "SilentlyContinue"
Stop-Service -Name IngallFirewallService -Force
sc.exe delete IngallFirewallService
# Only remove Ingall-owned WFP sublayer/filters; never touch unknown Windows Defender Firewall rules (S7).
Write-Host "IngallFirewallService removed. Native Windows Defender Firewall rules left untouched."

# Remove only Ingall-owned Windows Firewall rule groups; never touch other rules (S7).
netsh advfirewall firewall delete rule name=all group="Ingall Rules" | Out-Null
netsh advfirewall firewall delete rule name=all group="Ingall Apps" | Out-Null
netsh advfirewall firewall delete rule name=all group="Ingall Probe" | Out-Null
