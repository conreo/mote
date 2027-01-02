#Requires -Version 5.1
#Requires -RunAsAdministrator
<#
.SYNOPSIS
    Install, configure, start, or uninstall the Mote Post-Quantum Remote Shell daemon (moted)
    as a hardened Windows Service with --privsep, Windows Defender Firewall rules, and locked ACLs.
.EXAMPLE
    .\install-service.ps1
.EXAMPLE
    .\install-service.ps1 -BinaryPath "C:\Program Files\Mote\mote.exe" -DrainTimeout 15
.EXAMPLE
    .\install-service.ps1 -Uninstall
#>
[CmdletBinding()]
param(
    [string]$ServiceName = "moted",
    [string]$BinaryPath = "C:\Program Files\Mote\mote.exe",
    [string]$ConfigDir = "C:\ProgramData\Mote",
    [string]$LogDir = "C:\ProgramData\Mote\logs",
    [string]$UdpBind = "0.0.0.0:4242",
    [string]$TcpBind = "0.0.0.0:4443",
    [int]$UdpPort = 4242,
    [int]$TcpPort = 4443,
    [ValidateRange(0, 300)]
    [int]$DrainTimeout = 10,
    [string]$AuthorizedKeysCommand = "",
    [switch]$Uninstall
)

$ErrorActionPreference = "Stop"
$FwRuleUdp = "Mote Daemon UDP ($UdpPort)"
$FwRuleTcp = "Mote Daemon TCP ($TcpPort)"

function Remove-MoteFirewallRules {
    foreach ($ruleName in @($FwRuleUdp, $FwRuleTcp)) {
        $existing = Get-NetFirewallRule -DisplayName $ruleName -ErrorAction SilentlyContinue
        if ($existing) {
            Remove-NetFirewallRule -DisplayName $ruleName -ErrorAction SilentlyContinue
        }
    }
}

function Protect-KeyDirectoryAcl {
    param([string]$TargetPath)
    # Remove inherited permissions and grant full control strictly to SYSTEM and Administrators.
    & icacls.exe $TargetPath /inheritance:r /grant:r "NT AUTHORITY\SYSTEM:(OI)(CI)F" "BUILTIN\Administrators:(OI)(CI)F" | Out-Null
    if ($LASTEXITCODE -ne 0) {
        throw "Failed to harden ACLs on $TargetPath (icacls exit $LASTEXITCODE)."
    }
}

function Protect-SecretFileAcl {
    param([string]$FilePath)
    & icacls.exe $FilePath /inheritance:r /grant:r "NT AUTHORITY\SYSTEM:F" "BUILTIN\Administrators:F" | Out-Null
    if ($LASTEXITCODE -ne 0) {
        throw "Failed to harden ACLs on $FilePath (icacls exit $LASTEXITCODE)."
    }
}

if ($Uninstall) {
    $svc = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
    if ($svc) {
        if ($svc.Status -ne "Stopped") {
            Write-Host "Stopping service '$ServiceName'..."
            & sc.exe stop $ServiceName | Out-Null
            Start-Sleep -Seconds 2
        }
        Write-Host "Removing service '$ServiceName'..."
        & sc.exe delete $ServiceName | Out-Null
        if ($LASTEXITCODE -ne 0) {
            throw "sc.exe delete $ServiceName failed with exit code $LASTEXITCODE."
        }
    }
    Remove-MoteFirewallRules
    Write-Host "Service '$ServiceName' and firewall rules removed. Keys and logs in '$ConfigDir' were preserved."
    exit 0
}

if (-not (Test-Path -LiteralPath $BinaryPath -PathType Leaf)) {
    throw "Mote binary not found at '$BinaryPath'. Install mote.exe first or pass -BinaryPath."
}

New-Item -ItemType Directory -Force -Path $ConfigDir | Out-Null
New-Item -ItemType Directory -Force -Path $LogDir | Out-Null
Protect-KeyDirectoryAcl -TargetPath $ConfigDir
Protect-KeyDirectoryAcl -TargetPath $LogDir

$KeyFile  = Join-Path $ConfigDir "host_ed25519"
$AuthFile = Join-Path $ConfigDir "authorized_keys"
$AuditLog = Join-Path $LogDir "audit.jsonl"

if (-not (Test-Path -LiteralPath $KeyFile -PathType Leaf)) {
    Write-Host "Generating Ed25519 host identity at '$KeyFile'..."
    & $BinaryPath keygen $KeyFile
    if ($LASTEXITCODE -ne 0) {
        throw "mote keygen failed with exit code $LASTEXITCODE."
    }
}
Protect-SecretFileAcl -FilePath $KeyFile

$HasAuthFile = Test-Path -LiteralPath $AuthFile -PathType Leaf
$HasAuthCmd  = -not [string]::IsNullOrWhiteSpace($AuthorizedKeysCommand)
if (-not $HasAuthFile -and -not $HasAuthCmd) {
    throw "Create '$AuthFile' with at least one ssh-ed25519 public key (or pass -AuthorizedKeysCommand) before installing."
}
if ($HasAuthFile) {
    Protect-SecretFileAcl -FilePath $AuthFile
}

# Configure Windows Defender Firewall rules for UDP/4242 and TCP/4443
Remove-MoteFirewallRules
New-NetFirewallRule `
    -DisplayName $FwRuleUdp `
    -Direction Inbound `
    -Protocol UDP `
    -LocalPort $UdpPort `
    -Action Allow `
    -Program $BinaryPath | Out-Null
New-NetFirewallRule `
    -DisplayName $FwRuleTcp `
    -Direction Inbound `
    -Protocol TCP `
    -LocalPort $TcpPort `
    -Action Allow `
    -Program $BinaryPath | Out-Null

$ArgList = @(
    "`"$BinaryPath`"",
    "daemon",
    "--host-key", "`"$KeyFile`""
)
if ($HasAuthFile) {
    $ArgList += @("--auth", "`"$AuthFile`"")
}
if ($HasAuthCmd) {
    $ArgList += @("--authorized-keys-command", "`"$AuthorizedKeysCommand`"")
}
$ArgList += @(
    "--audit-log", "`"$AuditLog`"",
    "--listen-udp", $UdpBind,
    "--listen-tcp", $TcpBind,
    "--drain-timeout", "$DrainTimeout",
    "--privsep"
)
$BinPathCmd = $ArgList -join " "

$existingSvc = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
if ($existingSvc) {
    if ($existingSvc.Status -ne "Stopped") {
        & sc.exe stop $ServiceName | Out-Null
        Start-Sleep -Seconds 2
    }
    & sc.exe config $ServiceName binPath= $BinPathCmd start= auto DisplayName= "Mote Post-Quantum Remote Shell Daemon" | Out-Null
    if ($LASTEXITCODE -ne 0) {
        throw "sc.exe config failed with exit code $LASTEXITCODE."
    }
} else {
    & sc.exe create $ServiceName binPath= $BinPathCmd start= auto DisplayName= "Mote Post-Quantum Remote Shell Daemon" | Out-Null
    if ($LASTEXITCODE -ne 0) {
        throw "sc.exe create failed with exit code $LASTEXITCODE."
    }
}

& sc.exe description $ServiceName "Mote post-quantum roaming remote shell daemon (UDP $UdpPort / TCP $TcpPort, --privsep)" | Out-Null
& sc.exe failure $ServiceName reset= 86400 actions= restart/5000/restart/10000/restart/30000 | Out-Null
& sc.exe start $ServiceName | Out-Null
if ($LASTEXITCODE -ne 0) {
    throw "sc.exe start $ServiceName failed with exit code $LASTEXITCODE."
}

Write-Host "Service '$ServiceName' installed, ACL-hardened, firewalled (UDP/$UdpPort, TCP/$TcpPort), and started."
