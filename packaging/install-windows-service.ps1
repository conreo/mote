# Install Mote Daemon as a Windows Service (Run as Administrator)
param(
    [string]$BinaryPath = "C:\Program Files\Mote\mote.exe",
    [string]$ConfigDir = "C:\ProgramData\Mote",
    [string]$UdpBind = "0.0.0.0:4242",
    [string]$TcpBind = "0.0.0.0:4443"
)

$ErrorActionPreference = "Stop"
New-Item -ItemType Directory -Force -Path $ConfigDir | Out-Null

$KeyFile  = Join-Path $ConfigDir "host_ed25519"
$AuthFile = Join-Path $ConfigDir "authorized_keys"
$AuditLog = Join-Path $ConfigDir "audit.jsonl"

if (-not (Test-Path $KeyFile)) {
    & $BinaryPath keygen $KeyFile
}
if (-not (Test-Path $AuthFile)) {
    throw "Create $AuthFile with at least one ssh-ed25519 public key before starting the service."
}

$BinArgs = "`"$BinaryPath`" daemon --key `"$KeyFile`" --auth `"$AuthFile`" --audit-log `"$AuditLog`" --udp $UdpBind --tcp $TcpBind --sandbox"
sc.exe create MoteDaemon binPath= $BinArgs start= auto DisplayName= "Mote Post-Quantum Remote Shell"
sc.exe description MoteDaemon "Mote post-quantum roaming remote shell daemon (UDP 4242 / TCP 4443)"
sc.exe start MoteDaemon
Write-Host "MoteDaemon installed and started."
