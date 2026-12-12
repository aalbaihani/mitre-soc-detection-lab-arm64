# Nmap and Wireshark: open versus filtered ports

[Watch the step-by-step tutorial](https://youtu.be/mNqZR3boc8M)

A two-VM lab comparing a TCP SYN scan before and after stopping an empty Python HTTP server. English AI narration and Arabic captions accompany instructional command cards and anonymized stills from actual lab recordings.

## What the evidence shows

| Test | Observed response | Nmap result |
|---|---|---|
| Python listening on TCP 8000 | Target SYN/ACK, followed by scanner RST | open |
| TCP 8001 in the same scan | No TCP reply captured | filtered |
| TCP 8000 after listener stopped | Two outgoing SYNs; no TCP reply captured | filtered |

No closed-port response was captured. The exact cause of suppression was not established. A stopped listener does not guarantee that a remote scanner will receive a reset. The capture filter includes TCP only; it does not establish the absence of other protocols.

## Follow along

Use only your own lab VMs. Shared networking is not complete isolation. Replace addresses with your own using the prompts below. Keep K1, K2, W1 and W2 open so their variables remain available. The steps are instructional; they do not promise identical results. Restore any temporary firewall changes when finished.

```text
NMAP + WIRESHARK: FOLLOW-ALONG LAB
Commands use your own addresses, entered interactively. Instructional cards are not new execution evidence.
Windows W1/W2 = Administrator PowerShell. Kali K1/K2 = zsh. Keep each window open to preserve variables.

STOPPED SERVER. FILTERED PORT.
WHERE: THE RESULT WE WILL REPRODUCE

NOTE: Observed in this lab: OPEN → FILTERED. Your results may differ.

1  CONNECT THE TWO LAB VMs
WHERE: UTM SETTINGS • BOTH VMs
K1 = Kali capture terminal
K2 = Kali scan terminal
W1 = Windows server terminal (Administrator)
W2 = Windows firewall / checks (Administrator)
NOTE: Shared networking is not complete isolation. Target only your own lab VM.

2  CHECK TOOLS AND ADDRESSES
WHERE: KALI K1 • THEN WINDOWS W1
# Kali K1
command -v nmap wireshark dumpcap capinfos
ip -br -4 addr

# Windows W1
Get-NetIPAddress -AddressFamily IPv4 |
  Select-Object InterfaceAlias,IPAddress,PrefixLength
Get-Command python,py -ErrorAction SilentlyContinue
NOTE: Prerequisites: Nmap, Wireshark/dumpcap, capinfos, arping and Python 3. Use the real Python executable.

3  CHECK THE ROUTE
WHERE: KALI K1
read "labTarget?Windows lab IPv4: "
read "labIface?Kali interface (for example eth0): "
ip route get "$labTarget"
sudo arping -I "$labIface" -c 3 "$labTarget"
NOTE: Kali commands use its default zsh. ARP check applies to the same local subnet.

4  START AN EMPTY TEST SERVER
WHERE: WINDOWS W1 • KEEP THIS WINDOW RUNNING
$labTarget = Read-Host 'Windows lab IPv4'
$pythonExe = Read-Host 'Full path to python.exe'
$labDir = Join-Path $env:TEMP ([guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $labDir | Out-Null
& $pythonExe -m http.server 8000 `
  --bind $labTarget --directory $labDir
NOTE: Our Python path was C:\Program Files\Python310\python.exe. Use your own installation.

5  VERIFY THE LISTENER
WHERE: WINDOWS W2 • ADMINISTRATOR
Get-NetTCPConnection -State Listen |
  Where-Object { $_.LocalPort -in 8000,8001 } |
  Select-Object LocalAddress,LocalPort,OwningProcess
NOTE: Expected setup: one listener on 8000. Do not assume a scan result for 8001.

6  ADD A SCOPED LAB RULE
WHERE: WINDOWS W2 • ADMINISTRATOR
$labTarget = Read-Host 'Windows lab IPv4'
$labScanner = Read-Host 'Kali lab IPv4'
New-NetFirewallRule -Name 'CWA-Nmap-Lab' `
  -DisplayName 'CWA Nmap temporary lab' `
  -Direction Inbound -Action Allow -Protocol TCP `
  -LocalAddress $labTarget -LocalPort 8000,8001 `
  -RemoteAddress $labScanner -Profile Any
NOTE: Temporary rule. Cleanup commands are at the end.

7  CHECK FOR A PYTHON BLOCK
WHERE: WINDOWS W2 • OPTIONAL TROUBLESHOOTING
$pythonExe = Read-Host 'Full path to python.exe'
Get-NetFirewallApplicationFilter |
  Where-Object { $_.Program -eq $pythonExe } |
  Get-NetFirewallRule |
  Format-List Name,Enabled,Direction,Action,Profile

# Check the selected rule's protocol:
Get-NetFirewallRule -Name '<EXACT_RULE_NAME>' |
  Get-NetFirewallPortFilter
NOTE: Only if needed: use the validated optional block-rule step in learner-commands.txt.

8  START CAPTURE FIRST
WHERE: KALI K1 • LEAVE RUNNING
mkdir -p "$HOME/CWA-Nmap-Lab"
umask 077
capture="$HOME/CWA-Nmap-Lab/run-$(date +%Y%m%d-%H%M%S).pcapng"
sudo dumpcap -i "$labIface" \
  -f "host $labTarget and tcp and (port 8000 or port 8001)" \
  -w - > "$capture"
NOTE: Leave K1 running. Switch to K2 for the scan.

9  RUN THE TWO-PORT SCAN
WHERE: KALI K2 • CAPTURE MUST ALREADY BE RUNNING
read "labTarget?Windows lab IPv4: "
sudo nmap -sS -Pn -n -p 8000,8001 --reason "$labTarget"
NOTE: -sS: SYN scan   •   -p: ports   •   --reason: response behind the state

10  STOP AND OPEN THE CAPTURE
WHERE: KALI K1
# Press Ctrl+C in K1, then:
capinfos -c "$capture"
wireshark "$capture"
NOTE: Keep the original capture. Do not overwrite it.

11  FOLLOW PORT 8000
WHERE: WIRESHARK • DISPLAY FILTER
tcp.port == 8000
NOTE: Original packet numbers: 2 SYN → 3 SYN/ACK → 4 scanner RST.

12  STOP THE SERVER AND VERIFY
WHERE: WINDOWS W1 → W2
# W1: Ctrl+C; wait for PS prompt.
# W2:
Get-NetTCPConnection -State Listen -LocalPort 8000 `
  -ErrorAction SilentlyContinue |
  Select-Object LocalAddress,LocalPort,OwningProcess
NOTE: No result row = no listener found. Keep the firewall settings unchanged for comparison.

13  CAPTURE THE AFTER-STOP TEST
WHERE: KALI K1 • NEW FILE
capture="$HOME/CWA-Nmap-Lab/after-$(date +%Y%m%d-%H%M%S).pcapng"
sudo dumpcap -i "$labIface" \
  -f "host $labTarget and tcp port 8000" \
  -w - > "$capture"
NOTE: Capture first, scan second. Retain the before and after files.

14  SCAN, THEN READ THE RESULT
WHERE: KALI K2 → K1
# K2:
sudo nmap -sS -Pn -n -p 8000 --reason "$labTarget"

# K1: Ctrl+C, then:
capinfos -c "$capture"
wireshark "$capture"
NOTE: No closed-port response was captured in this lab.

15  RESTORE THE FIREWALL
WHERE: WINDOWS W2 • ADMINISTRATOR
# If the optional guide step saved a disabled rule:
if ($labDisabledRuleName) {
  Enable-NetFirewallRule -Name $labDisabledRuleName
}
Remove-NetFirewallRule -Name 'CWA-Nmap-Lab'

Get-NetFirewallRule -Name 'CWA-Nmap-Lab' `
  -ErrorAction SilentlyContinue
NOTE: The last command should return no rule. Verify the restored block is enabled.

THE LESSON: EVIDENCE BEFORE LABELS
WHERE: COMPARE THE TWO CAPTURES

NOTE: Observed results ≠ guaranteed outcomes. Exact suppression cause remains unproven.

OPTIONAL: VALIDATE AND TEMPORARILY DISABLE ONE PYTHON TCP BLOCK
Use W2, after inspecting the exact Name and port filter. This is optional, only when that rule applies to your own lab Python server. Store the name for cleanup. Do not replace it with a wildcard.

$labDisabledRuleName = $null
$chosenName = Read-Host 'Exact Python TCP block rule Name'
$chosen = Get-NetFirewallRule -Name $chosenName -ErrorAction Stop
$app = $chosen | Get-NetFirewallApplicationFilter
$port = $chosen | Get-NetFirewallPortFilter
if ($chosen.Enabled -eq 'True' -and
    $chosen.Direction -eq 'Inbound' -and
    $chosen.Action -eq 'Block' -and
    $app.Program -eq $pythonExe -and
    $port.Protocol -in @('TCP','6')) {
    $labDisabledRuleName = $chosen.Name
    $chosen | Disable-NetFirewallRule
} else {
    throw 'Rule does not match the expected enabled inbound Python TCP block.'
}

CLEANUP VERIFICATION (W2)
if ($labDisabledRuleName) {
    Get-NetFirewallRule -Name $labDisabledRuleName |
      Select-Object Name,Enabled,Action
}
Get-NetFirewallRule -Name 'CWA-Nmap-Lab' -ErrorAction SilentlyContinue
Get-NetTCPConnection -State Listen -LocalPort 8000 -ErrorAction SilentlyContinue

If PowerShell was closed, inspect and restore the exact block rule selected earlier; the variable will not survive a new session. Do not disable additional rules to force a closed result.

PRIVACY
Record only the lab windows. Mask addresses, usernames, MACs, paths, packet detail panes and hex bytes before sharing. Keep raw PCAPs private pending review.

REFERENCES
https://nmap.org/book/synscan.html
https://www.wireshark.org/docs/man-pages/dumpcap.html
https://docs.python.org/3/library/http.server.html
https://learn.microsoft.com/en-us/powershell/module/netsecurity/new-netfirewallrule

```
