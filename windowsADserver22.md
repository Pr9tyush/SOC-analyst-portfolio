# 02 — Windows Event Logs
#soc #sprint #windows #day2
## Lab Environment
- Host: Win Server 2022 VM (`WIN-P1ME9Q5MFDR.lab.local`)
- Audit policy enabled: Logon (Success + Failure), Process Creation (Success)
- Path: Event Viewer -> Windows Logs -> Security
---
## 1. Commands & What They Do
### Enable Audit Policy
```cmd
auditpol /set /subcategory:"Logon" /success:enable /failure:enable

- Enables logging for successful (4624) and failed (4625) logons.
    

cmd

auditpol /set /subcategory:"Process Creation" /success:enable

- Enables logging for process creation (4688).
    

cmd

reg add "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit" /v ProcessCreationIncludeCmdLine_Enabled /t REG_DWORD /d 1 /f

- `/v` = value name
    
- `/t REG_DWORD` = 32-bit integer
    
- `/d 1` = enabled (`0` = disabled)
    
- `/f` = force
    
- Adds **Command Line** to 4688.
    

### Trigger 4625 (Failed Logon)

powershell

runas /user:Administrator cmd

- Runs `cmd` as Administrator. Wrong password = 4625.
    

### Trigger 4688 (Process Creation)

cmd

whoami
certutil -urlcache -f http://example.com test.txt

- `certutil` is a LOLBin abused for downloading files. SOC watches `cmd.exe` / `powershell.exe` spawning `certutil.exe`.
    

### Extra Events (Optional Lab)

powershell

net user rogue P@ssw0rd123 /add

- Creates local user `rogue` → **4720**.
    

powershell

net localgroup Administrators rogue /add

- Adds `rogue` to local Administrators → **4732**.
    

powershell

sc.exe create EvilService binPath= "C:\Windows\System32\cmd.exe" start= demand

- Creates a service → **7045**. Clean up with `sc.exe delete EvilService`.
    

powershell

net user rogue /delete

- Deletes user → **4726**.
    

### Query Events

powershell

Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4625} -MaxEvents 10 | Format-List

- Queries Security log for last 10 events with ID 4625.
    

cmd

wevtutil qe Security /q:"*[System[(EventID=4625)]]" /f:text /c:5

- CMD alternative.
    

---

## 2. Core Event IDs

### Authentication

|ID|Meaning|SOC Relevance|
|---|---|---|
|4624|Successful logon|Baseline. Watch Type 10 (RDP) / Type 3 (Network).|
|4625|Failed logon|Brute force, password spray.|
|4634|Logoff|Session duration.|
|4648|Logon using explicit credentials|`runas`, lateral movement, pass-the-hash.|

### Account / Privilege Changes

|ID|Meaning|SOC Relevance|
|---|---|---|
|4720|User account created|Rogue account / persistence.|
|4722|User account enabled|Re-enabling dormant account.|
|4726|User account deleted|Covering tracks.|
|4728|Added to global security group|Privilege escalation.|
|4732|Added to local security group|Adding to Administrators = priv esc.|

### Process & Execution

|ID|Meaning|SOC Relevance|
|---|---|---|
|4688|Process creation|Parent-child anomalies.|
|4689|Process termination|Short-lived processes.|

### Persistence

|ID|Meaning|SOC Relevance|
|---|---|---|
|7045|New service installed|PsExec, malware persistence.|
|4697|Service installed (Security log)|Same, audit-dependent.|
|4698|Scheduled task created|Task Scheduler persistence.|

### Defense Evasion

|ID|Meaning|SOC Relevance|
|---|---|---|
|1102|Audit log cleared|Anti-forensics. Huge red flag.|
|104|System log cleared|Anti-forensics.|

---

## 3. Logon Types (4624 / 4625)

|Type|Meaning|Notes|
|---|---|---|
|2|Interactive|Local keyboard/screen|
|3|Network|SMB, shares|
|4|Batch|Scheduled tasks|
|5|Service|Service accounts|
|7|Unlock|Screen unlock|
|10|RemoteInteractive|RDP|
|11|CachedInteractive|Offline domain login|

---

## 4. Lab Results (What I Actually Saw)

### 4625 (Failed Logon)

- Logon Type: **2 (Interactive)**
    
- Failure Reason: **Unknown user name or bad password**
    
- Source Network Address: **none / local**
    
- Takeaway: local interactive failure has no remote IP. Remote IP + Type 3/10 = network/RDP attempt.
    

### 4688 (Process Creation)

- New Process Name: `C:\Windows\System32\rundll32.exe`
    
- Creator Process: `C:\Windows\System32\svchost.exe`
    
- Command Line: blank (policy not enabled)
    
- Takeaway: parent-child process is how you spot malware. Weird parent or arguments = LOLBin abuse.
    

---

## 5. SOC Detection Rules

- 4625 Type 10 repeated → RDP brute force
    
- 4625 Type 3 across many accounts → password spray / lateral movement
    
- 4625 followed by 4624 → successful compromise
    
- 4688 `cmd.exe` / `powershell.exe` → `certutil.exe` → ingress tool transfer
    
- 4688 `winword.exe` → `powershell.exe` → macro malware
    
- 4688 encoded powershell (`-enc`) → malicious script
    
- 4720 + 4732 → rogue admin / priv esc
    
- 7045 → persistence via service
    
- 4698 → persistence via scheduled task
    
- 1102 → attacker cleared logs
    

---

## 6. Quiz Memory Check

- `auditpol /set /subcategory:"Logon"` → enables 4624 + 4625
    
- `auditpol /set /subcategory:"Process Creation"` → enables 4688
    
- Registry `ProcessCreationIncludeCmdLine_Enabled` → adds Command Line to 4688
    
- `runas` wrong password → 4625
    
- `certutil -urlcache -f` → download, 4688
    
- `net user ... /add` → 4720
    
- `net localgroup Administrators ... /add` → 4732
    
- `sc.exe create` → 7045
    
- `Get-WinEvent` → query events by ID
    
- 4648 = explicit credentials
    
- 4698 = scheduled task
    
- 1102 = log cleared
