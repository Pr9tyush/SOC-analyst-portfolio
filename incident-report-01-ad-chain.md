# Incident Report 01 — Active Directory Attack Chain (AS-REP → Kerberoast → ACL → DCSync → Lateral Movement)

#incident-response #active-directory #soc #redteam #mitre

---

## 1. Executive Summary
An adversary with initial domain-user access (`lab.local\pathan`) escalated to full domain compromise in the `lab.local` Active Directory environment. The chain abused Kerberos misconfigurations, weak service account credentials, excessive ACL permissions (`GenericAll`), and domain replication rights, ultimately obtaining the Domain Administrator NTLM hash and achieving lateral movement over SMB/Pass-the-Hash.

- **Severity:** Critical
- **Domain:** `lab.local`
- **DC:** `WIN-P1ME9Q5MFDR.lab.local` (`172.20.10.5`)
- **Impact:** Full AD compromise (Domain Admin hash extracted)
- **Attacker initial user:** `pathan`

---

## 2. Timeline of Events

| Phase | Action | Tool / Command | Result |
|---|---|---|---|
| Recon | Enumerated AD users/groups | `Get-ADUser -Filter *`, `Get-ADGroupMember "Domain Admins"` | Identified `pathan`, `svc_sql`, `Administrator` |
| AS-REP Roasting | Requested AS-REP for preauth-disabled user | `impacket-GetNPUsers` + `hashcat -m 18200` | Cracked `pathan : Password123` |
| Kerberoasting | Enumerated SPN and requested TGS | `impacket-GetUserSPNs` + `hashcat -m 13100` | Found `MSSQLSvc/lab.local:1433` on `svc_sql` |
| ACL Abuse | `GenericAll` over `svc_sql` abused | `bloodyAD ... set password svc_sql 'NewPass123!'` | Reset `svc_sql` password |
| DCSync | Granted replication rights, dumped hashes | `impacket-secretsdump ... -just-dc-user Administrator` | Obtained Administrator NTLM hash |
| Lateral Movement | Authenticated over SMB / PTH | `netexec smb ... --shares`, `netexec smb -H <NTLM>` | Confirmed SMB/PTH access to DC |

---

## 3. Root Causes & Misconfigurations
1. **Kerberos pre-authentication disabled** on `pathan` (`DoesNotRequirePreAuth = True`).
2. **Weak service account password** / SPN exposure on `svc_sql`.
3. **Excessive ACL (`GenericAll`)** granted to `pathan` over `svc_sql`.
4. **Replication rights (`DS-Replication-Get-Changes` / `All`)** granted to a non-admin user (`pathan`).
5. **Lateral movement enabled** via SMB/Admin shares and reusable credentials.

---

## 4. Detection Telemetry (DC Security Log) & Sigma Mapping

| Attack Phase | Event ID | Detection Logic | Sigma Rule |
|---|---|---|---|
| AS-REP Roasting | 4768 | `PreAuthType = 0` for TGT request | `ad-asrep-roasting.yml` |
| Kerberoasting | 4769 | Spike/RC4 (`0x17`) TGS requests; sensitive SPNs | `ad-kerberoasting.yml` |
| ACL Abuse | 4662 / 4724 | ACL change / password reset by non-admin | `ad-acl-password-reset.yml` |
| DCSync | 4662 | Replication GUIDs (`1131f6aa...`, `1131f6ad...`) by non-DC | `ad-dcsync.yml` |
| Pass-the-Hash / Lateral | 4624 (Type 3), 4648 | Network logon / explicit creds | `ad-pth-lateral.yml` |
| Ingress Transfer (if seen) | 4688 | `certutil` download | `win-certutil-download.yml` |

---

## 5. Indicators of Compromise (IOCs)

- **Compromised user:** `lab.local\pathan`
- **Target service account:** `lab.local\svc_sql` (SPN `MSSQLSvc/lab.local:1433`)
- **Privileged account hash dumped:** `Administrator` NTLM (redacted in public report)
- **Source host:** Kali Linux (`172.20.10.x` in lab)
- **Protocols abused:** Kerberos (88), LDAP (389), SMB (445)

---

## 6. Impact
- Full Domain Administrator credential compromise.
- Ability to persist (Golden/Silver tickets with `krbtgt` hash—not executed in this lab, but achievable post-DCSync).
- Ability to move laterally across domain-joined hosts.

---

## 7. Containment, Eradication & Recovery

**Containment**
- Disable compromised accounts (`pathan`, `svc_sql`) and reset credentials.
- Isolate the DC / restrict SMB and RDP ingress.
- Revoke replication rights granted to non-admin accounts.

**Eradication**
- Remove excessive ACLs (`GenericAll`, `WriteDacl`, `WriteOwner`) on service accounts.
- Re-enable Kerberos pre-authentication on all user accounts.
- Rotate `krbtgt` password twice (if DCSync occurred) to invalidate forged tickets.

**Recovery**
- Restore normal Kerberos/SMB operations; verify legitimate logons.
- Re-baseline Event IDs 4768/4769/4662/4724/4624 and monitor for recurrence.

---

## 8. Lessons Learned / Recommendations
- Audit all accounts with `DoesNotRequirePreAuth = True`; disable unless required.
- Enforce strong passwords (25+ chars) or gMSA for service accounts with SPNs.
- Remove unnecessary SPNs.
- Apply least privilege to AD ACLs; audit `GenericAll` / `WriteDacl` / `WriteOwner`.
- Restrict `DS-Replication-Get-Changes` / `All` to Domain Controllers only.
- Monitor Event IDs 4768, 4769, 4662, 4724, 4624 (Type 3/10), 4648 and deploy Sigma rules.
- Use LAPS to prevent Pass-the-Hash reuse of local admin hashes.
- Enable 802.11w / NLA where applicable and disable RDP/SMB if not needed.

---

## 9. MITRE ATT&CK Mapping
- **T1558.004** — AS-REP Roasting
- **T1558.003** — Kerberoasting
- **T1098** — Account Manipulation (ACL abuse)
- **T1484** — Domain Policy Modification
- **T1003.006** — DCSync
- **T1550.002** — Pass the Hash
- **T1021.002** — SMB / Admin Shares

---

## 10. Artifacts
- `03-asrep-kerberoasting.md`
- `04-acl-abuse.md`
- `05-dcsync.md`
- `06-lateral-movement.md`
- `ad-detection-telemetry.md`
- `sigma-rules/`
