# Splunk Detection: User Added Themselves to a Group, and What Tool They Used

One search. No macros, lookups or KV store. **Not yet run against live data**, so do the prerequisite checks first.

## What it answers

For every time an account added **its own account** to a security group, you get one row showing:

1. **Who** did it and **which group** (with a privilege level: critical, high or standard)
2. **When**, and on **which host** the change was logged
3. **Which tool** was used (net.exe, PowerShell cmdlet, dsmod, or a GUI console), the exact command, and its parent process
4. **How the tool was matched** to the change (evidence), and how many seconds before the change it ran
5. **Where the session came from** (logon type, source IP, source workstation)

## Why it needs correlation (what I found in the research)

1. Windows group-change events 4728 (global group), 4732 (local group) and 4756 (universal group) carry the same fields. They record who made the change and who was added, but **not the tool** and **not the source workstation** (Microsoft's own Q&A notes this for 4732).
2. The "who was added" **name can be missing** (some 4732 events show `MemberName` as `-`), so this search compares **SIDs**: `SubjectUserSid = MemberSid`. That is reliable and not affected by localized group names.
3. To find the source machine, TrustedSec's guidance is to match the event's `SubjectLogonId` to the `TargetLogonId` of a 4624 logon on the same host. The search does that.
4. To find the tool, it matches process-creation events (Sysmon 1 and Security 4688) and PowerShell script blocks (4104) from the same user in the 3 minutes before the change. Command patterns follow Splunk's "Windows Create Local Administrator Account Via Net" detection and SigmaHQ's "User Added to Local Administrators Group" / "User Added To Highly Privileged Group" rules (`localgroup` plus `/add`, `Add-LocalGroupMember`, and so on).
5. As in my earlier Sysmon query, the data lives under **`source=`** (for example `XmlWinEventLog:Security`), not `sourcetype=`. This uses `source=`, the same way Splunk's own `wineventlog_security` macro does.

## Prerequisites (without these you will see nothing)

1. **Audit policy: Security Group Management, Success.** Check with `auditpol /get /subcategory:"Security Group Management"`. Enable with `auditpol /set /subcategory:"Security Group Management" /success:enable` (or Group Policy). Domain groups (4728, 4756) are logged on **domain controllers**, so forward logs from every DC. Local groups (4732) are logged on each workstation and server.
2. **Process creation with command line**, from either Sysmon Event 1 or Security 4688 with the "Include command line in process creation events" policy.
3. **PowerShell Script Block Logging (4104)**, needed to see commands typed into an already-open PowerShell window. Those do not show in process creation command lines.
4. Windows logs rendered as XML (`renderXml = true` for the Security, Sysmon and PowerShell stanzas in `inputs.conf`).
5. 4624 logon events from the same hosts (for the source IP and logon type).

### Check the data exists (run these first)

```
index=* source="XmlWinEventLog:Security" (EventCode=4728 OR EventCode=4732 OR EventCode=4756) earliest=-7d
| stats count by index, host, EventCode
```

```
index=* source="XmlWinEventLog:Security" EventCode=4732 earliest=-7d
| head 5
| table _time host SubjectUserSid SubjectUserName SubjectLogonId MemberSid MemberName TargetSid TargetUserName
```

`SubjectUserSid`, `MemberSid`, `TargetSid` and `SubjectLogonId` must be filled in. If these searches return nothing, group-change auditing is off or the logs are not rendered as XML. If you receive the older non-XML format (`source=WinEventLog:Security`), the fields are named differently (for example `Security_ID` repeated for subject, member and group), so tell me and I will remap it.

Replace `index=*` with your real index(es) in the first line and in the 4624 subsearch.

## The detection

```
index=* ((source="XmlWinEventLog:Security" (EventCode=4728 OR EventCode=4732 OR EventCode=4756))
    OR (source="XmlWinEventLog:Security" EventCode=4688 ((CommandLine="*group*" CommandLine="*/add*") OR CommandLine="*Add-LocalGroupMember*" OR CommandLine="*Add-ADGroupMember*" OR CommandLine="*Add-ADPrincipalGroupMembership*" OR CommandLine="*Add-DomainGroupMember*" OR CommandLine="*Set-ADGroup*" OR CommandLine="*Set-ADObject*" OR CommandLine="*dsmod*" OR CommandLine="*lusrmgr*" OR CommandLine="*dsa.msc*" OR CommandLine="*compmgmt*" OR CommandLine="*netplwiz*" OR CommandLine="*userpasswords2*" OR CommandLine="*WinNT://*" OR CommandLine="*GroupPrincipal*" OR CommandLine="*csvde*" OR CommandLine="*ldifde*"))
    OR (source="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational" EventCode=1 ((CommandLine="*group*" CommandLine="*/add*") OR CommandLine="*Add-LocalGroupMember*" OR CommandLine="*Add-ADGroupMember*" OR CommandLine="*Add-ADPrincipalGroupMembership*" OR CommandLine="*Add-DomainGroupMember*" OR CommandLine="*Set-ADGroup*" OR CommandLine="*Set-ADObject*" OR CommandLine="*dsmod*" OR CommandLine="*lusrmgr*" OR CommandLine="*dsa.msc*" OR CommandLine="*compmgmt*" OR CommandLine="*netplwiz*" OR CommandLine="*userpasswords2*" OR CommandLine="*WinNT://*" OR CommandLine="*GroupPrincipal*" OR CommandLine="*csvde*" OR CommandLine="*ldifde*"))
    OR (source="XmlWinEventLog:Microsoft-Windows-PowerShell/Operational" EventCode=4104 ((ScriptBlockText="*group*" ScriptBlockText="*/add*") OR ScriptBlockText="*Add-LocalGroupMember*" OR ScriptBlockText="*Add-ADGroupMember*" OR ScriptBlockText="*Add-ADPrincipalGroupMembership*" OR ScriptBlockText="*Add-DomainGroupMember*" OR ScriptBlockText="*Set-ADGroup*" OR ScriptBlockText="*Set-ADObject*" OR ScriptBlockText="*WinNT://*" OR ScriptBlockText="*GroupPrincipal*")))
| eval evt=case(EventCode=4728 OR EventCode=4732 OR EventCode=4756,"groupadd", EventCode=4104,"psblock", true(),"proc")
| eval session_id=lower(coalesce(SubjectLogonId,LogonId))
| eval actor_name=lower(replace(coalesce(SubjectUserName,User),"^.*\\\\",""))
| eval actor_sid=coalesce(SubjectUserSid,UserID)
| eval tool_img=coalesce(Image,NewProcessName), tool_parent=coalesce(ParentImage,ParentProcessName), tool_cmd=substr(coalesce(CommandLine,ScriptBlockText),1,400)
| eval proc_blob=if(evt="proc",host."~~".floor(_time)."~~".coalesce(tool_img,"")."~~".coalesce(tool_parent,"")."~~".coalesce(tool_cmd,""),null())
| eval ps_blob=if(evt="psblock",host."~~".floor(_time)."~~PowerShell script block log~~~~".coalesce(tool_cmd,""),null())
| sort 0 _time
| streamstats current=f last(proc_blob) as sess_blob by host session_id
| streamstats current=f last(proc_blob) as name_blob by actor_name
| streamstats current=f last(ps_blob) as sid_blob by actor_sid
| where evt="groupadd" AND SubjectUserSid=MemberSid AND NOT match(SubjectUserSid,"^S-1-5-(18|19|20)$") AND NOT match(SubjectUserName,"\$$")
| eval sess_age=_time-tonumber(mvindex(split(sess_blob,"~~"),1)), name_age=_time-tonumber(mvindex(split(name_blob,"~~"),1)), sid_age=_time-tonumber(mvindex(split(sid_blob,"~~"),1))
| eval pick=case(isnotnull(sess_blob) AND sess_age<=180,"session", isnotnull(name_blob) AND name_age<=180,"name", isnotnull(sid_blob) AND sid_age<=180,"ps", true(),"none")
| eval chosen=case(pick="session",sess_blob, pick="name",name_blob, pick="ps",sid_blob)
| eval t_host=mvindex(split(chosen,"~~"),0), t_epoch=tonumber(mvindex(split(chosen,"~~"),1)), t_img=mvindex(split(chosen,"~~"),2), t_parent=mvindex(split(chosen,"~~"),3), t_cmd=mvindex(split(chosen,"~~"),4)
| join type=left max=1 host session_id [ search index=* source="XmlWinEventLog:Security" EventCode=4624 earliest=-7d@d
    [ search index=* source="XmlWinEventLog:Security" (EventCode=4728 OR EventCode=4732 OR EventCode=4756) | where SubjectUserSid=MemberSid | eval TargetLogonId=SubjectLogonId | fields TargetLogonId ]
    | eval session_id=lower(TargetLogonId)
    | stats latest(IpAddress) as src_ip latest(WorkstationName) as src_workstation latest(LogonType) as logon_type latest(AuthenticationPackageName) as auth_pkg by host session_id ]
| eval tc=lower(t_cmd)
| eval Tool=case(
    pick="none","Unknown (no matching process or script block found)",
    match(tc,"add-localgroupmember"),"PowerShell: Add-LocalGroupMember",
    match(tc,"add-adgroupmember"),"PowerShell: Add-ADGroupMember",
    match(tc,"add-adprincipalgroupmembership"),"PowerShell: Add-ADPrincipalGroupMembership",
    match(tc,"add-domaingroupmember"),"PowerShell: PowerView Add-DomainGroupMember",
    match(tc,"set-adgroup|set-adobject"),"PowerShell: Set-ADGroup / Set-ADObject",
    match(tc,"winnt://|groupprincipal"),"PowerShell/.NET: ADSI or DirectoryServices",
    match(tc,"(^|[ \"\\\\])net1?(\.exe)?\"?\s+(localgroup|group)"),"net.exe: net localgroup / net group",
    match(tc,"dsmod"),"dsmod.exe",
    match(tc,"lusrmgr"),"GUI: Local Users and Groups (lusrmgr.msc)",
    match(tc,"dsa\.msc"),"GUI: Active Directory Users and Computers (dsa.msc)",
    match(tc,"compmgmt"),"GUI: Computer Management",
    match(tc,"netplwiz|userpasswords2"),"GUI: User Accounts (netplwiz)",
    match(tc,"csvde|ldifde"),"csvde / ldifde import",
    true(),"Other: ".replace(t_img,"^.*\\\\",""))
| eval Evidence=case(
    pick="session","Same host and same logon session, ran ".round(_time-t_epoch,0)."s before the change",
    pick="name","Same user on ".t_host.", ran ".round(_time-t_epoch,0)."s before the change",
    pick="ps","PowerShell script block by the same user on ".t_host.", ".round(_time-t_epoch,0)."s before the change",
    true(),"No process or script block from this user in the 3 minutes before. Likely a remote or API change (check Source IP), or process logging is missing")
| eval Privilege=case(
    match(TargetSid,"^S-1-5-32-(544|548|549|550|551)$") OR match(TargetSid,"^S-1-5-21-[0-9-]+-(512|518|519|520|526|527)$") OR match(lower(TargetUserName),"^(dnsadmins|administrators|domain admins|enterprise admins|schema admins|backup operators|account operators|server operators|print operators|group policy creator owners)$"),"CRITICAL",
    match(TargetSid,"^S-1-5-32-(555|580|578)$"),"HIGH",
    true(),"STANDARD")
| eval Severity=case(Privilege="CRITICAL","critical", Privilege="HIGH","high", true(),"medium")
| eval Group_Type=case(EventCode=4732,"Local (this machine)", EventCode=4728,"Domain global", EventCode=4756,"Universal", true(),"Unknown")
| eval Logon=case(logon_type="2","Interactive (console)", logon_type="3","Network (remote)", logon_type="4","Batch", logon_type="5","Service", logon_type="7","Unlock", logon_type="9","NewCredentials (runas /netonly)", logon_type="10","RemoteInteractive (RDP)", logon_type="11","CachedInteractive", true(),logon_type)
| eval Time=strftime(_time,"%Y-%m-%d %H:%M:%S")
| eval User=SubjectDomainName."\\".SubjectUserName
| eval Seconds_Before=if(pick="none",null(),round(_time-t_epoch,0))
| table Time Severity User TargetUserName Group_Type Privilege Tool t_cmd t_parent t_host Evidence Seconds_Before Logon src_ip src_workstation host
| rename TargetUserName as "Group", Group_Type as "Group Type", t_cmd as "Command", t_parent as "Tool Parent Process", t_host as "Tool Ran On", Seconds_Before as "Secs Before Change", Logon as "Logon Type", src_ip as "Source IP", src_workstation as "Source Workstation", host as "Change Logged On"
| fillnull value="-"
| sort 0 - Time
```

## How it works, step by step

1. **One pass over four log types:** group changes (4728/4732/4756), process creation (Sysmon 1 and Security 4688), and PowerShell script blocks (4104). Process and script events are pre-filtered at search time to commands that look like group changes, so volume stays low.
2. **Sort by time, then carry the latest tool forward** to each group change with `streamstats`, three ways: same host and logon session (strongest), same user name on any host (catches tools run from an admin workstation when the group change was logged on a DC), and same user SID in a PowerShell script block.
3. **Keep only self-adds** (`SubjectUserSid = MemberSid`) and drop SYSTEM, LOCAL SERVICE, NETWORK SERVICE and computer accounts.
4. **Accept a tool match only if it ran within 180 seconds before the change**, preferring the session match, then user match, then script block.
5. **Look up the logon** (4624) for that session to get the logon type and source IP or workstation.
6. **Classify the group** by SID (so it also works with localized group names) and map it to a severity.

## Severity

| Group | Privilege | Severity |
|-------|-----------|----------|
| Administrators, Account/Server/Print/Backup Operators, Domain Admins, Enterprise Admins, Schema Admins, Group Policy Creator Owners, Key Admins, DnsAdmins | CRITICAL | critical |
| Remote Desktop Users, Remote Management Users, Hyper-V Administrators | HIGH | high |
| Any other security group | STANDARD | medium |

## Mock-up of the output

This is hand-written to show the shape. The names, hosts and times are made up, and I have not run the query.

```
Time                 Severity  User             Group           Group Type             Privilege  Tool
2026-12-05 09:41:12  critical  CORP\jsmith      Administrators  Local (this machine)   CRITICAL   net.exe: net localgroup / net group
2026-12-05 10:15:03  critical  CORP\asmith      Domain Admins   Domain global          CRITICAL   PowerShell: Add-ADGroupMember
2026-12-05 11:02:47  high      CORP\bjones      Remote Desktop  Local (this machine)   HIGH       GUI: Local Users and Groups (lusrmgr.msc)
                                                Users
2026-12-05 11:30:20  medium    CORP\cchen       Finance-Share   Domain global          STANDARD   Unknown (no matching process or script block found)

Row 1
Command              net localgroup Administrators jsmith /add
Tool Parent Process  C:\Windows\System32\cmd.exe
Tool Ran On          LAPTOP-AB123
Evidence             Same host and same logon session, ran 4s before the change
Secs Before Change   4
Logon Type           Interactive (console)
Source IP            -
Source Workstation   -
Change Logged On     LAPTOP-AB123

Row 2
Command              Add-ADGroupMember -Identity "Domain Admins" -Members asmith
Tool Parent Process  C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe
Tool Ran On          ADMINPC-07
Evidence             Same user on ADMINPC-07, ran 6s before the change
Secs Before Change   6
Logon Type           Network (remote)
Source IP            10.20.5.77
Source Workstation   ADMINPC-07
Change Logged On     DC01

Row 4
Command              -
Evidence             No process or script block from this user in the 3 minutes before. Likely a remote or API change (check Source IP), or process logging is missing
Logon Type           Network (remote)
Source IP            10.20.9.31
Source Workstation   -
Change Logged On     DC02
```

Row 1 is the easy local case. Row 2 shows the cross-host case: the change was logged on a domain controller, but the tool ran on an admin workstation and was found by matching the user. Row 4 is the "unknown tool" case and the Source IP is your lead.

## Tuning

1. **Self-service groups.** Some groups let managers or owners add themselves legitimately. Exclude them by group SID or name right after the `where evt="groupadd"` line, for example `| where NOT match(lower(TargetUserName),"^(finance-share|dev-sandbox)$")`.
2. **Approved admins and jump hosts.** If your admins add themselves to local Administrators during maintenance, exclude by `SubjectUserName` plus the source host, never by user alone.
3. **Window and volume.** The `streamstats` steps run on everything the first line returns. Use 24 hours or less when running by hand. When scheduled every 15 minutes, use earliest `-20m@m` and latest `-5m@m`.
4. **Alerting.** Alert on `Severity=critical` or `high` and send `medium` to a dashboard. In Enterprise Security, add `risk_object=User, risk_score` fields and a Risk Analysis action.

## Variants

1. **Any member added, not only self-adds (privilege escalation by a different account):** delete `AND SubjectUserSid=MemberSid` from the `where` line, then add `| eval Added_Member=coalesce(MemberName,MemberSid)` and include `Added_Member` in the `table`.
2. **Privileged groups only:** add `| where Privilege="CRITICAL"` after the `Privilege` eval line.

## What it cannot do

1. **The tool match is a correlation, not proof.** A user who ran `net localgroup` for another reason in the same 3 minutes could be shown as the tool. Check `Evidence` and `Secs Before Change`.
2. **Interactive PowerShell without script block logging** has no command line, so the tool shows as unknown or just `powershell.exe`.
3. **Remote and API changes** (for example from RSAT on another machine, or an offensive tool run from outside) show a source IP but no tool unless the source machine logs process creation into Splunk.
4. **Changes made through LDAP directly** are also recorded in Directory Service Changes events (5136, `member` attribute), which this search does not use. Auditing for those needs separate setup.
5. **Cloud groups** (Entra ID, Microsoft 365) are not in Windows logs and need a different detection.
6. **Missing audit policy or missing DC logs** means missing events. Run the prerequisite searches first.

## Test it (lab only)

On a lab machine, run these as a local administrator with a **test account**, then wait one to two minutes:

```
net localgroup "Remote Desktop Users" %USERNAME% /add
```

```
Add-LocalGroupMember -Group "Remote Desktop Users" -Member $env:USERNAME
```

You should get a `high` row for each, with the tool matching `net.exe` and `PowerShell: Add-LocalGroupMember`. Remove your test membership afterwards with `net localgroup "Remote Desktop Users" %USERNAME% /delete`.

## Sources checked

1. Microsoft Learn: events 4732 and 4735 and the audit security group management pages (4728 and 4756 use the same fields; they do not record the workstation)
2. Splunk ESCU: "Detect New Local Admin account", "Windows Create Local Administrator Account Via Net", the `wineventlog_security` macro, and the PowerShell 4104 data source page (fields `ScriptBlockText`, `UserID`)
3. SigmaHQ: "User Added to Local Administrators Group" and "User Added To Highly Privileged Group"
4. TrustedSec: "The Quiet Phase" (match `SubjectLogonId` to 4624 `TargetLogonId` to find the source IP and workstation)
5. Blumira: Event ID 4732 write-up (the added member's name may be missing from the event)
