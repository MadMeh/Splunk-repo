# NemesIIS (CVE-2026-142748) — Splunk SOC Threat-Hunting Playbook

**Prepared:** 11 December 2026  
**Scope:** Microsoft IIS + classic ASP.NET on .NET Framework  
**Primary objective:** Detect exploitation, post-exploitation execution, credential/configuration theft, persistence, and possible re-entry after patching.

> **Important correction:** Treat this as a multi-stage investigation, not a single IOC search. A negative result does not prove the server is clean. The exploit is an HTTP request-path/code-generation issue; endpoint telemetry and IIS request logs are both required for strong coverage. Validate every field mapping against your own raw events before operationalising these searches.

---

## 1. Threat summary and scope

CVE-2026-142748 (“NemesIIS”) is an unauthenticated remote code-execution vulnerability affecting classic ASP.NET on .NET Framework hosted by IIS. Public reporting describes exploitation of the built-in ASP.NET `default.aspx` path, malicious request paths, ASP.NET dynamic compilation, and subsequent execution from IIS worker processes.

**Known high-value behaviours reported publicly:**

- `w3wp.exe` unexpectedly starts `vbc.exe`, `cmd.exe`, `powershell.exe`, `sqlps.exe`, or system discovery utilities.
- Proof/test commands include `NEMESIIS-RCE` and arithmetic via `set /a`.
- Command output redirected to temporary marker files such as `C:\Windows\Temp\o_*.txt`.
- Search activity targeting `machineKey`, `AutoGenKeys`, `connectionString`, and cloud access-key strings in web configuration/content.
- Temporary payloads and tools reported in `C:\Windows\Temp`, application-pool temp paths, and web roots.
- New or modified `.aspx`, `.ashx`, `.asmx`, `.config` files and suspicious files in Temporary ASP.NET Files.
- Persistence via local accounts, scheduled tasks, services, Run keys, web shells, and stolen ASP.NET machine keys.

These are hunting leads, not a complete or guaranteed list of attacker artefacts. Filenames, IPs, ports, command lines and payloads can change.

### Affected technology

Prioritise Windows servers running IIS with **ASP.NET on .NET Framework**. ASP.NET Core / .NET 5+ alone is not affected by this specific vulnerability. Include systems hosting third-party ASP.NET Framework applications (for example, Exchange, SharePoint, WSUS or other IIS-hosted applications) in asset scoping; confirm each product's vendor guidance.

Microsoft's December 2026 .NET Framework security update must be installed as applicable and the server restarted. Validate patch state and reboot state independently. If compromise is suspected, patching alone is not remediation: investigate first, then rotate ASP.NET machine keys and secrets accessible to the application pool from a clean administrative system.

---

## 2. Data sources and minimum telemetry

| Data source | Useful events / fields | What it proves |
|---|---|---|
| IIS W3C logs | `cs-method`, `cs-uri-stem`, `cs-uri-query`, `c-ip`, `cs-host`, `sc-status`, `sc-substatus`, `time-taken`, `cs(User-Agent)` | Inbound request path, source, response |
| Sysmon | Event 1 process create; 11 file create; 12–14 registry; 3 network (if enabled) | Process ancestry, files, registry, network |
| Windows Security | 4688 process creation; 4697 service install; 4698/4702 task create/update; 4720 account create; 4732 local group add; 1102 log clear | Execution and persistence |
| EDR process telemetry | Image, parent image, command line, user, hashes, signer, process GUID | Best process-tree visibility |
| DNS / proxy / firewall | source host, destination, domain, URL, port, bytes, action | Payload retrieval / C2 / egress |
| AV / EDR file events | path, hash, signer, verdict, create/modify time | Payload and web-shell artefacts |
| Asset / vulnerability inventory | OS, IIS role, .NET Framework, KB/build, reboot pending, exposure | Exposure and remediation status |

**Coverage warning:** IIS logs are not a substitute for endpoint process telemetry. Windows Event 4688 may not include full command lines unless command-line process auditing is enabled. Sysmon Event 1 or EDR process events are preferred for parent-child analysis.

---

## 3. Normalise field names first

The searches below use defensive `coalesce()` mappings where practical. Confirm your actual field names and sourcetypes. Common alternatives:

- Process image: `process_path`, `Image`, `NewProcessName`, `process_name`
- Parent image: `parent_process_path`, `ParentImage`, `CreatorProcessName`, `parent_process_name`
- Command line: `process`, `process_command_line`, `CommandLine`, `ProcessCommandLine`
- User: `user`, `User`, `SubjectUserName`, `user_name`
- Host: `dest`, `host`, `ComputerName`, `dvc`
- IIS URI: `cs_uri_stem`, `uri`, `uri_path`, `url`, `request_uri`
- IIS source IP: `c_ip`, `src`, `src_ip`, `client_ip`

Do not assume all fields exist in every data source. Use `| fieldsummary` or inspect representative `_raw` events to validate.

---

# 4. Priority 1 — IIS worker process spawning suspicious children

**Why:** Public incident reporting repeatedly identifies `w3wp.exe` launching command interpreters, compilers, PowerShell and discovery utilities.

```spl
index=* earliest=-30d
(
    EventCode=1 OR EventID=1 OR EventCode=4688 OR EventID=4688
    OR sourcetype=*process*
)
| eval image=lower(coalesce(Image, NewProcessName, process_path, process_name, process, ""))
| eval parent=lower(coalesce(ParentImage, CreatorProcessName, ParentProcessName, parent_process_path, parent_process_name, ""))
| eval cmd=coalesce(CommandLine, ProcessCommandLine, process_command_line, process, "")
| eval user_norm=coalesce(User, user, SubjectUserName, user_name, AccountName, "")
| eval host_norm=coalesce(dest, dvc, ComputerName, host)
| where match(parent, "(^|\\\\|/)w3wp\.exe$")
| where match(image, "(^|\\\\|/)(cmd|powershell|pwsh|vbc|csc|sqlps|wscript|cscript|rundll32|regsvr32|mshta|whoami|hostname|ipconfig|tasklist|netstat|net|route|findstr|certutil|bitsadmin)\.exe$")
| eval severity=case(
    match(image,"(cmd|powershell|pwsh|vbc|csc|sqlps|mshta|rundll32|regsvr32)\.exe$"),"HIGH",
    1=1,"MEDIUM")
| table _time host_norm user_norm parent image cmd ProcessGuid ParentProcessGuid process_id parent_process_id severity _raw
| sort 0 - _time
```

**Triage:** Confirm the parent is genuinely the IIS worker process for the relevant application pool. Review full command line, process hash/signature, user, process GUID, network connections and nearby file writes. Some application pools legitimately launch helpers; validate the application owner and baseline.

---

# 5. Priority 1 — Suspicious command-line indicators and exploit test strings

```spl
index=* earliest=-30d
(
    EventCode=1 OR EventID=1 OR EventCode=4688 OR EventID=4688
    OR sourcetype=*process*
)
| eval image=lower(coalesce(Image, NewProcessName, process_path, process_name, ""))
| eval parent=lower(coalesce(ParentImage, CreatorProcessName, ParentProcessName, parent_process_path, ""))
| eval cmd=lower(coalesce(CommandLine, ProcessCommandLine, process_command_line, process, _raw, ""))
| where match(parent,"w3wp\.exe")
    OR match(cmd,"nemesiis-rce|set\s+/a|machinekey|autogenkeys|connectionstring|aws_access_key_id")
| eval indicator=mvappend(
    if(match(cmd,"nemesiis-rce"),"NEMESIIS-RCE marker",null()),
    if(match(cmd,"set\s+/a"),"arithmetic proof/test command",null()),
    if(match(cmd,"machinekey|autogenkeys"),"ASP.NET machine-key discovery",null()),
    if(match(cmd,"connectionstring"),"connection-string discovery",null()),
    if(match(cmd,"aws_access_key_id"),"cloud credential discovery",null())
)
| where mvcount(indicator)>0
| table _time host user image parent cmd indicator _raw
| sort 0 - _time
```

**Note:** This search is deliberately broad. It can find legitimate admin scripts and source-code searches. The strongest context is an IIS process ancestry plus suspicious command line and adjacent file/network activity.

---

# 6. Priority 1 — ASP.NET machine-key and secret discovery

```spl
index=* earliest=-30d
(
    EventCode=1 OR EventID=1 OR EventCode=4688 OR EventID=4688
    OR sourcetype=*process*
)
| eval image=lower(coalesce(Image, NewProcessName, process_path, process_name, ""))
| eval parent=lower(coalesce(ParentImage, CreatorProcessName, ParentProcessName, parent_process_path, ""))
| eval cmd=lower(coalesce(CommandLine, ProcessCommandLine, process_command_line, process, _raw, ""))
| where match(cmd,"machinekey|autogenkeys|connectionstring|aws_access_key_id|web\.config|machine\.config")
| eval web_parent=if(match(parent,"w3wp\.exe"),"IIS worker parent","Other parent")
| table _time host user web_parent parent image cmd _raw
| sort 0 - _time
```

**Triage:** Determine whether the process searched for or read sensitive files, whether the action was performed by an approved deployment/backup tool, and whether the app's machine keys were explicitly configured or auto-generated. Avoid placing actual secrets in tickets or alert payloads.

---

# 7. Priority 1 — IIS process creating files in high-risk locations

Use Sysmon Event ID 11 or EDR file telemetry. Adjust field mappings.

```spl
index=* earliest=-30d (EventCode=11 OR EventID=11 OR sourcetype=*file*)
| eval image=lower(coalesce(Image, process_path, process_name, process, ""))
| eval parent=lower(coalesce(ParentImage, parent_process_path, parent_process_name, ""))
| eval target=lower(coalesce(TargetFilename, file_path, file_name, dest, path, ""))
| eval user_norm=coalesce(User, user, user_name, SubjectUserName, "")
| where match(image,"w3wp\.exe|vbc\.exe|cmd\.exe|powershell\.exe|pwsh\.exe|sqlps\.exe")
| where match(target,"(?i)(inetpub\\\\wwwroot|temporary asp\.net files|windows\\\\temp|appdata\\\\local\\\\temp|\\\\temp\\\\)")
    OR match(target,"(?i)\\.(aspx|ashx|asmx|config|dll|exe|ps1|bat|cmd)$")
| table _time host user_norm image parent target TargetFilename file_hash Hash _raw
| sort 0 - _time
```

**Triage:** Prioritise newly created or modified executable/script files under web roots, Temporary ASP.NET Files, Windows Temp and application-pool temp directories. Preserve suspicious files and hashes before removal. Confirm deployment/change records.

---

# 8. Priority 1 — Specific reported temporary artefact names

```spl
index=* earliest=-30d
(
    EventCode=11 OR EventID=11 OR sourcetype=*file*
    OR EventCode=1 OR EventID=1 OR sourcetype=*process*
)
| eval raw_l=lower(_raw)
| where match(raw_l,"\\\\windows\\\\temp\\\\(o_[a-z0-9]{6}\.txt|gp\.exe|nm-helper\.exe|svchost\.exe)")
    OR match(raw_l,"\\\\temp\\\\(o_[a-z0-9]{6}\.txt|gp\.exe|nm-helper\.exe|svchost\.exe)")
| table _time host user Image ParentImage TargetFilename CommandLine _raw
| sort 0 - _time
```

**Caution:** `svchost.exe` is a common legitimate Windows filename. Its presence in a temp directory is suspicious, but verify the full path, signature and hash. Do not alert on the basename alone.

---

# 9. Priority 1 — IIS access logs: suspicious request-path characteristics

This hunt is for unusual path characteristics, not a guaranteed exploit signature. The exploit can use encoded characters and path manipulation; proxies may decode or normalise paths before logging.

```spl
index=* earliest=-30d
(sourcetype=*iis* OR sourcetype=*w3c* OR source="*u_ex*")
| eval uri=coalesce(cs_uri_stem, uri_path, uri, request_uri, url, "")
| eval query=coalesce(cs_uri_query, query_string, query, "")
| eval method=upper(coalesce(cs_method, http_method, method, ""))
| eval src_ip=coalesce(c_ip, src_ip, src, client_ip, "unknown")
| eval status=coalesce(sc_status, status, status_code, "")
| eval host_norm=coalesce(cs_host, site, host, dvc)
| eval uri_l=lower(uri."?".query)
| eval uri_len=len(uri_l)
| eval encoded=if(match(uri_l,"%[0-9a-f]{2}|%u[0-9a-f]{4}"),1,0)
| eval traversal=if(match(uri_l,"\.\.|%2e|%252e|%5c|%2f|%5c"),1,0)
| eval unusual_quotes=if(match(uri_l,"%22|%27|%0a|%0d|%25"),1,0)
| eval default_aspx=if(match(uri_l,"default\.aspx"),1,0)
| where uri_len>180 OR (traversal=1 AND default_aspx=1) OR (unusual_quotes=1 AND default_aspx=1)
| stats count as requests
        values(method) as methods
        values(status) as statuses
        values(uri) as paths
        values(query) as queries
        max(uri_len) as max_uri_len
        values(encoded) as encoded_flag
        values(traversal) as traversal_flag
        values(unusual_quotes) as unusual_quote_flag
        by _time src_ip host_norm
| sort 0 - requests
```

**Important tuning:** IIS time bucketing is event-based here; for a stable aggregation window, add `bin _time span=5m` before `stats`. Validate how your proxy/WAF records the original URI. Do not assume every long URL or encoded path is malicious.

---

# 10. Priority 1 — HTTP POSTs to ASP.NET endpoints near suspicious activity

```spl
index=* earliest=-30d (sourcetype=*iis* OR sourcetype=*w3c*)
| eval uri=coalesce(cs_uri_stem, uri_path, uri, request_uri, "")
| eval method=upper(coalesce(cs_method, http_method, method, ""))
| eval src_ip=coalesce(c_ip, src_ip, src, client_ip, "unknown")
| eval status=coalesce(sc_status, status, status_code, "")
| eval host_norm=coalesce(cs_host, site, host, dvc)
| where method="POST" AND match(lower(uri),"\.(aspx|ashx|asmx)(/|$)")
| stats count as post_count
        values(uri) as endpoints
        values(status) as response_codes
        by host_norm src_ip
| sort 0 - post_count
```

This is a supporting hunt only. A POST to an ASP.NET endpoint is common. Correlate with suspicious URI structure, source reputation, unusual response behaviour and endpoint process events.

---

# 11. Priority 1 — Correlate IIS suspicious requests with IIS child process execution

This is a candidate correlation. It does not prove the request caused the process: load balancers, reverse proxies, NAT, clock skew and concurrent requests can break attribution.

```spl
| multisearch
    [ search index=* earliest=-30d (sourcetype=*iis* OR sourcetype=*w3c*)
      | eval event_type="iis"
      | eval src_norm=coalesce(c_ip, src_ip, src, client_ip, "unknown")
      | eval asset=lower(coalesce(cs_host, site, host, dvc))
      | eval uri=coalesce(cs_uri_stem, uri_path, uri, request_uri, "")
      | eval detail=upper(coalesce(cs_method, method, "" ))." ".uri
      | where len(uri)>180 OR match(lower(uri),"default\.aspx") AND match(lower(uri),"\.\.|%2e|%22|%27|%0a|%0d")
      | fields _time event_type asset src_norm detail ]
    [ search index=* earliest=-30d (EventCode=1 OR EventID=1 OR EventCode=4688 OR EventID=4688 OR sourcetype=*process*)
      | eval event_type="process"
      | eval asset=lower(coalesce(dest, dvc, ComputerName, host))
      | eval parent=lower(coalesce(ParentImage, CreatorProcessName, ParentProcessName, parent_process_path, ""))
      | eval image=lower(coalesce(Image, NewProcessName, process_path, process_name, ""))
      | eval detail=coalesce(CommandLine, ProcessCommandLine, process_command_line, process, "")
      | where match(parent,"w3wp\.exe") AND match(image,"(cmd|powershell|pwsh|vbc|sqlps|whoami|hostname|ipconfig|tasklist|netstat|findstr)\.exe")
      | fields _time event_type asset detail ]
| bin _time span=5m
| stats count values(event_type) as event_types values(src_norm) as sources values(detail) as evidence by _time asset
| where mvfind(event_types,"iis")>=0 AND mvfind(event_types,"process")>=0
| sort 0 - _time
```

**Before production:** Confirm the SPL parser supports `multisearch` and `mvfind` as written in your Splunk version. Ensure both sources map to the same server identity. For precise attribution, use EDR process GUIDs and IIS request IDs/correlation IDs where available.

---

# 12. Priority 2 — PowerShell / script engine launched by IIS

```spl
index=* earliest=-30d
(
    EventCode=1 OR EventID=1 OR EventCode=4688 OR EventID=4688
    OR sourcetype=*process*
)
| eval image=lower(coalesce(Image, NewProcessName, process_path, process_name, ""))
| eval parent=lower(coalesce(ParentImage, CreatorProcessName, ParentProcessName, parent_process_path, ""))
| eval cmd=coalesce(CommandLine, ProcessCommandLine, process_command_line, process, "")
| where match(parent,"w3wp\.exe")
    AND match(image,"(powershell|pwsh|sqlps|wscript|cscript)\.exe$")
| table _time host user parent image cmd ProcessGuid ParentProcessGuid _raw
| sort 0 - _time
```

Review encoded commands, download cradles, hidden windows, execution policy bypasses, remote URLs, in-memory loading and AMSI tampering indicators. Do not rely on one command-line keyword.

---

# 13. Priority 2 — Outbound network connections from IIS worker / spawned processes

Use Sysmon Event ID 3, EDR network events or network data. This is a candidate hunt; field mappings vary.

```spl
index=* earliest=-30d (EventCode=3 OR EventID=3 OR sourcetype=*network* OR sourcetype=*firewall*)
| eval image=lower(coalesce(Image, process_path, process_name, ""))
| eval parent=lower(coalesce(ParentImage, parent_process_path, parent_process_name, ""))
| eval dest_ip=coalesce(DestinationIp, dest_ip, dest, d_ip)
| eval dest_port=coalesce(DestinationPort, dest_port, d_port)
| eval dest_domain=coalesce(QueryName, query, dest_domain, domain, url_domain)
| eval src_host=coalesce(Computer, ComputerName, host, dvc)
| where match(image,"w3wp\.exe|cmd\.exe|powershell\.exe|pwsh\.exe|vbc\.exe|sqlps\.exe")
    OR match(parent,"w3wp\.exe")
| stats count
        values(image) as processes
        values(parent) as parents
        values(dest_port) as ports
        values(dest_domain) as domains
        values(dest_ip) as destinations
        by src_host
| sort 0 - count
```

Investigate newly observed destinations, rare domains, direct-to-IP connections, unusual ports, and network activity shortly after suspicious process creation. Enrich against internal allowlists and threat intelligence; do not block solely because an IP is unfamiliar.

---

# 14. Priority 2 — New or modified ASP.NET web files

Use Sysmon Event ID 11, EDR file telemetry, FIM or file inventory. If you have only periodic file inventory, compare snapshots.

```spl
index=* earliest=-30d (EventCode=11 OR EventID=11 OR sourcetype=*file*)
| eval file_path_l=lower(coalesce(TargetFilename, file_path, path, file_name, ""))
| eval proc=lower(coalesce(Image, process_path, process_name, ""))
| where match(file_path_l,"\\\\inetpub\\\\wwwroot\\\\|\\\\temporary asp\.net files\\\\|\\\\windows\\\\temp\\\\")
| where match(file_path_l,"(?i)\.(aspx|ashx|asmx|config|dll|exe|ps1|bat|cmd)$")
| table _time host user proc file_path_l TargetFilename file_hash Hash _raw
| sort 0 - _time
```

Investigate unexpected additions/changes, especially files created by IIS worker processes, command interpreters or scripting engines. Compare file timestamps, owner, ACL, hash, signature and deployment records.

---

# 15. Priority 2 — Persistence: accounts, groups, services, scheduled tasks, Run keys

### New local/domain accounts

```spl
index=* earliest=-30d (EventCode=4720 OR EventID=4720)
| table _time host SubjectUserName TargetUserName TargetDomainName _raw
| sort 0 - _time
```

### Local Administrators group additions

```spl
index=* earliest=-30d (EventCode=4732 OR EventID=4732)
| eval group=coalesce(TargetUserName, GroupName, Group_Name, "")
| where match(lower(group),"administrators|remote desktop users")
| table _time host SubjectUserName MemberName group _raw
| sort 0 - _time
```

### Service installation

```spl
(index=* EventCode=4697) OR (index=* EventCode=7045)
| table _time host EventCode SubjectUserName ServiceName ServiceFileName ImagePath StartType AccountName _raw
| sort 0 - _time
```

### Scheduled task creation / update

```spl
index=* earliest=-30d (EventCode=4698 OR EventID=4698 OR EventCode=4702 OR EventID=4702)
| table _time host EventCode SubjectUserName TaskName TaskContent _raw
| sort 0 - _time
```

### Run / RunOnce registry persistence (Sysmon 12–14)

```spl
index=* earliest=-30d (EventCode=12 OR EventID=12 OR EventCode=13 OR EventID=13 OR EventCode=14 OR EventID=14)
| eval target=lower(coalesce(TargetObject, ObjectName, registry_path, ""))
| where match(target,"\\\\software\\\\microsoft\\\\windows\\\\currentversion\\\\(run|runonce)")
| table _time host User Image EventCode target Details _raw
| sort 0 - _time
```

These events are not specific to NemesIIS. Correlate with the affected IIS host, application-pool identity, suspicious process tree and incident timeline.

---

# 16. Priority 2 — Security logging tampering

```spl
index=* earliest=-30d (EventCode=1102 OR EventID=1102 OR EventCode=4719 OR EventID=4719)
| table _time host EventCode SubjectUserName SubjectDomainName SubjectLogonId _raw
| sort 0 - _time
```

Look for log clearing or audit-policy changes near the suspected compromise window. Validate against approved maintenance.

---

# 17. Priority 2 — Search for machine-key and configuration file access

File-read telemetry is not universally collected by default. This search works only if EDR/Sysmon or Windows object-access auditing captures reads and the fields are mapped.

```spl
index=* earliest=-30d
(
    "machine.config" OR "web.config" OR "AutoGenKeys"
    OR "machineKey" OR "Temporary ASP.NET Files"
)
| eval raw_l=lower(_raw)
| eval proc=lower(coalesce(Image, process_path, process_name, ProcessName, ""))
| eval user_norm=coalesce(User, user, SubjectUserName, user_name, "")
| where match(raw_l,"machine\.config|web\.config|autogenkeys|machinekey|temporary asp\.net files")
| table _time host user_norm proc ObjectName ObjectType file_path TargetFilename CommandLine _raw
| sort 0 - _time
```

This is a broad text hunt and may return configuration-management activity, source code, detections and documentation. Verify whether an actual file read/access event occurred.

---

# 18. Exposure and patch validation

A Splunk event search cannot reliably determine vulnerability from process logs alone. Join a trusted asset/vulnerability inventory containing:

- Windows Server version/build and installed .NET Framework branches.
- IIS role and classic ASP.NET feature state.
- Relevant December 2026 .NET Framework security update status.
- Reboot pending / last boot time.
- Internet-facing status, reverse proxy/WAF and load-balancer membership.
- Application owner and business criticality.

Example **illustrative** inventory search (replace index and field names):

```spl
index=asset_inventory earliest=-7d
| eval iis=lower(coalesce(iis_installed, IIS, "unknown"))
| eval aspnet=lower(coalesce(aspnet_framework_enabled, aspnet, "unknown"))
| eval patched=lower(coalesce(dec_2026_dotnet_fix, patch_status, "unknown"))
| eval reboot=lower(coalesce(reboot_pending, pending_reboot, "unknown"))
| eval internet=lower(coalesce(internet_facing, exposed, "unknown"))
| where iis="yes" AND aspnet="yes"
| eval risk=case(
    patched!="yes" OR reboot="yes","CRITICAL - patch/reboot validation required",
    internet="yes","HIGH - verify patch and exposure",
    1=1,"REVIEW")
| table host os_version dotnet_version iis aspnet patched reboot internet risk owner last_seen
| sort risk host
```

Do not use a KB number copied from another OS as a universal patch test. Match Microsoft's package/build guidance to the exact operating system and .NET Framework branch. Confirm the update has taken effect after the required restart.

---

# 19. Investigation timeline — correlate the whole chain

For each suspect server, build a timeline from the earliest suspicious request through containment:

1. First suspicious IIS request: timestamp, original URI, source IP, method, host header, status/substatus.
2. WAF/reverse-proxy event: raw request URI, normalised URI, action, request ID.
3. ASP.NET compilation / temporary artefacts: relevant files and timestamps.
4. Process ancestry: `w3wp.exe` → child process → descendants; command line, user, hash, signer and process GUID.
5. File writes: web root, Temporary ASP.NET Files, Windows Temp, app-pool temp.
6. Secret discovery: machine-key/configuration searches and reads; connection strings and cloud credentials.
7. Network: DNS, proxy, firewall and EDR outbound activity.
8. Persistence: accounts, groups, services, tasks, Run keys, web shells.
9. Re-entry: authentication/session activity using potentially stolen ASP.NET machine keys after patching.
10. Containment and remediation: isolation, patch + restart, secret/key rotation, session invalidation, clean rebuild decision.

**Attribution limitation:** A five-minute time correlation is not proof that a particular HTTP request triggered a process. Prefer request IDs, EDR process GUIDs, server-side application logs and precise time synchronisation.

---

# 20. Risk scoring guide

| Evidence | Suggested priority |
|---|---|
| IIS worker launches `cmd.exe`, PowerShell, `vbc.exe` or `sqlps.exe` unexpectedly | Critical candidate |
| IIS process + exploit test marker / suspicious path + child process | Critical candidate |
| Machine-key or connection-string discovery on exposed IIS host | High |
| New web-root script/binary with suspicious process ancestry | Critical candidate |
| Temp-directory payload plus outbound connection | Critical candidate |
| New account/service/task/Run key on same server after exploit evidence | High |
| Suspicious URI only, with no endpoint corroboration | Medium / investigate |
| Long URI or encoded characters alone | Low / contextual |

Use your organisation's severity matrix. Do not automatically declare a confirmed compromise from a single broad indicator.

---

# 21. False-positive handling

Common benign causes include:

- Approved application deployment or compilation.
- Monitoring/backup agents interacting with web files.
- Web applications that legitimately invoke command-line utilities.
- Security scanners and vulnerability assessment tools.
- Reverse proxies/WAFs rewriting or encoding URLs.
- Administrators inspecting `web.config` or machine keys during maintenance.

**Do not globally suppress `w3wp.exe` child processes.** Use narrowly scoped allowlists tied to signed binary hash/path, approved host, application pool, account, command line and change window. Revalidate allowlists regularly.

---

# 22. Response and containment checklist

- [ ] Identify all IIS + classic ASP.NET/.NET Framework servers, including internet-facing and internal systems.
- [ ] Confirm applicable December 2026 .NET Framework update and restart state.
- [ ] Isolate suspected compromised hosts or remove them from load balancers, following incident procedures.
- [ ] Preserve IIS logs, WAF/proxy logs, EDR telemetry, memory where feasible, suspicious files and hashes.
- [ ] Hunt for web shells, temporary payloads, machine-key discovery and unexpected child processes.
- [ ] Investigate local accounts, privileged group changes, services, tasks, Run keys and log tampering.
- [ ] Search DNS/proxy/firewall logs for suspicious outbound connections and historical indicators.
- [ ] Patch and restart affected servers.
- [ ] From a clean administrative system, rotate ASP.NET machine keys and secrets accessible to the application pool where exposure/compromise cannot be excluded.
- [ ] In web farms, coordinate consistent new keys across nodes; plan for session invalidation and encrypted data impact.
- [ ] Rotate connection-string passwords, service credentials and cloud secrets accessible to the compromised application.
- [ ] Rebuild from a known-good image if integrity cannot be established.
- [ ] Monitor for re-entry after patching and key rotation.

---

# 23. Analyst handover template

**Incident:** Suspected NemesIIS / CVE-2026-142748  
**Affected host(s):**  
**Internet-facing:** Yes / No / Unknown  
**IIS + classic ASP.NET confirmed:** Yes / No / Unknown  
**Patch installed and reboot confirmed:** Yes / No / Unknown  
**First suspicious request (UTC):**  
**Source IP / proxy request ID:**  
**Suspicious URI / method / status:**  
**Process tree and command line:**  
**Files created or modified:**  
**Machine-key / config / secret access:**  
**Outbound destinations:**  
**Persistence indicators:**  
**EDR containment status:**  
**Secrets / machine keys rotated:**  
**Business owner / change reference:**  
**Assessment:** Benign / Suspicious / Likely compromised / Confirmed compromised  
**Evidence and rationale:**  
**Next actions / owner / due time:**  

---

## 24. References

- Microsoft Security Response Center — [CVE-2026-142748](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-142748)
- Microsoft — [Upgrade guidance and Azure WAF mitigations](https://techcommunity.microsoft.com/blog/azurenetworksecurityblog/addressing-cve-2026-142748-upgrade-guidance-and-azure-waf-mitigations/4580359)
- CrowdStrike — [Responds to mass opportunistic exploitation of NemesIIS](https://www.crowdstrike.com/en-us/blog/crowdstrike-responds-to-exploitation-nemesiis/)
- Bitdefender — [Technical advisory: NemesIIS RCE](https://www.bitdefender.com/en-au/blog/businessinsights/technical-advisory-nemesiis-rce-in-iis-and-aspnet-framework-cve-2026-142748)
- CERT-EU — [Security Advisory 2026-024](https://www.cert.europa.eu/publications/security-advisories/2026-024)
- Huntress — [NemesIIS advisory](https://support.huntress.io/hc/en-us/articles/58413236199955-2026-December-NemesIIS)
- Sophos — [NemesIIS advisory](https://www.sophos.com/en-us/security-advisories/sophos-sa-20261210-nemesiis)
- Triskele Labs — [NemesIIS exploitation advisory](https://www.triskelelabs.com/resources/actively-exploited-unauthenticated-rce-in-asp.net-on-iis-nemesiis-cve-2026-142748-patch-immediately)

---

## 25. Production deployment notes

1. Replace `index=*` with the correct indexes and narrow the time range for scheduled detections.
2. Validate sourcetypes, CIM mappings and field extractions with real raw events.
3. Run each hunt in historical mode; measure baseline volume and false positives.
4. Separate high-confidence process-chain detections from lower-confidence URI/keyword hunts.
5. Add host criticality, internet exposure and asset owner enrichment.
6. Set alert suppression by host/process GUID only where justified; do not suppress all activity from IIS.
7. Ensure alert payloads include host, timestamp, user, parent/child image, command line, source/destination and raw event reference.
8. Confirm ingestion health and retention for IIS, EDR, DNS, proxy and firewall telemetry.
9. Test with approved simulation or replay data in a controlled environment.
10. Revisit this playbook as vendor and threat-intelligence reporting evolves.

**Coverage statement:** This playbook maximises practical coverage across common Splunk telemetry, but no query can guarantee detection of every exploit attempt. Missing IIS logs, absent command-line auditing, endpoint tampering, URI normalisation, short retention or uncollected file/network events can create blind spots.
