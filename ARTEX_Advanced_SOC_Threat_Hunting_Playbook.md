# ARTEX Defensive Threat-Hunting Pack
## Splunk Enterprise | Windows + Proxy + Microsoft Entra ID

**Prepared:** 15 December 2026  
**Purpose:** Defensive detection engineering, threat hunting and incident investigation.  
**Scope:** ARTEX and ARTEX-like agentic offensive frameworks.  
**Status:** Analyst-authored starting pack. Validate field mappings, performance and false positives before production deployment.

> **Important:** A match does not prove ARTEX attribution. ARTEX uses ordinary offensive tools and techniques; a capable operator can change user agents, IPs and other fingerprints. Prioritise behaviour, sequence and corroborating evidence.

---

## 1. Executive summary

ARTEX is an LLM-driven, multi-agent penetration-testing framework. Microsoft describes its durable observable behaviour as bursts of varied requests, repeated attempts and rapid transitions between attack stages. The FBI published an ARTEX threat overview on 13 November 2026.

This pack is based on:
- Microsoft Threat Intelligence, 25 November 2026.
- FBI FLASH-20261113-001, 13 November 2026.
- ThreatDefence `agentic-attack-detections` GitHub repository and its ARTEX README/source-code-signals Markdown.
- The user's available telemetry: Windows, proxy and Entra ID.

The GitHub detection repository is useful research, not a vendor guarantee. Its ARTEX README labels the rules experimental and says its network tests use synthetic PCAP traffic rather than captured ARTEX intrusions. Independently validate before alerting.

## 2. GitHub research reviewed

| Source | Why it matters | Use in this pack |
|---|---|---|
| [ThreatDefence/agentic-attack-detections](https://github.com/ThreatDefence/agentic-attack-detections) | Multi-framework detection repository; Splunk app, Sigma, KQL, indicators and test material | Cross-check coverage and operational caveats |
| [ARTEX detection README](https://github.com/ThreatDefence/agentic-attack-detections/blob/main/frameworks/artex/README.md) | Lists ARTEX-specific hunts, indicator confidence, Microsoft thresholds and experimental status | Prioritise high-value behaviours |
| [ARTEX source-code-signals.md](https://github.com/ThreatDefence/agentic-attack-detections/blob/main/frameworks/artex/source-code-signals.md) | Documents source-derived network signals and how easily they can change | Add optional enrichment, not hard dependencies |
| [Microsoft ARTEX research](https://www.microsoft.com/en-us/security/blog/2026/11/25/what-defenders-need-to-know-artex-agentic-ai-framework-threat-actors-abuse/) | Primary vendor research with behavioural examples and hunting thresholds | Main detection baseline |
| [FBI ARTEX FLASH](https://www.ic3.gov/CSA/2026/261113.pdf) | Government threat overview and TTP/IOC context | Incident-response context |

### Key GitHub findings and caveats

The reviewed GitHub README describes:
- 100 distinct paths and 50 HTTP client errors in one minute as a high-speed web hunting threshold.
- Web/database service process command bursts.
- Script files written into web directories.
- Multiple service-principal sign-ins from one IP.
- Application credential changes and role assignments by the same identity.
- User-agent indicators such as `artex-enrich/*` and `norma/*`.
- Separate source-derived signals such as `Go-http-client/1.1`, `spa-api-recon`, `artex-update-check`, and `X-Keenable-Title: ARTEX`.

Treat each indicator according to its provenance and confidence. Some are source-code defaults; others are seen in reporting or are configurable. The GitHub README explicitly warns that the branded strings, paths and markers do not all appear in public source code and may be chosen at run time.

The GitHub repository also states that the published PCAP is synthetic and that its rules have not been validated against a captured ARTEX intrusion. It is experimental. Do not blindly import all IOCs or block every listed IP.

---

## 3. Data prerequisites and field mapping

The queries below are templates. Replace index and sourcetype names and confirm fields against representative raw events.

| Source | Example events / fields | Minimum useful data |
|---|---|---|
| Proxy / WAF | `src_ip`, `dest_host`, `uri`, `status`, `user_agent`, `http_method` | Client IP, destination host, URI/path, status, user agent, timestamp |
| Windows Security | 4624, 4625, 4648, 4672, 4688, 4697, 4698, 4720, 4728, 4732, 4756, 1102 | Account, host, source IP, logon type, process and change details |
| Sysmon (if deployed) | Event ID 1, 3, 11, 12–14 | Process ancestry, network, file and registry activity |
| PowerShell (if enabled) | Event ID 4104 | Script block content and execution context |
| Entra sign-ins | User sign-ins and service-principal sign-ins | IP, app ID, service principal ID, result code, resource, user agent |
| Entra audit | Application/service-principal credential and directory role changes | Actor ID, actor type, operation, target object ID, result |

**Do not assume Entra user sign-ins and service-principal sign-ins are the same dataset.** Collect workload identity sign-in logs separately. For audit events, inspect the raw JSON and map nested actor and target fields explicitly.

### Suggested normalized fields

| Normalized field | Proxy | Windows | Entra |
|---|---|---|---|
| `entity_ip` | Client/source IP | `IpAddress` where present | `IPAddress` |
| `entity_user` | Authenticated proxy user | Target/subject account | UPN or actor identity |
| `entity_host` | Destination host | Computer/host | Device or resource where available |
| `entity_app` | Web application / host | N/A | App ID / service principal ID |
| `event_action` | HTTP request | Event ID / process | Operation / sign-in result |

Use stable IDs (SID, Entra object ID, app ID, device ID) where possible. Display names and IP addresses are not reliable universal join keys.

---

## 4. Priority 1 — Proxy machine-speed reconnaissance

**Objective:** Find a single source rapidly probing many paths and generating many client errors. Microsoft published a threshold of 100 distinct paths and 50 client errors in one minute.

```spl
index=proxy earliest=-24h
| eval src_norm=coalesce(src_ip,src,client_ip,c_ip)
| eval dest_norm=lower(coalesce(dest_host,cs_host,host,dest))
| eval uri_norm=coalesce(uri_path,uri,cs_uri_stem,request,url)
| eval ua_norm=lower(coalesce(user_agent,http_user_agent,cs_user_agent,""))
| eval status_norm=tonumber(coalesce(status,http_status,sc_status))
| where isnotnull(src_norm) AND isnotnull(uri_norm)
| bin _time span=1m
| stats
    count AS request_count
    dc(uri_norm) AS distinct_paths
    count(eval(status_norm>=400 AND status_norm<500)) AS client_errors
    count(eval(status_norm>=500 AND status_norm<600)) AS server_errors
    values(ua_norm) AS user_agents
    values(uri_norm) AS sample_paths
    by _time src_norm dest_norm
| where distinct_paths>=100 AND client_errors>=50
| eval detection="Machine-speed web reconnaissance"
| sort 0 - distinct_paths - client_errors
```

**Why group by destination host:** avoids combining unrelated web applications behind a shared proxy or NAT into one artificial burst.

**Tuning:** If the proxy aggregates multiple requests, check whether the source IP is the original client IP or a proxy/load-balancer address. If the proxy logs only sampled requests, the thresholds will undercount.

## 5. Priority 1 — ARTEX-associated user-agent and source-code markers

**Objective:** Find known markers as supporting evidence. This is not a standalone attribution rule.

```spl
index=proxy earliest=-30d
| eval ua=lower(coalesce(user_agent,http_user_agent,cs_user_agent,""))
| eval uri=lower(coalesce(uri,uri_path,cs_uri_stem,request,""))
| eval headers=lower(coalesce(request_headers,http_request_headers,""))
| eval marker=case(
    like(ua,"%artex-enrich/%"),"Microsoft-reported artex-enrich user agent",
    like(ua,"%norma/%"),"Microsoft-reported norma user agent",
    like(ua,"%spa-api-recon%"),"Community source-code signal: spa-api-recon",
    like(ua,"%artex-assessment/1.0%"),"Self-declared ARTEX assessment user agent",
    like(headers,"%x-keenable-title: artex%"),"Community source-code signal: ARTEX header",
    like(ua,"%go-http-client/1.1%"),"Generic Go HTTP client; low confidence alone",
    like(ua,"%artex-update-check%"),"Community source-code signal: update check",
    true(),null()
)
| eval src_norm=coalesce(src_ip,src,client_ip,c_ip)
| eval dest_norm=coalesce(dest_host,cs_host,host)
| where isnotnull(marker) AND isnotnull(src_norm)
| stats count values(ua) AS user_agents values(uri) AS paths values(headers) AS header_samples
    by src_norm dest_norm marker
| sort 0 - count
```

**Field note:** The query normalises `src_norm` and `dest_norm` before aggregation so it can be pasted directly after index/sourcetype field validation.

**Confidence guidance:**
- Exact ARTEX-named marker: strong lead, still validate source and context.
- `norma/*` and `artex-enrich/*`: useful reported indicators, but configurable/replaceable.
- `Go-http-client/1.1`: generic; do not alert on it alone.
- `ARTEX-Assessment/1.0`: self-declared assessment marker; verify engagement authorisation.
- JA3/JA4 and TLS features: optional enrichment only. Proxying and toolchain changes can alter fingerprints.

## 6. Priority 1 — Web or database service spawning shells and download tools

**Objective:** Detect a web/database service process launching command interpreters or utilities. This is one of the highest-value endpoint behaviours in Microsoft's report.

Example indexes: `index=windows` and/or `index=sysmon`. Confirm whether your endpoint source is Sysmon, Windows 4688, EDR, or a combination.

```spl
(index=windows OR index=sysmon)
(EventCode=1 OR EventCode=4688)
| eval child=lower(coalesce(Image,NewProcessName,ProcessName,""))
| eval parent=lower(coalesce(ParentImage,ParentProcessName,CreatorProcessName,""))
| eval cmd=coalesce(CommandLine,Process_Command_Line,ProcessCommandLine,"")
| eval acct=coalesce(User,SubjectUserName,Account_Name,TargetUserName,"unknown")
| eval host_norm=lower(coalesce(host,Computer,ComputerName))
| where match(parent,"(w3wp|httpd|apache|nginx|php|tomcat|java|node|sqlservr|mysqld)")
    AND match(child,"(cmd\\.exe|powershell\\.exe|pwsh\\.exe|bash|sh$|curl\\.exe|curl$|wget|nc\\.exe|ncat|certutil\\.exe|python)")
| eval parent_base=replace(parent,"^.*[\\\\/]","")
| eval child_base=replace(child,"^.*[\\\\/]","")
| table _time host_norm acct parent_base child_base cmd EventCode ProcessGuid ParentProcessGuid
| sort 0 _time
```

### 6A. Detect command bursts

Microsoft describes 10 different command lines in five minutes as a hunt threshold. This query counts distinct command lines by host, parent service and account.

```spl
(index=windows OR index=sysmon)
(EventCode=1 OR EventCode=4688)
| eval child=lower(coalesce(Image,NewProcessName,ProcessName,""))
| eval parent=lower(coalesce(ParentImage,ParentProcessName,CreatorProcessName,""))
| eval cmd=coalesce(CommandLine,Process_Command_Line,ProcessCommandLine,child)
| eval acct=coalesce(User,SubjectUserName,Account_Name,TargetUserName,"unknown")
| eval host_norm=lower(coalesce(host,Computer,ComputerName))
| where match(parent,"(w3wp|httpd|apache|nginx|php|tomcat|java|node|sqlservr|mysqld)")
    AND match(child,"(cmd\\.exe|powershell\\.exe|pwsh\\.exe|bash|sh$|curl|wget|nc|ncat|certutil|python)")
| bin _time span=5m
| stats count AS process_events dc(cmd) AS distinct_commands
    values(cmd) AS command_samples values(child) AS child_images
    by _time host_norm parent acct
| where distinct_commands>=10
| sort 0 - distinct_commands
```

**False positives:** deployment agents, application build workers, Java/Node services, legitimate diagnostics, approved web shells in test environments. Validate parent process, account, command line, signer, hash, process GUID and outbound connection.

## 7. Priority 1 — New script files in web-accessible directories

This requires Sysmon Event ID 11, EDR file telemetry or equivalent. Windows Security logs alone may not provide reliable file-creation visibility.

```spl
(index=sysmon EventCode=11) OR (index=edr event_type=file_create)
| eval file=lower(coalesce(TargetFilename,FilePath,file_path,""))
| eval proc=lower(coalesce(Image,ProcessName,process_path,""))
| eval host_norm=lower(coalesce(host,Computer,ComputerName))
| eval acct=coalesce(User,AccountName,user,"unknown")
| where match(file,"\\\\(inetpub\\\\wwwroot|wwwroot|htdocs|html|webapps|uploads)\\\\")
    AND match(file,"\\.(aspx?|ashx|asmx|php|jsp|jspx|war)$")
| bin _time span=10m
| stats count AS writes dc(file) AS distinct_files
    values(file) AS files values(proc) AS writers
    by _time host_norm acct
| where distinct_files>=3
| sort 0 - distinct_files
```

A single suspicious write by a database server or web service process may be worth immediate review even if the three-file threshold is not reached. Confirm file path, hash, signer, process ancestry, web access and whether the file is executable by the application.

## 8. Priority 1 — Windows failed logons followed by success

**Objective:** Identify a successful Windows logon preceded by repeated failures for the same account, source IP and destination host.

```spl
index=windows (EventCode=4624 OR EventCode=4625) earliest=-24h
| eval event_code=tonumber(EventCode)
| eval account=lower(coalesce(TargetUserName,Account_Name,AccountName,user))
| eval src=coalesce(IpAddress,Source_Network_Address,src_ip)
| eval host_norm=lower(coalesce(Computer,ComputerName,host))
| eval logon_type=coalesce(LogonType,Logon_Type)
| where isnotnull(account) AND isnotnull(src) AND src!="-"
    AND src!="127.0.0.1" AND src!="::1"
| sort 0 src account host_norm _time
| streamstats time_window=5m
    count(eval(event_code=4625)) AS preceding_failures
    by src account host_norm
| where event_code=4624 AND preceding_failures>=4
| table _time src account host_norm preceding_failures logon_type TargetLogonId AuthenticationPackageName
| sort 0 - preceding_failures
```

**Important:** Validate `streamstats time_window` support and event timestamp ordering in your Splunk version. For events with identical timestamps, use event record ID or source sequence where available. Do not confuse 4624 Logon Type 3 (network) with Type 10 (remote interactive/RDP).

## 9. Priority 1 — Entra service-principal sign-in failures followed by success

**Objective:** Detect invalid/expired client-secret failures followed by success, or one source IP authenticating as several service principals.

Requires service-principal sign-in logs. Replace index/sourcetype and field names with your connector's schema.

```spl
index=entra sourcetype=*service*signin* earliest=-24h
| eval src=coalesce(IPAddress,ipAddress,src_ip)
| eval sp_id=coalesce(ServicePrincipalId,servicePrincipalId,AppId,appId)
| eval sp_name=coalesce(ServicePrincipalName,servicePrincipalName,AppDisplayName,appDisplayName)
| eval result=tostring(coalesce(ResultType,resultType,ErrorCode))
| eval is_success=if(result="0",1,0)
| eval is_secret_failure=if(result IN ("7000215","7000222"),1,0)
| where isnotnull(src)
| bin _time span=1h
| stats count AS attempts
    dc(sp_id) AS distinct_service_principals
    count(eval(is_secret_failure=1)) AS secret_failures
    count(eval(is_success=1)) AS successes
    values(sp_name) AS service_principals
    values(result) AS result_codes
    by _time src
| where (secret_failures>0 AND successes>0) OR distinct_service_principals>=3
| sort 0 - distinct_service_principals - secret_failures
```

Microsoft's published pattern includes one IP accessing three or more applications within an hour with both failures and successes. Validate whether your connector stores the result code as a string or number.

## 10. Priority 1 — Entra application credential change and role assignment by same actor

**Objective:** Detect an identity adding an application/service-principal credential and then assigning a privileged role. The correlation key must be the actor's stable Entra object ID or service principal ID, not a display name or IP alone.

This query assumes the Entra audit JSON is available in `_raw`. Validate JSON paths on sample events before scheduling.

```spl
index=entra sourcetype=*audit* earliest=-24h
| spath input=_raw
| eval operation=lower(coalesce(ActivityDisplayName,OperationName,activityDisplayName,operationName,""))
| eval result=lower(coalesce(Result,result,""))
| eval actor_user_id=coalesce('InitiatedBy.user.id','initiatedBy.user.id')
| eval actor_sp_id=coalesce('InitiatedBy.app.servicePrincipalId','initiatedBy.app.servicePrincipalId')
| eval actor_upn=coalesce('InitiatedBy.user.userPrincipalName','initiatedBy.user.userPrincipalName')
| eval actor=coalesce(actor_sp_id,actor_user_id,actor_upn)
| eval credential_change=if(match(operation,"credential|certificate|secret"),1,0)
| eval role_change=if(match(operation,"add member to role|add app role assignment|role assignment"),1,0)
| where result="success" AND isnotnull(actor)
| bin _time span=1h
| stats
    sum(credential_change) AS credential_changes
    sum(role_change) AS role_changes
    values(operation) AS operations
    values(actor_upn) AS actor_upns
    values(_raw) AS audit_evidence
    by _time actor
| where credential_changes>0 AND role_changes>0
| sort 0 - credential_changes - role_changes
```

**Limitations:** Operation names differ between Entra audit categories and connector schemas. This broad keyword match is a discovery hunt, not a final detection. Inspect the raw audit record and ensure the credential and role events target the same application or service principal where that is the intended hypothesis. Add a target object ID correlation after mapping `TargetResources` in your data.

## 11. Priority 2 — PowerShell script-block hunting

Requires PowerShell Script Block Logging (Event ID 4104). This keyword hunt is not proof of maliciousness.

```spl
index=windows EventCode=4104 earliest=-24h
| eval script=lower(coalesce(ScriptBlockText,Message,""))
| where match(script,"downloadstring|invoke-webrequest|invoke-restmethod|frombase64string|start-bitstransfer|webclient|encodedcommand")
| table _time host UserID ScriptBlockId Path script
| sort 0 - _time
```

Correlate with process creation (4688/Sysmon 1), parent process, network connections, file writes and the user's expected administrative activity. Do not alert on a keyword alone.

## 12. Correlation design — do not join everything on IP

A robust ARTEX investigation uses separate entity relationships:

1. **Network:** proxy client IP + destination host + request path + user agent.
2. **Endpoint:** device/host + process GUID + parent process GUID + account SID + timestamp.
3. **Windows identity:** host + target SID/account + source IP + logon ID + timestamp.
4. **Entra identity:** user object ID or service principal ID + app ID + source IP + correlation/request ID + timestamp.
5. **Cross-source:** join on a stable account, device, application or asset identity when that relationship is evidenced.

Avoid a single `append` query that treats a source IP as a universal key. NAT, proxies, VPNs, cloud egress and missing IP fields can create false relationships. A time bucket is a triage grouping, not proof that one event caused another.

### Recommended correlation windows

| Sequence | Window | Evidence |
|---|---:|---|
| Proxy burst → web-service child shell | 0–15 minutes | Same destination asset; process ancestry and request timeline |
| Failed Windows logons → successful logon | 5 minutes | Same account, source and destination; event-level order |
| Service-principal secret failures → success | 1 hour | Same IP; app/service principal IDs and result codes |
| App credential addition → privileged role assignment | 1 hour | Same actor ID and preferably same target app ID |
| Web-server shell → script file write | 10 minutes | Same host and process/asset context |
| Suspicious sign-in → application resource access | 15–60 minutes | Same user/app identity and request/correlation IDs |

---

## 13. KQL equivalents for Sentinel / Defender XDR

These are optional equivalents for environments with the corresponding tables. They are not required to run the Splunk pack.

### 13A. Web request burst (CommonSecurityLog example)

```kql
CommonSecurityLog
| where TimeGenerated > ago(24h)
| extend ClientIP=SourceIP, Path=RequestURL, UA=DeviceCustomString1
| summarize
    Requests=count(),
    UniquePaths=dcount(Path),
    ClientErrors=countif(toint(DeviceCustomNumber1) between (400 .. 499)),
    UserAgents=make_set(UA, 10)
    by ClientIP, DestinationHostName, bin(TimeGenerated, 1m)
| where UniquePaths >= 100 and ClientErrors >= 50
| order by UniquePaths desc
```

Confirm your proxy connector's actual status-code and user-agent fields. `DeviceCustomNumber1` is not a universal HTTP status field.

### 13B. Web/database service spawning shells (Defender XDR)

```kql
let ServiceProcesses = dynamic([
 "w3wp.exe","httpd.exe","apache2","nginx.exe","php-cgi.exe","php-fpm",
 "tomcat.exe","java.exe","node.exe","sqlservr.exe","mysqld.exe"
]);
let ChildTools = dynamic([
 "cmd.exe","powershell.exe","pwsh.exe","bash","sh","curl.exe","curl",
 "wget","nc.exe","ncat.exe","certutil.exe","python.exe"
]);
DeviceProcessEvents
| where Timestamp > ago(24h)
| where InitiatingProcessFileName in~ (ServiceProcesses)
| where FileName in~ (ChildTools)
| project Timestamp, DeviceName, AccountName, InitiatingProcessFileName,
          FileName, ProcessCommandLine, InitiatingProcessCommandLine,
          ProcessId, InitiatingProcessId
| order by Timestamp desc
```

### 13C. Service-principal failures and successes

```kql
AADServicePrincipalSignInLogs
| where TimeGenerated > ago(24h)
| summarize
    Failures=countif(ResultType in ("7000215","7000222")),
    Successes=countif(ResultType == "0"),
    ServicePrincipals=dcount(ServicePrincipalId),
    Applications=make_set(ServicePrincipalName, 20),
    FirstSeen=min(TimeGenerated),
    LastSeen=max(TimeGenerated)
    by IPAddress, bin(TimeGenerated, 1h)
| where (Failures > 0 and Successes > 0) or ServicePrincipals >= 3
| order by ServicePrincipals desc, Failures desc
```

---

## 14. MITRE ATT&CK mapping

| Behaviour | Technique | ID |
|---|---|---|
| Active scanning | Active Scanning | T1595 |
| Exploitation of public-facing app | Exploit Public-Facing Application | T1190 |
| Password spraying | Brute Force: Password Spraying | T1110.003 |
| Valid account use | Valid Accounts | T1078 |
| Shell / PowerShell execution | Command and Scripting Interpreter | T1059 |
| PowerShell | PowerShell | T1059.001 |
| Web shell persistence | Server Software Component: Web Shell | T1505.003 |
| Downloading tools/payloads | Ingress Tool Transfer | T1105 |
| Credential files | Unsecured Credentials | T1552 |
| Private keys | Unsecured Credentials: Private Keys | T1552.004 |
| Application credential addition | Additional Cloud Credentials | T1098.001 |
| Privileged cloud role assignment | Additional Cloud Roles | T1098.003 |
| Cloud service discovery | Cloud Service Discovery | T1526 |
| RDP lateral movement | Remote Services: RDP | T1021.001 |
| Cloud account discovery | Cloud Account | T1087.004 |

Map only techniques supported by evidence. Do not assign a technique merely because an alert title contains similar wording.

---

## 15. False-positive controls

| Detection | Common benign explanation | Validation |
|---|---|---|
| High path/request burst | Approved scanner, crawler, API test | Scanner inventory, change ticket, owner, test window |
| ARTEX/norma UA | Approved security assessment or copied UA | Confirm engagement, source ownership and request behaviour |
| Web service starts shell | Deployment, diagnostics, application build | Parent/child chain, signer, command, service account, ticket |
| Web-directory script write | Release/deployment pipeline | File hash, repository/build artefact, writer process, owner |
| Failed sign-ins then success | User typo, app secret rotation, NAT | Exact sequence, result codes, account/app ownership, source |
| New app credential | Planned rotation/deployment | Change record, target app, actor ID, credential metadata |
| Role assignment | Approved IAM/PIM operation | Role, target object, actor, approval and time window |

Do not create permanent exclusions based only on source IP, process name or user agent. Use scoped exceptions with an owner, justification, expiry and periodic review.

---

## 16. Risk and alerting model

Prefer Splunk Enterprise Security Risk-Based Alerting if available. Keep risk objects separate:
- `src_ip`
- `host`
- `user` / SID
- Entra object ID
- service principal ID / app ID

Illustrative risk increments (tune against your environment):
- ARTEX-specific marker: +15
- Machine-speed request burst: +20
- Web/database service spawns shell: +30
- Suspicious script write in web directory: +25
- Failed service-principal secret attempts followed by success: +25
- Credential addition plus privileged role assignment by same actor: +35

Do not add points repeatedly for duplicate events or multiple detections derived from the same underlying event. Use event IDs, process GUIDs, request IDs and suppression windows to deduplicate.

### Suggested initial schedules

| Search | Schedule | Lookback | Initial handling |
|---|---:|---:|---|
| Proxy machine-speed burst | Every 5 min | 10 min | High |
| ARTEX UA/marker hunt | Every 15 min | 1 hour | Medium; high if corroborated |
| Web service child shell | Every 5 min | 10 min | High / critical based on context |
| Web-directory script writes | Every 5 min | 15 min | High |
| Windows failed → success | Every 5 min | 10 min | High |
| Service-principal anomalies | Every 10 min | 2 hours | High |
| Credential + role correlation | Every 10 min | 2 hours | Critical review |

These are starting schedules, not vendor-prescribed values. Use overlapping windows, deduplication, ingestion-delay allowances and alert suppression. Confirm scheduler load and search concurrency.

---

## 17. Analyst investigation playbook

### Phase 1 — Triage
1. Record alert ID, search name, time range and timezone.
2. Identify the source IP, destination asset, user, application and device.
3. Establish whether the source is a known scanner, VPN, NAT or proxy.
4. Preserve original raw events and event IDs.
5. Check whether an approved test or change was underway.

### Phase 2 — Network
1. Search proxy/WAF logs for the source and destination.
2. Review request rate, distinct paths, methods, response codes and user agents.
3. Look for repeated variations of the same path or technique.
4. Review redirects, authentication endpoints and API paths.
5. Identify outbound connections from the affected server if proxy/firewall telemetry supports it.

### Phase 3 — Windows
1. Review 4625, 4624, 4648 and 4672.
2. Validate logon type, source, account SID, destination host and logon ID.
3. Review 4688/Sysmon 1 process ancestry and command lines.
4. Review PowerShell 4104 where enabled.
5. Review service/task creation, group membership changes, account creation and log clearing.
6. Review Sysmon 11/file telemetry for web-directory script writes if collected.

### Phase 4 — Entra
1. Review interactive and non-interactive user sign-ins.
2. Review service-principal sign-ins separately.
3. Inspect invalid/expired client-secret result codes.
4. Review application credential and certificate changes.
5. Review directory role assignments and OAuth consent.
6. Correlate by actor object ID, target app ID, service principal ID and time.
7. Check downstream Graph, SharePoint, Exchange and Key Vault activity if those audit sources are available.

### Phase 5 — Scope, contain and recover
1. Escalate to incident response if compromise is strongly suspected.
2. Preserve logs, process metadata, file hashes and cloud audit evidence.
3. Revoke sessions and rotate exposed credentials/secrets through approved procedures.
4. Disable or restrict compromised accounts/apps where justified.
5. Remove unauthorised credentials and privileged role assignments.
6. Isolate affected endpoints if required by incident-response policy.
7. Check lateral movement and connected third-party systems.
8. Validate eradication and monitor for re-entry.

Do not disable a production service principal without checking dependencies and coordinating with its owner. Do not block shared cloud IPs solely because they appear in a historical feed.

---

## 18. Deployment and validation checklist

- [ ] Confirm proxy, Windows and Entra indexes/sourcetypes.
- [ ] Confirm field mappings using raw sample events.
- [ ] Confirm Windows 4688 command-line auditing is enabled where appropriate.
- [ ] Confirm Sysmon/EDR process and file telemetry coverage.
- [ ] Confirm PowerShell 4104 coverage where appropriate.
- [ ] Confirm Entra service-principal sign-in ingestion.
- [ ] Confirm Entra audit log ingestion and nested JSON extraction.
- [ ] Run each hunt over 7–30 days of historical data.
- [ ] Record alert volume and known benign sources.
- [ ] Test with approved simulation or replay data in a controlled lab.
- [ ] Validate event ordering and timezone/ingestion delay.
- [ ] Add asset criticality and owner enrichment.
- [ ] Create scoped, expiring allowlists.
- [ ] Add suppression/deduplication keys.
- [ ] Document blind spots and missing telemetry.
- [ ] Enable production alerts only after analyst validation.

### Coverage limitations

This user's stated sources do not guarantee visibility into:
- Linux process execution or file creation unless Linux telemetry is also collected.
- Full request bodies or WAF details if the proxy does not log them.
- DNS, TLS, firewall or cloud resource operations not ingested into the named sources.
- Process ancestry if only basic Windows Security events are collected.
- Service-principal sign-ins if only interactive user sign-ins are connected.

A negative search result is not proof that the environment is clean.

---

## 19. References

1. Microsoft Threat Intelligence, **What defenders need to know about ARTEX**, 25 November 2026:  
   https://www.microsoft.com/en-us/security/blog/2026/11/25/what-defenders-need-to-know-artex-agentic-ai-framework-threat-actors-abuse/

2. FBI FLASH-20261113-001, **Threat Overview of ARTEX Autonomous Penetration Testing Framework**, 13 November 2026:  
   https://www.ic3.gov/CSA/2026/261113.pdf

3. ThreatDefence, **Agentic Attack Detections — ARTEX README**:  
   https://github.com/ThreatDefence/agentic-attack-detections/blob/main/frameworks/artex/README.md

4. ThreatDefence, **Signals in the ARTEX source code**:  
   https://github.com/ThreatDefence/agentic-attack-detections/blob/main/frameworks/artex/source-code-signals.md

5. ThreatDefence, **General hunt: service-principal secret failures then success**:  
   https://github.com/ThreatDefence/agentic-attack-detections/blob/main/general/sentinel/hunting/07-service-principal-secret-failures-then-success.kql

6. ThreatDefence, **General hunt: web/database services starting shells and download tools**:  
   https://github.com/ThreatDefence/agentic-attack-detections/blob/main/general/sentinel/hunting/12-web-and-database-services-starting-shells-and-download-tools.kql

7. ThreatDefence, **General hunt: commands reading several kinds of secret files**:  
   https://github.com/ThreatDefence/agentic-attack-detections/blob/main/general/sentinel/hunting/19-commands-reading-several-kinds-of-secret-files.kql

**Use note:** This is a defensive hunting guide, not a guarantee of detection or attribution. Validate all searches against the exact Splunk version, add-ons, sourcetypes, field extractions and telemetry available in your organisation.
