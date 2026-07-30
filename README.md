## Threat-Hunt-Azuki-Series-Pt-1-Port-of-Entry

**Introduction**
--
This report documents a structured threat hunt and incident investigation conducted on the compromised AZUKI-SL workstation leveraging Microsoft Azure (Log Analytics Workspace) and Kusto Query Language (KQL).

The objective was to identify the attack lifecycle, determine the scope of the compromise, and collect evidence to support remediation and future detection efforts.

  

## Flags

<details>
<summary>Flag 1 —  INITIAL ACCESS - Remote Access Source</summary>

Remote Desktop Protocol connections leave network traces that identify the source of unauthorized access. Determining the origin helps with threat actor attribution and blocking ongoing attacks.
-
  
**Objective:**  Identify the external IP address used to gain initial access.

**KQL Used:**
```kql
DeviceLogonEvents
| where DeviceName == "azuki-sl"
| where Timestamp between (datetime(2025-11-19) .. datetime(2025-11-20))
| where ActionType contains "LogonSuccess"
| project Timestamp, RemoteDeviceName, ActionType, LogonType, RemoteIP, RemotePort
```

**Summary:**  The investigation identified that the attacker gained unauthorized access to the AZUKI-SL workstation through a Remote Desktop Protocol (RDP) connection originating from the external IP address 88.97.178.12. The compromised account used during the intrusion was kenji.sato, indicating stolen or compromised credentials were used for initial access.
</details>

<details>
<summary>Flag 2 — INITIAL ACCESS - Compromised User Account</summary>

Identifying which credentials were compromised determines the scope of unauthorised access and guides remediation efforts including password resets and privilege reviews.
-

**Objective:** Determine which user account was used during the unauthorized login.

**KQL Used:**
```kql
DeviceLogonEvents
| where DeviceName == "azuki-sl"
| where Timestamp between (datetime(2025-11-19) .. datetime(2025-11-20))
| where ActionType contains "LogonSuccess"
|project Timestamp, RemoteDeviceName, ActionType, LogonType, AccountName, RemoteIP, RemotePort
//| where LogonType has_any ("Remote", "Access")
```

**Summary:** After gaining access, the attacker performed network reconnaissance using ARP.EXE -a to enumerate nearby systems and identify potential targets for lateral movement within the environment.

</details>

<details>
<summary>Flag 3 — DISCOVERY - Network Reconnaissance</summary>

Attackers enumerate network topology to identify lateral movement opportunities and high-value targets. This reconnaissance activity is a key indicator of advanced persistent threats.
-

**Objective:** Identify lateral movement opportunities through network enumeration.

**KQL Used:**
```kql
DeviceProcessEvents
| where DeviceName == "azuki-sl"
| where Timestamp between (datetime(2025-11-19) .. datetime(2025-11-20))
| where ProcessCommandLine has_any ("esxcli", "Arp", "ipconfig", "ifconfig", "nbtstat", "route")
| project Timestamp, ActionType, ProcessCommandLine

```

**Summary:** The attacker established a hidden malware staging directory (C:\ProgramData\WindowsCache), added Windows Defender exclusions for multiple file extensions and temporary folders, and abused the legitimate Windows utility certutil.exe to download malicious tools while reducing the likelihood of detection.

</details>

<details>
<summary>Flag 4 — DEFENCE EVASION - Malware Staging Directory</summary>

Attackers establish staging locations to organise tools and stolen data. Identifying these directories reveals the scope of compromise and helps locate additional malicious artefacts.
-

**Objective:** Identify activity related to the creation of staging directories for malicious tools.

**KQL Used:**
```kql
DeviceProcessEvents
| where DeviceName == "azuki-sl"
| where Timestamp between (datetime(2025-11-19) .. datetime(2025-11-20))
| where ProcessCommandLine has_any ("mkdir", "New", "attrib")
| project Timestamp, ActionType, ProcessCommandLine

```

**Summary:** To maintain long-term access, the attacker created a scheduled task named Windows Update Check, configured to execute a malicious executable (C:\ProgramData\WindowsCache\svchost.exe) whenever the task was triggered.

</details>

<details>
<summary>Flag 5 — DEFENCE EVASION - File Extension Exclusions</summary>

Attackers add file extension exclusions to Windows Defender to prevent scanning of malicious files. Counting these exclusions reveals the scope of the attacker's defense evasion strategy.
-

**Objective:** How many file extensions were excluded from Windows Defender scanning?

**KQL Used:**
```kql
DeviceRegistryEvents
| where DeviceName == "azuki-sl"
| where Timestamp between (datetime(2025-11-19) .. datetime(2025-11-20))
| where RegistryKey contains "Exclusions\\Extensions"
| where ActionType == "RegistryValueSet"

```

**Summary:** The compromised host established encrypted outbound communications with the command-and-control server 78.141.196.6 over TCP port 443, allowing the attacker to remotely control the infected system.


</details>

<details>
<summary>Flag 6 — DEFENCE EVASION - Temporary Folder Exclusion</summary>

Attackers add folder path exclusions to Windows Defender to prevent scanning of directories used for downloading and executing malicious tools. These exclusions allow malware to run undetected.
-

**Objective:** What temporary folder path was excluded from Windows Defender scanning?

**KQL Used:**
```kql
DeviceRegistryEvents
| where TimeGenerated between (datetime(2025-11-19) .. datetime(2025-11-20))
| where DeviceName == "azuki-sl"
| where RegistryValueName in ("C:\\Users\\KENJI~1.SAT\\AppData\\Local\\Temp", "C:\\ProgramData\\windowsCache")
| project TimeGenerated, DeviceName, InitiatingProcessAccountName, RegistryValueName, RegistryKey

```

**Summary:** The attacker executed the credential dumping tool mm.exe, which used the sekurlsa::logonpasswords module to extract credentials from LSASS memory, enabling further privilege escalation and lateral movement.

</details>

<details>
<summary>Flag 7 — DEFENCE EVASION - Download Utility Abuse</summary>

Legitimate system utilities are often weaponized to download malware while evading detection. Identifying these techniques helps improve defensive controls.
-

**Objective:**  Identify the Windows-native binary the attacker abused to download files?

**KQL Used:**
```kql
DeviceProcessEvents
| where TimeGenerated between (datetime(2025-11-19) .. datetime(2025-11-20))
| where DeviceName == "azuki-sl"
| where AccountName == "kenji.sato"
| project TimeGenerated, AccountName, DeviceName, FileName, ProcessCommandLine, InitiatingProcessCommandLine

```

**Summary:** Sensitive company information was collected and compressed into the archive export-data.zip, preparing the stolen data for exfiltration.

</details>

<details>
<summary>Flag 8 — PERSISTENCE - Scheduled Task Name</summary>

Scheduled tasks provide reliable persistence across system reboots. The task name often attempts to blend with legitimate Windows maintenance routines.
-

**Objective:** Identify the name of the scheduled task created for persistence? 

**KQL Used:**
```kql
DeviceProcessEvents
| where TimeGenerated between (datetime(2025-11-19) .. datetime(2025-11-20))
| where DeviceName == "azuki-sl"
| where AccountName == "kenji.sato"
| where ProcessCommandLine contains "task"
| project TimeGenerated, AccountName, DeviceName, FileName, ProcessCommandLine, InitiatingProcessCommandLine

```

**Summary:** The archived data was exfiltrated over HTTPS using Discord as the cloud-based exfiltration channel, allowing the attacker to blend malicious traffic with legitimate encrypted web traffic.

</details>

<details>
<summary>Flag 9 —  PERSISTENCE - Scheduled Task Target</summary>

The scheduled task action defines what executes at runtime. This reveals the exact persistence mechanism and the malware location.
-

**Objective:** Identify the executable path configured in the scheduled task? 

**KQL Used:**
```kql
DeviceProcessEvents
| where TimeGenerated between (datetime(2025-11-19) .. datetime(2025-11-20))
| where DeviceName == "azuki-sl"
| where AccountName == "kenji.sato"
| where ProcessCommandLine contains "task"
| project TimeGenerated, AccountName, DeviceName, FileName, ProcessCommandLine, InitiatingProcessCommandLine

```

**Summary:** To hinder forensic investigation, the attacker cleared the Security event log using wevtutil.exe, removing evidence of malicious activity from the Windows Event Logs.

</details>

<details>
<summary>Flag 10 — COMMAND & CONTROL - C2 Server Address</summary>

Command and control infrastructure allows attackers to remotely control compromised systems. Identifying C2 servers enables network blocking and infrastructure tracking.
-

**Objective:**  Identify the IP address of the command and control server?

**KQL Used:**
```kql
DeviceNetworkEvents
| where DeviceName == "azuki-sl"
| where Timestamp >= datetime(2025-11-19T19:06:58.7993762Z)
| project Timestamp, DeviceName, InitiatingProcessFileName, InitiatingProcessCommandLine, RemoteIP, RemotePort
| order by Timestamp asc
```

**Summary:** The attacker created a backdoor local account named support, executed the malicious PowerShell script wupdate.ps1, and attempted lateral movement to 10.1.0.188 using mstsc.exe, indicating the attack extended beyond the initially compromised workstation.

</details>

<details>
<summary>Flag 11 — COMMAND & CONTROL - C2 Communication Port</summary>

C2 communication ports can indicate the framework or protocol used. This information supports network detection rules and threat intelligence correlation.
-

**Objective:** Identify the destination port used for command and control communications?

**KQL Used:**
```kql
DeviceNetworkEvents
| where TimeGenerated between (datetime(2025-11-19) .. datetime(2025-11-20))
| where DeviceName == "azuki-sl"
| where InitiatingProcessFolderPath == "c:\\programdata\\windowscache\\svchost.exe"
| project TimeGenerated, ActionType, DeviceName, InitiatingProcessFolderPath, LocalIP, RemoteIP, RemotePort

```

**Summary:** The investigation confirmed that the malware communicated with its command-and-control (C2) infrastructure over TCP port 443, allowing the attacker to blend malicious traffic with normal HTTPS communications and evade network-based detection.

</details>

<details>
<summary>Flag 12 — CREDENTIAL ACCESS - Credential Theft Tool</summary>

Credential dumping tools extract authentication secrets from system memory. These tools are typically renamed to avoid signature-based detection.

**Objective:** Identify the filename of the credential dumping tool?

**KQL Used:**
```kql
DeviceFileEvents
| where TimeGenerated between (datetime(2025-11-19) .. datetime(2025-11-20))
| where DeviceName == "azuki-sl"
| where FileName matches regex @"^[a-zA-Z0-9]{1,4}\.exe$"
| project Timestamp, FileName, FolderPath, SHA256
| order by Timestamp asc

```

**Summary:** A renamed credential dumping tool (mm.exe) was identified on the compromised workstation. The tool was used to access credentials stored in LSASS memory, enabling the attacker to obtain additional account credentials.
</details>

<details>
<summary>Flag 13 — CREDENTIAL ACCESS - Memory Extraction Module</summary>

Credential dumping tools use specific modules to extract passwords from security subsystems. Documenting the exact technique used aids in detection engineering.

**Objective:**  Identify the module used to extract logon passwords from memory?

**KQL Used:**
```kql
DeviceProcessEvents
| where TimeGenerated between (datetime(2025-11-19) .. datetime(2025-11-20))
| where DeviceName == "azuki-sl"
| where FileName == "mm.exe"
| order by Timestamp asc
```

**Summary:** Analysis of the credential dumping tool revealed the use of the sekurlsa::logonpasswords module, a well-known technique for extracting plaintext passwords and authentication material from Windows memory.
</details>

<details>
<summary>Flag 14 — COLLECTION - Data Staging Archive</summary>

Attackers compress stolen data for efficient exfiltration. The archive filename often includes dates or descriptive names for the attacker's organisation.

**Objective:**  Identify the compressed archive filename used for data exfiltration?

**KQL Used:**
```kql
DeviceFileEvents
| where TimeGenerated between (datetime(2025-11-19) .. datetime(2025-11-20))
| where DeviceName == "azuki-sl"
| where FileName contains "zip"
| order by Timestamp asc
```

**Summary:** Before exfiltration, the attacker compressed the stolen data into export-data.zip. Creating an archive reduced the number of files transferred and simplified the exfiltration process.
</details>

<details>
<summary>Flag 15 — EXFILTRATION - Exfiltration Channel</summary>

Cloud services with upload capabilities are frequently abused for data theft. Identifying the service helps with incident scope determination and potential data recovery.

**Objective:**  Identify the cloud service used to exfiltrate stolen data?

**KQL Used:**
```kql
DeviceNetworkEvents
| where TimeGenerated between (datetime(2025-11-19) .. datetime(2025-11-20))
| where Timestamp > datetime(2025-11-19T19:06:58.7993762Z)
| where DeviceName == "azuki-sl"
| where RemotePort == 443

```

**Summary:** The archived data was exfiltrated using Discord over encrypted HTTPS connections. Leveraging a legitimate cloud service helped the attacker disguise the data transfer as normal web traffic.
</details>

<details>
<summary> Flag 16 —  ANTI-FORENSICS - Log Tampering</summary>

Clearing event logs destroys forensic evidence and impedes investigation efforts. The order of log clearing can indicate attacker priorities and sophistication.

**Objective:** Identify the first Windows event log cleared by the attacker?

**KQL Used:**
```kql
DeviceProcessEvents
| where TimeGenerated between (datetime(2025-11-19) .. datetime(2025-11-20))
| where DeviceName == "azuki-sl"
| where ProcessCommandLine contains "wevtutil.exe"
| project Timestamp, ProcessCommandLine
| order by Timestamp asc
```

**Summary:** The attacker attempted to erase evidence of their activity by clearing the Security event log with wevtutil.exe. This anti-forensic action was intended to hinder incident response and forensic analysis.

</details>

<details>
<summary> Flag 17 —  IMPACT - Persistence Account</summary>

Hidden administrator accounts provide alternative access for future operations. These accounts are often configured to avoid appearing in normal user interfaces.

**Objective:** Identify the backdoor account username created by the attacker?

**KQL Used:**
```kql
DeviceProcessEvents
| where TimeGenerated between (datetime(2025-11-19) .. datetime(2025-11-20))
| where DeviceName == "azuki-sl"
| where ProcessCommandLine contains "/add"
| order by Timestamp asc
```

**Summary:** A new local account named support was created to serve as a backdoor account. This provided the attacker with an additional method of regaining access even if the original compromised credentials were revoked.
</details>

</details>

<details>
<summary>Flag 18 —  EXECUTION - Malicious Script</summary>

Attackers often use scripting languages to automate their attack chain. Identifying the initial attack script reveals the entry point and automation method used in the compromise.

**Objective:** Identify the PowerShell script file used to automate the attack chain?

**KQL Used:**
```kql
DeviceProcessEvents
| where TimeGenerated between (datetime(2025-11-19) .. datetime(2025-11-20))
| where DeviceName == "azuki-sl"
| where ProcessCommandLine endswith ".ps1" 
| order by Timestamp asc
```

**Summary:** The PowerShell script wupdate.ps1 was identified as the automation script used during the attack. It executed multiple malicious actions, streamlining the compromise and reducing the need for manual attacker interaction.

</details>


<details>
<summary>Flag 19 —  LATERAL MOVEMENT - Secondary Target</summary>

Lateral movement targets are selected based on their access to sensitive data or network privileges. Identifying these targets reveals attacker objectives.

**Objective:**  What IP address was targeted for lateral movement?

**KQL Used:**
```kql
DeviceProcessEvents
| where TimeGenerated between (datetime(2025-11-19) .. datetime(2025-11-20))
| where DeviceName == "azuki-sl"
| where ProcessCommandLine contains "mstsc"
| order by Timestamp asc
```

**Summary:** Evidence showed an attempt to move laterally to the internal system at 10.1.0.188. This indicates the attacker was expanding their access to reach additional systems and potentially more sensitive data.

</details>

<details>
<summary> Flag 20 —  LATERAL MOVEMENT - Remote Access Tool</summary>

Built-in remote access tools are preferred for lateral movement as they blend with legitimate administrative activity. This technique is harder to detect than custom tools.

**Objective:** Identify the remote access tool used for lateral movement?

**KQL Used:**
```kql
DeviceProcessEvents
| where TimeGenerated between (datetime(2025-11-19) .. datetime(2025-11-20))
| where DeviceName == "azuki-sl"
| where ProcessCommandLine contains "mstsc"
| order by Timestamp asc
```

**Summary:** The attacker used the legitimate Windows Remote Desktop client mstsc.exe to access another host within the network. Using a built-in administrative tool allowed the activity to blend in with normal system administration and reduced the likelihood of detection.

</details>

---

### Overall Summary
This report presents the findings of a threat hunting investigation into the compromise of the AZUKI-SL workstation following the suspected exposure of confidential supplier contracts and pricing information. Using Microsoft Defender for Endpoint telemetry, the investigation reconstructed the attack lifecycle and identified the techniques, tools, and indicators of compromise employed by the threat actor.

The investigation confirmed that the attacker gained initial access through an exposed Remote Desktop Protocol (RDP) service using compromised credentials. Following access, the attacker performed internal reconnaissance, established persistence through scheduled tasks and a hidden administrator account, weakened endpoint defenses by modifying Microsoft Defender exclusions, and downloaded additional malicious tooling. Credential dumping was performed to harvest sensitive authentication data before confidential company files were compressed and exfiltrated to an external cloud service. To hinder forensic analysis, Windows event logs were cleared before the attacker attempted lateral movement to another internal system.

Overall, the evidence demonstrates a coordinated intrusion spanning multiple stages of the MITRE ATT&CK framework, including Initial Access, Discovery, Defense Evasion, Persistence, Command and Control, Credential Access, Collection, Exfiltration, Anti-Forensics, and Lateral Movement. The findings highlight the effectiveness of endpoint telemetry and proactive threat hunting in reconstructing complex attack chains and provide actionable intelligence to support containment, remediation, and improvements to the organization's security posture.

<details>
<summary> Flags Reference </summary>

| Flag | Description | Evidence / Answer |
|------|-------------|-----------------|
| 1 | INITIAL ACCESS - Remote Access Source | `88.97.178.12` |
| 2 | INITIAL ACCESS - Compromised User Account | `kenji.sato` |
| 3 | DISCOVERY - Network Reconnaissance | `"ARP.EXE" -a` |
| 4 | DEFENCE EVASION - Malware Staging Directory | `C:\ProgramData\WindowsCache` |
| 5 | DEFENCE EVASION - File Extension Exclusions | `3` |
| 6 | DEFENCE EVASION - Temporary Folder Exclusion | `C:\Users\KENJI~1.SAT\AppData\Local\Temp` |
| 7 | DEFENCE EVASION - Download Utility Abuse | `Certutil.exe` |
| 8 | PERSISTENCE - Scheduled Task Name | `Windows Update Check` |
| 9 | PERSISTENCE - Scheduled Task Target | `C:\ProgramData\WindowsCache\svchost.exe` |
| 10 | COMMAND & CONTROL - C2 Server Address | `78.141.196.6` |
| 11 | COMMAND & CONTROL - C2 Communication Port | `443` |
| 12 | CREDENTIAL ACCESS - Credential Theft Tool | `mm.exe` |
| 13 | CREDENTIAL ACCESS - Memory Extraction Module | `sekurlsa::logonpasswords` |
| 14 | COLLECTION - Data Staging Archive | `export-data.zip` |
| 15 | EXFILTRATION - Exfiltration Channel | `discord` |
| 16 | ANTI-FORENSICS - Log Tampering | `Security` |
| 17 | IMPACT - Persistence Account | `support` |
| 18 | EXECUTION - Malicious Script | `wupdate.ps1` |
| 19 | LATERAL MOVEMENT - Secondary Target | `10.1.0.188` |
| 20 | LATERAL MOVEMENT - Remote Access Tool | `mstsc.exe` |


</details>


