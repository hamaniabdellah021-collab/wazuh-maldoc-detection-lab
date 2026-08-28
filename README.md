# wazuh-maldoc-detection-lab
L1 SOC Analyst Lab: Detecting Microsoft Word Macro Execution &amp; Payload Staging using Wazuh &amp; Sysmon.
### 01_powershell_attack_execution.png
* **Event Type:** Attack Simulation / Execution Phase
* **Process Info:** `powershell.exe`
* **Command Executed:** Downloads `Invoke-MalDoc.ps1` via TLS 1.2, builds VBA macro logic, and invokes `WINWORD.EXE`.
* **Analyst Note:** Demonstrates the initial attack execution stage on the victim host (`windows-11`). PowerShell is used as a living-off-the-land binary (LotL) to dynamically construct and trigger the malicious document payload.

---

### 02_sysmon_event_viewer_logs.png
* **Event Type:** Endpoint Telemetry Logging
* **Log Channel:** `Microsoft-Windows-Sysmon/Operational`
* **Captured Events:** Event ID 1 (Process Creation), Event ID 3 (Network Connection), Event ID 11 (File Creation), Event ID 22 (DNS Query).
* **Analyst Note:** Confirms active endpoint monitoring on the host. Sysmon successfully captured and logged the full chain of activity generated during the execution window.

---

### 03_sysmon_eid11_powershell_details.png
* **Event Type:** File Creation Artifact (Sysmon Event ID 11)
* **Process Info:** `powershell.exe` (PID: `9864`)
* **Dropped Artifact:** `C:\Users\vboxuser\AppData\Local\Temp\__PSScriptPolicyTest_kkxkt5d5.zam.ps1`
* **Analyst Note:** Captures PowerShell's initial execution sequence. When PowerShell initializes, it generates temporary policy test scripts in the user's `Temp` directory to evaluate language mode and AppLocker policy enforcement.

---

### 04_sysmon_eid3_network_connect.png
* **Event Type:** Outbound Network Connection (Sysmon Event ID 3)
* **Process Info:** `powershell.exe` (PID: `9864`)
* **Destination:** `185.199.110.133:443` (`cdn-185-199-110-133.github.com`)
* **Analyst Note:** Captures outbound HTTPS traffic from the endpoint to GitHub infrastructure, corresponding to the initial download of the Atomic Red Team payload dependency.

---

### 05_wazuh_threat_hunting_dashboard.png
* **Event Type:** SIEM Alert Correlation Overview
* **Agent Info:** `windows-pc` (`192.168.100.52`)
* **Triggered Rules:** Rule ID **92213** (Level 15 - Critical) & Rule ID **92207** (Level 12 - High).
* **Analyst Note:** Validates log ingestion and correlation by the Wazuh Manager (`azer-VirtualBox`). The SIEM successfully processed raw Sysmon logs from the Windows agent and generated high-severity alerts.

---

### 06_wazuh_alert_92213_details.png
* **Alert ID:** `1787913321.342401` | **Wazuh Rule ID:** `92213` (Level 15 - Critical)
* **Description:** Executable file dropped in folder commonly used by malware.
* **MITRE ATT&CK:** T1105 - Ingress Tool Transfer
* **Process Info:** `powershell.exe` (PID: `9864`)
* **Dropped Artifact:** `C:\Users\vboxuser\AppData\Local\Temp\__PSScriptPolicyTest_kkxkt5d5.zam.ps1`
* **Analyst Note:** SIEM parsed the temporary file creation event from `powershell.exe` as high-risk due to file creation occurring within the user `AppData\Local\Temp` directory.

---

### 07_wazuh_alert_92207_winword_details.png
* **Alert ID:** `1787913336.345597` | **Wazuh Rule ID:** `92207` (Level 12 - High)
* **Description:** Executable file dropped in `Users\Public` folder.
* **MITRE ATT&CK:** T1105 - Ingress Tool Transfer
* **Process Info:** `WINWORD.EXE` (PID: `2552`)
* **Dropped Artifact:** `C:\Users\Public\art.jse`
* **Analyst Note:** Highlights primary maldoc behavior: Microsoft Word writing an executable script file (`.jse`) to `C:\Users\Public`, a common staging path used by adversaries for stage-two execution.
