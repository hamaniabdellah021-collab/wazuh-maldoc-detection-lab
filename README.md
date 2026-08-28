# wazuh-maldoc-detection-lab
L1 SOC Analyst Lab: Detecting Microsoft Word Macro Execution &amp; Payload Staging using Wazuh &amp; Sysmon.


# Incident Response Security Alerts

### **Alert 1: PowerShell Script Execution Artifact Dropped**

* **Alert ID:** `1787913321.342401`
* **Wazuh Rule ID:** `92213` *(Level 15 - Critical)*
* **Description:** Executable file dropped in folder commonly used by malware.
* **MITRE ATT&CK:** [T1105 - Ingress Tool Transfer](https://attack.mitre.org/techniques/T1105/) *(Command and Control)*
* **Process Info:** `powershell.exe` *(PID: 9864)*
* **Dropped Artifact:** `C:\Users\vboxuser\AppData\Local\Temp\__PSScriptPolicyTest_kkxkt5d5.zam.ps1`

> **Analyst Note:** This event triggers when PowerShell initializes AppLocker/Constrained Language Mode checks, validating that the setup script executed successfully on the host.

---

### **Alert 2: Malicious JScript File Created by Word Macro**

* **Alert ID:** `1787913336.345597`
* **Wazuh Rule ID:** `92207` *(Level 12 - High)*
* **Description:** Executable file dropped in `Users\Public` folder.
* **MITRE ATT&CK:** [T1105 - Ingress Tool Transfer](https://attack.mitre.org/techniques/T1105/) *(Command and Control)*
* **Process Info:** `WINWORD.EXE` *(PID: 2552)*
* **Dropped Artifact:** `C:\Users\Public\art.jse`

> **Analyst Note:** `WINWORD.EXE` dropping an executable file (`.jse`) into a publicly writeable directory (`C:\Users\Public`) is high-confidence malicious behavior typical of initial access payloads attempting stage-two payload staging.



### 1. Benefits of Using the Temp Folder (Temporary Files)

* **Bypassing Privileges:** Any standard user has permission to write to and execute files within the `Temp` folder without requiring Administrator privileges.
* **Blending into the Noise:** Legitimate programs, such as web browsers and applications, create thousands of temporary files in this folder every day, making it difficult for less experienced analysts to identify a malicious file among them.
* **Self-Cleaning:** This makes it easier for an attacker to erase traces or have files automatically removed when the system restarts, without leaving obvious evidence.

---

### 2. Benefits of Creating Script Files (such as `.jse`, `.vbs`, `.ps1`) in Public Folders

* **Bypassing Extension Restrictions:** Scripts are executed by trusted system utilities, such as `wscript.exe` or `powershell.exe`, allowing an attacker to execute complex commands without having to upload an `.exe` file that antivirus software might immediately scan.
* **Persistence:** Public folders such as `C:\Users\Public` ensure that the attacker can access and modify the file or have it invoked by any other user account that logs into the same machine.
* **Initial Dropper Phase:** Macro code in Word documents has limited capabilities, so it may write an external script (such as `art.jse`) that operates as a separate payload responsible for communicating with an external Command-and-Control (C2) server or installing a larger malicious program.




### **Alert 3: PowerShell Outbound Network Connection & Temp Script Creation**

* **Sysmon Event ID 3 (Network Connection):**
  * **Timestamp:** `10:35:04 UTC`
  * **Process:** `powershell.exe`
  * **Protocol:** `TCP` *(Port 443 - HTTPS)*
  * **Destination IP:** `185.199.110.133` (`cdn-185-199-110-133.github.com`)

* **Sysmon Event ID 11 (File Creation):**
  * **Timestamp:** `10:35:15 UTC`
  * **Process:** `powershell.exe`
  * **Created Artifact:** `C:\Users\vboxuser\AppData\Local\Temp\__PSScriptPolicyTest_kkxkt5d5.zam.ps1`

> **Analyst Note:** The sequence indicates that `powershell.exe` initiated an outbound HTTPS connection to download external content (hosted via GitHub CDN), immediately followed by local execution policy validation (`__PSScriptPolicyTest`). This activity strongly points to automated script staging/retrieval via a remote web request.

