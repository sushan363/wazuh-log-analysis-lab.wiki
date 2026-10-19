Welcome to the wazuh-log-analysis-lab wiki!

# Wazuh SIEM Home Lab | Detection Engineering & Log Analysis

Home SOC lab built on Ubuntu Server with Wazuh, monitoring Ubuntu and
Windows 11 endpoints. I wrote custom detection rules for SSH brute force
and web reconnaissance, tested them with simulated attacks, and mapped
them to MITRE ATT&CK.

**Skills demonstrated:** SIEM deployment, log collection, custom rule
writing, alert triage, MITRE ATT&CK mapping, Linux administration.

# Welcome to the Wazuh SIEM & Log Analysis Wiki 🛡️

Welcome to the comprehensive technical documentation wiki for the **Wazuh SIEM Log Analysis Lab**. This wiki breaks down the entire project lifecycle—from installing the infrastructure on Ubuntu to advanced detection engineering and endpoint telemetry verification.

## 🗺️ Wiki Navigation
Use the sidebar or click the links below to navigate the multi-part implementation guide:

* [[1. Host Architecture & Pre-requisites]]: Infrastructure specifications, network topologies, and system requirements.
* [[2. Wazuh Manager Installation Step-by-Step]]: Clean installation of the All-in-One deployment stack on Ubuntu Server.
* [[3. Configuring Telemetry Ingestion]]: Linking your Linux syslog feeds and setting up Windows security event forwarders.
* [[4. Detection Engineering (Custom XML Rules)]]: Deconstructing the custom rulesets (IDs 100001, 100101, 100200) and analysis pipelines.
* [[5. Logtest Validation & Verification]]: Practical testing workflows using interactive CLI tools to simulate active threat actors.

***

### 🎯 Lab Blueprint
```text
  [ Monitored Endpoints ]                     [ Central SIEM Hub ]
+-------------------------+                 +-------------------------+

|  Windows Server Host    |                 |   Ubuntu Linux Server   |
| (Security Events 4722)  | --[Encrypted]-->| (Wazuh Indexer/Manager) |
+-------------------------+    wazuh-agent  +-------------------------+

|   Ubuntu Linux Client   |                 |    Wazuh Dashboard UI   |
|  (Auth Logs/SSH Probes) |                 |   (Alert Analysis & UI) |
+-------------------------+                 +-------------------------+
```
# 1. Host Architecture & Pre-requisites

Before installing the Wazuh suite, ensure your deployment infrastructure matches these configuration constraints to guarantee engine stability.

## 🖥️ System Requirements
* **Operating System:** Ubuntu 22.04 LTS or Ubuntu 24.04 LTS (Minimal Server variant recommended)
* **Processor (CPU):** Minimum 2 vCPUs (4 vCPUs preferred for production log ingestion loops)
* **Memory (RAM):** 4 GB RAM minimum (8 GB RAM strongly recommended to support the underlying Elasticsearch/Indexer indexing memory allocation)
* **Storage Matrix:** 50 GB free disk space (SSD preferred for transactional storage and quick rule-matching query speeds)

## 🔌 Necessary Network Port Configuration
Ensure your Ubuntu OS firewall allows the following ingress connections to coordinate agents and read dashboards:

| Port | Protocol | Source | Purpose |
| :--- | :--- | :--- | :--- |
| **443** | TCP | Security Admins | Secure HTTPS Web access to the Wazuh Dashboard interface |
| **1514** | TCP/UDP | Monitored Endpoints | High-throughput agent connectivity for sending log data securely |
| **1515** | TCP | Monitored Endpoints | Endpoint registration utility interface |

***

▶ Proceed to the next section: [[2. Wazuh Manager Installation Step-by-Step]]
# 2. Wazuh Manager Installation Step-by-Step

Follow these commands chronologically to install a resilient instance of the All-in-One central indexing configuration onto your designated Ubuntu host.

## 🏁 Phase 1: OS Update and Dependencies
Log into your clean Ubuntu node via terminal and refresh core packages:
```bash
sudo apt update && sudo apt upgrade -y
sudo apt install curl apt-transport-https lsb-release gnupg2 ca-certificates -y
```

## 🚀 Phase 2: Deploying via the Wazuh All-in-One Script
Wazuh distributes a cryptographically signed shell installation routine that automatically handles setup for the security indexer, cluster manager, and reporting engine dashboards:

```bash
# Download the verified deployment script
sudo curl -sO https://wazuh.com

# Run the automation tool with the All-In-One modifier flag
sudo bash ./wazuh-install.sh -a
```

### ⚠️ Critical Step: Save Your Credentials
Upon a successful deployment process, the script will output confirmation tokens directly onto your screen:
```text
INFO: --- Installation finished successfully ---
INFO: Admin password: <SECURE_AUTO_GENERATED_PASSWORD_STRING>
```
*Make sure to copy and save this administrative password to an internal secure password store.*

## 👁️ Phase 3: Verifying Runtime Services
Confirm all key microservices are running:
```bash
sudo systemctl status wazuh-manager
sudo systemctl status wazuh-indexer
sudo systemctl status wazuh-dashboard
```

***

▶ Proceed to the next section: [[3. Configuring Telemetry Ingestion]]
# 3. Configuring Telemetry Ingestion

To feed your SIEM engine data, you must map the data ingestion collection configurations across your monitored systems.

## 🐧 Linux Local File Submissions
On any system running a Wazuh agent (including the local manager host), you map target log tracking file variables by configuring the system config file path at `/var/ossec/etc/ossec.conf`:

```xml
<localfile>
  <log_format>syslog</log_format>
  <location>/var/log/auth.log</location>
</localfile>
```

## 🪟 Windows Target Event Logs
When installing an agent onto a Windows machine, the agent config maps directly to the standard Microsoft logging engine wrappers. Ensure the agent configuration handles structural **Security** event tracking channels:

```xml
<localfile>
  <location>Security</location>
  <log_format>eventlog</log_format>
</localfile>
```
*This config forces the endpoint agent to intercept real-time updates from native system utilities, formatting strings before pushing data to port 1514.*

***

▶ Proceed to the next section: [[4. Detection Engineering (Custom XML Rules)]]
# 4. Detection Engineering (Custom XML Rules)

Wazuh manages threat isolation rules inside the local engine path at `/var/ossec/etc/rules/local_rules.xml`. 

## 📝 Custom Ruleset Deployment Block
Add the configuration snippet below directly into your infrastructure configuration files to deploy the detection criteria for this laboratory environment:

```xml
<group name="local,syslog,sshd,windows,">

  <!-- ========================================== -->
  <!-- RULE 100001: Standard SSH Failures         -->
  <!-- ========================================== -->
  <rule id="100001" level="5">
    <if_sid>5716</if_sid>
    <description>sshd: authentication failed from IP 1.1.1.1.</description>
    <group>authentication_failed,local,syslog,sshd</group>
  </rule>

  <!-- ========================================== -->
  <!-- RULE 100101: SSH Brute Force Escalation     -->
  <!-- ========================================== -->
  <rule id="100101" level="10" frequency="8" timeframe="120">
    <if_matched_sid>100001</if_matched_sid>
    <same_source_ip />
    <description>Multiple SSH login failures observed from the same source IP</description>
    <group>authentication_failed,ssh_bruteforce,credential_access,local,syslog,sshd</group>
    <mitre>
      <id>T1110.001</id>
    </mitre>
  </rule>

  <!-- ========================================== -->
  <!-- RULE 100200: Windows Guest Activation      -->
  <!-- ========================================== -->
  <rule id="100200" level="12">
    <if_sid>60106</if_sid> <!-- Root Windows log tracking baseline rule ID -->
    <field name="win.system.eventID">^4722\$</field>
    <match>Guest</match>
    <description>MYDFIR-Sushan Windows Guest account was enabled.</description>
    <group>windows,windows_account_management,account_enabled,guest_account,windows_security</group>
    <mitre>
      <id>T1078</id>
    </mitre>
  </rule>

</group>
```

## 🔄 Applying Rule Configuration Alterations
Every time you save modifications within your operational XML rule configurations, you must restart the execution service:
```bash
sudo systemctl restart wazuh-manager
```

***

▶ Proceed to the next section: [[5. Logtest Validation & Verification]]
# 5. Logtest Validation & Verification

Wazuh features a built-in terminal validation engine named `wazuh-logtest`. This tool allows engineers to pass text strings through the active parsing libraries without needing to execute a live attack tool against protected production assets.

## 🛠️ Launching the Test Workspace
Log into your Ubuntu terminal shell containing the active Wazuh Manager build and invoke the diagnostic utility:
```bash
/var/ossec/bin/wazuh-logtest
```

## 🔬 Scenario A: Verifying SSH Escalation Chains
Paste the login error simulation string directly into your active testing environment:
```text
Jan 15 14:32:10 ubuntu-server sshd: Failed password for invalid user admin from 1.1.1.1 port 54321 ssh2
```

### Expected Output Log Trace:
```text
**Phase 1: Completed pre-decoding processes.
**Phase 2: Decoding performed by library components successfully:
       decoder: 'sshd'
**Phase 3: Evaluating active rulesets:
       ID: '100001'
       Level: '5'
       Description: 'sshd: authentication failed from IP 1.1.1.1.'
```
*If you submit this string 8 times in quick succession within the interactive diagnostic prompt, the state machine will escalate the transaction alert, successfully matching Rule ID **100101** at Severity Level **10**.*

## 🔬 Scenario B: Verifying Windows Account Modification Telemetry
Paste this mock Windows telemetry log string into the running pipeline terminal workspace:
```text
WinEvtLog: Security: AUDIT_SUCCESS(4722): Microsoft-Windows-Security-Auditing: GUEST: Workgroup: Target Account Name: Guest Target SID: S-1-5-21-XX Subject User Name: Administrator
```

### Expected Output Log Trace:
```text
**Phase 1: Completed pre-decoding processes.
**Phase 2: Decoding performed by library components successfully:
       decoder: 'windows'
**Phase 3: Evaluating active rulesets:
       ID: '100200'
       Level: '12'
       Description: 'MYDFIR-Sushan Windows Guest account was enabled.'
```
