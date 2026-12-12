# Splunk Investigation Queries
## Multi-Source Security Incident Analysis

This document contains the SPL queries used as a reference during the investigation of suspicious activity across Linux, Windows, Apache, DNS and firewall logs.

The queries focus on identifying suspicious patterns, correlating events across multiple sources, and building an investigation timeline.

**SIEM:** Splunk  
**Investigation period:** 2–5 June 2025

> **Note:** Field names and sourcetypes may differ depending on the dataset and ingestion configuration. Adjust them to match the actual indexed events.

---

## 1. Linux — SSH Authentication Investigation

### 1.1 Identify failed SSH authentication attempts

**Objective:** Identify repeated authentication failures and the source IPs generating them.

```spl
index=* sourcetype="linux_secure"  "Failed password" OR "Invalid user" 
 | rex field=_raw "(?<ip>\b(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?:\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}\b)"
| stats count as "Failed Login attempts" by ip 
| sort - "Failed Login attempts"
```

### 1.2 Identify successful SSH logins

**Objective:** Find successful SSH authentication events and identify the accounts and source addresses involved.

```spl
index=* ("Accepted password" OR "Accepted publickey") 
| rex field=_raw 
| rex field=_raw "(?<ip>\b(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?:\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}\b)"
| table _time host ip  process  
| sort - _time
```

### 1.3 Investigate activity targeting root

**Objective:** Identify successful authentication events involving the root account.

```spl
index=* sourcetype="linux_secure"  "Failed password" OR "Invalid user" "for root"  | rex field=_raw "(?<ip>\b(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?:\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}\b)" 
|  table _time  ip process | sort _time
```

### 1.4 Build an authentication timeline

**Objective:** Compare failed and successful authentication activity for the suspicious source IP.

```spl
index=* sourcetype = "linux_secure" "203.0.113.50"
    ("Failed password" OR "Accepted password")
| table _time host  process
| sort _time
```

---

## 2. Linux — Suspicious Command and Payload Investigation

### 2.1 Search for payload download activity

**Objective:** Identify references to suspicious download utilities and shell scripts.

```spl
index=* sourcetype="linux_secure"
| search "COMMAND" OR "sudo"
| table _time host  process _raw
| sort _time
```

### 2.2 Search for suspicious script references

**Objective:** Identify events referencing shell scripts or potentially suspicious payload files.

```spl
index=* ("payload.sh" OR ".sh")
| table _time host user process command
| sort _time
```

**Investigation note:** A download event alone does not establish that a payload was executed. Process execution records, file activity and host-level evidence are needed.

---

## 3. Network — Firewall Investigation

### 3.1 Identify port scanning patterns

**Objective:** Identify external sources making connection attempts against multiple destination ports on an internal host.

```spl
index=* 
| stats count AS attempts
        dc(dest_port) AS unique_ports
        values(dest_port) AS targeted_ports
        values(action) AS firewall_actions
        by src_ip dest_ip
| where unique_ports > 10
| sort - unique_ports
```

The threshold is a starting point for investigation, not a definitive detection rule.

### 3.2 Investigate a specific source IP

**Objective:** Review firewall activity associated with the suspected reconnaissance source.

```spl
index=* src_ip="198.51.100.23"
| table _time src_ip dest_ip dest_port protocol action
| sort _time
```

### 3.3 Identify allowed outbound HTTPS connections

**Objective:** Review permitted outbound connections to port 443.

```spl
index=* dest_port=443 action=ALLOW
| table _time src_ip dest_ip dest_port protocol action
| sort _time
```

---

## 4. Apache — Web Reconnaissance Investigation

### 4.1 Identify repeated endpoint enumeration

**Objective:** Review requests targeting potentially sensitive or administrative paths.

```spl
index=* ("/console" OR "/server-status"
    OR "/cgi-bin" OR "/uploads"
    OR "/administrator" OR "/admin/config.php")
| table _time clientip method uri status
| sort _time
```

### 4.2 Analyze HTTP response codes

**Objective:** Identify the distribution of HTTP responses associated with each client IP.

```spl
index=*
| stats count AS requests by clientip status
| sort clientip - requests
```

### 4.3 Identify suspicious requests from a specific source

**Objective:** Review the Apache activity associated with the reconnaissance source.

```spl
index=* clientip="198.51.100.23"
| table _time clientip method uri status user_agent
| sort _time
```

### 4.4 Search for potential directory traversal attempts

**Objective:** Identify requests containing common directory traversal patterns.

```spl
index=* ("../" OR "%2e%2e" OR "%252e%252e")
| table _time src_ip method uri status
| sort _time
```

**Investigation note:** A matching request indicates an attempted traversal pattern, not proof that the server exposed files or that exploitation succeeded.

---

## 5. DNS — Suspicious Domain Investigation

### 5.1 Search for suspicious domain queries

**Objective:** Identify DNS requests involving the domains observed during the investigation.

```spl
index=* ("evil-update.net" OR "malware.xyz")
| table _time _raw
| sort _time
```

### 5.2 Identify DNS responses resolving to a suspicious IP

**Objective:** Find DNS activity involving the IP associated with the Linux investigation.

```spl
index=* "203.0.113.50"
| table _time _raw
| sort _time
```

---

## 6. Cross-Source Correlation

### 6.1 Investigate activity associated with the Linux suspicious IP

**Objective:** Search across available log sources for activity involving `203.0.113.50`.

```spl
index=* "203.0.113.50"
| table _time index sourcetype host src_ip dest_ip query user action
| sort _time
```

### 6.2 Investigate activity associated with the Windows suspicious IP

**Objective:** Search across available log sources for activity involving `203.0.113.77`.

```spl
index=* "203.0.113.77"
| table _time index sourcetype host src_ip dest_ip user EventCode EventID
| sort _time
```

### 6.3 Build a timeline across suspicious indicators

**Objective:** Review events associated with the four identified external IP addresses.

```spl
index=* (
    "203.0.113.50" OR
    "203.0.113.77" OR
    "198.51.100.23" OR
    "198.51.100.99"
)
| table _time index sourcetype host src_ip dest_ip user action
| sort _time
```

**Investigation note:** Searching multiple IPs together helps identify related activity, but temporal proximity or shared network ranges alone do not prove common ownership or coordination.

---

## 7. Windows — Authentication Investigation

### 7.1 Identify failed logon events

**Objective:** Search for Windows Security Event ID 4625.

```spl
index=* EventCode=4625 
| table _time host Account_Name 
        src_ip  Logon_Type
| sort _time
```

### 7.2 Identify successful logon events

**Objective:** Search for Windows Security Event ID 4624.

```spl
index=* EventCode=4624
| table _time host Account_Name 
        src_ip  Logon_Type
| sort _time
```

### 7.3 Investigate RDP authentication activity

**Objective:** Identify remote interactive logon activity using Logon Type 10.

```spl
index=* (EventCode=4624 OR EventCode=4625)
| where Logon_Type=10 
| table _time host Account_Name src_ip
        Logon_Type  EventCode 
| sort _time
```

### 7.4 Investigate privileged logon events

**Objective:** Identify Windows Security Event ID 4672.

```spl
index=* EventCode=4672
| table _time host Account_Name Logon_Type
| sort _time
```

### 7.5 Investigate account creation

**Objective:** Identify Windows Security Event ID 4720.

```spl
index=* EventCode=4720
| table _time host Account_Name Logon_Type
| sort _time
```

**Investigation note:** Correlate account creation and privileged logon events with the relevant authentication session. Event IDs alone do not establish that an external source caused the activity.

---

## 8. Investigation Methodology

The investigation followed a multi-source approach:

1. Identify suspicious patterns within individual log sources.
2. Investigate source IP addresses, destination systems and targeted accounts.
3. Compare failed and successful authentication events.
4. Review subsequent activity after suspicious authentication events.
5. Correlate DNS and firewall events to identify possible outbound communication.
6. Examine Apache requests and HTTP response codes.
7. Correlate Windows Security events to investigate remote access and account creation.
8. Build a chronological timeline.
9. Separate observed evidence from suspected activity and unconfirmed conclusions.

## 9. Important Limitations

- The dataset contains simulated IP addresses from documentation-only ranges.
- SPL field names may require adjustment to match the original dataset.
- Some activity requires further host-level evidence before compromise can be confirmed.
- DNS and firewall records alone cannot reveal the contents of encrypted HTTPS traffic.
- A successful login does not independently prove malicious access.
- A suspicious request or downloaded file does not independently prove successful exploitation or execution.

---

**Project:** Multi-Source Reconnaissance and Brute-Force Investigation  
**Tool:** Splunk  
**Focus:** SOC investigation, log analysis, event correlation and incident documentation