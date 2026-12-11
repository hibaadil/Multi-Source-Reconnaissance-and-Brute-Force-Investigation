# SOC Incident Investigation Report
## Multi-Source Security Incident Analysis

**Investigation period:** 2–5 June 2025  
**SIEM:** Splunk  
**Environment:** Linux server, Windows endpoint/domain environment, Apache web server  
**Log sources:** Linux SSH authentication, Windows Security, Apache access, DNS and firewall logs  
**Report status:** Preliminary — further validation required

---

## 1. Executive Summary

A multi-source investigation was conducted in Splunk to identify and correlate suspicious activity across Linux, Windows and Apache environments between 2 and 5 June 2025.

The investigation identified several suspicious activity patterns:

- Network reconnaissance and port scanning against a Linux server.
- Apache endpoint enumeration and reported potential directory traversal activity.
- Repeated SSH authentication failures followed by a successful root login.
- A reported download of a suspicious shell script (`payload.sh`).
- DNS resolution of `evil-update.net` to an IP associated with the Linux SSH activity.
- An allowed outbound HTTPS connection to the same IP immediately after the DNS resolution.
- Repeated RDP authentication failures followed by a successful Windows remote interactive login.
- Windows security events involving privileged logon activity and account creation.

The findings indicate possible compromise of both Linux and Windows systems. However, additional host-level investigation is required to confirm the extent of compromise and determine whether the observed activities are connected.

The investigation also identified separate reconnaissance activity against the Apache environment. No evidence currently establishes that all observed external IP addresses belong to the same threat actor.

---

## 2. Systems and Indicators Identified

### 2.1 Internal systems

| Asset | IP address / identifier | Role |
|---|---|---|
| Linux server | `192.168.1.15` | Linux endpoint |
| Linux hostname | `DESKTOP-HAPJVDA` | Hostname recorded in Splunk |
| Windows endpoint | `192.168.1.10` | Windows endpoint |
| DNS server | `10.0.0.2` | DNS resolver |


### 2.2 External IP addresses

| IP address | Observed activity |
|---|---|
| `198.51.100.23` | Linux port scanning and Apache endpoint probing |
| `198.51.100.99` | Suspicious Apache activity |
| `203.0.113.50` | Linux SSH authentication activity, reported payload download, DNS and HTTPS correlation |
| `203.0.113.77` | Windows RDP authentication activity |

**Indicator note:** These addresses belong to the documentation-only TEST-NET ranges (`198.51.100.0/24` and `203.0.113.0/24`). They represent simulated lab indicators and should not be treated as real-world threat intelligence indicators.

---

## 3. Detailed Investigation Findings

### Phase 1 — Network Reconnaissance Against Linux

**Date:** 2 June 2025  
**Time:** 03:40–03:45 AM  
**Source IP:** `198.51.100.23`  
**Destination:** `192.168.1.15`  
**Log source:** Firewall

**Observed activity:**

- Approximately 124 packets were recorded.
- Requests targeted multiple destination ports on the same internal host.
- All recorded connection attempts were dropped by the firewall.

**Analysis:**

The activity is consistent with a vertical port scan, where a source attempts to identify exposed services on a single destination host.

The firewall recorded the connection attempts as dropped. Based on these events, there is no evidence that the scanning source successfully established connections to the Linux server.

**Assessment:** Suspicious reconnaissance activity. No successful access was established from the observed firewall events.

### Phase 2 — Apache Endpoint Enumeration

**Date:** 2 June 2025  
**Time:** 05:20–05:32 AM  
**Source IP:** `198.51.100.23`  
**Log source:** Apache access logs

**Observed requests included:**

- `/console`
- `/server-status`
- `/cgi-bin`
- `/uploads`
- `/administrator`
- `/admin/config.php`

**Reported HTTP responses:**

- 6 requests returned HTTP 200.
- 26 requests returned HTTP 403.

**Analysis:**

The repeated requests to potentially sensitive or administrative paths are consistent with web reconnaissance and endpoint enumeration.

HTTP 403 responses indicate that access to the requested resources was forbidden. HTTP 200 responses indicate successful HTTP responses, but do not independently establish that sensitive information was exposed or accessed.

The original request URIs, response bodies and Apache server address should be reviewed to determine whether any endpoint was accessible.

Potential directory traversal activity was also reported during the investigation. However, the exact request containing a traversal sequence, such as `../` or an encoded equivalent, has not yet been documented in this report.

**Assessment:** Apache reconnaissance observed. Directory traversal remains unconfirmed pending review of the exact request evidence.

### Phase 3 — Additional Apache Activity

**Date:** 2 June 2025  
**Time:** 06:41–06:44 AM  
**Source IP:** `198.51.100.99`  
**Log source:** Apache access logs

**Observed activity:**

- Approximately 15 suspicious Apache events.
- Activity originated from a different source IP than the previous Apache probing activity.

**Analysis:**

This represents a separate suspicious activity cluster targeting the Apache environment.

No confirmed relationship between `198.51.100.99` and `198.51.100.23` has been established.

The exact requested paths, HTTP methods and response codes should be retained for further investigation.

**Assessment:** Separate suspicious web activity. No confirmed compromise or relationship with the other source IPs established.

### Phase 4 — Linux SSH Authentication Activity

**Date:** 3 June 2025  
**Source IP:** `203.0.113.50`  
**Destination:** `192.168.1.15`  
**Service:** SSH

**Observed activity:**

- Approximately 68 failed SSH authentication attempts.
- Targeted usernames included:
  - `admin`
  - `administrator`
  - `backup`
  - `svc_sql`
- A subsequent successful SSH login to the `root` account was identified.
- Successful login time: approximately 04:19 AM.

**Analysis:**

The repeated authentication failures targeting multiple usernames are consistent with SSH brute-force or password-guessing activity.

The successful root login is particularly significant because the root account provides extensive administrative control over the Linux system.

The temporal sequence raises concern that the successful login may be related to the preceding authentication attempts. However, the relationship should be confirmed using the source address, authentication records and session details.

**Assessment:** SSH brute-force activity observed, followed by a successful root login. Possible Linux compromise; session attribution and subsequent host activity require further validation.

### Phase 5 — Reported Suspicious Payload Download

**Date:** 3 June 2025  
**Time:** After the successful root login  
**Reported source:** `203.0.113.50`  
**Destination:** `192.168.1.15`

**Observed activity:**

A suspicious `curl` command referencing `payload.sh` was identified following the successful root login.

Reported download URL:

`http://203.0.113.50/payload.sh`

**Analysis:**

The reported download is suspicious due to its timing and its association with the external IP involved in the SSH authentication activity.

The file may represent a malicious payload or a tool used during subsequent activity.

However, downloading a file does not establish that it was executed. Further host-level evidence is needed to determine whether the script ran.

Recommended evidence includes process creation records, shell history, file timestamps and subsequent process activity.

The exact command and URL should be confirmed against the original raw event.

**Assessment:** Suspicious payload download reported. Execution and impact have not been established.

### Phase 6 — DNS Resolution and Outbound HTTPS Correlation

**Date:** 3 June 2025

#### DNS event

**Time:** 04:50:24 AM UAE time

| Field | Value |
|---|---|
| Client IP | `192.168.1.15` |
| DNS server | `10.0.0.2` |
| Domain | `evil-update.net` |
| Query type | A |
| DNS response | NOERROR |
| Resolved IP | `203.0.113.50` |

Raw timestamp:

`1748911824.000000`

This corresponds to 00:50:24 UTC, or 04:50:24 AM UAE time.

#### Firewall event

**Time:** 04:50:25 AM UAE time

| Field | Value |
|---|---|
| Source IP | `192.168.1.15` |
| Destination IP | `203.0.113.50` |
| Source port | `49860` |
| Destination port | `443` |
| Protocol | TCP |
| Action | ALLOW |

Raw timestamp:

`2025-06-03T02:50:25+0200`

This corresponds to 00:50:25 UTC, or 04:50:25 AM UAE time.

**Analysis:**

The DNS and firewall events occurred approximately one second apart.

The Linux server queried `evil-update.net`, which resolved to `203.0.113.50`. Immediately afterward, the firewall recorded an allowed TCP connection from the Linux server to the same destination IP on port 443.

This provides a strong correlation between:

1. The suspicious DNS resolution.
2. The external IP associated with the SSH authentication activity.
3. The reported payload download source.
4. The subsequent outbound HTTPS connection.

The sequence is consistent with possible post-compromise communication.

However, the HTTPS traffic is encrypted. The exact content, purpose and data exchanged cannot be established from the available DNS and firewall records alone.

**Assessment:** Strongly correlated suspicious DNS and outbound HTTPS activity involving the same IP associated with the Linux SSH investigation.

### Phase 7 — Additional DNS and HTTPS Activity

**Date:** 4 June 2025  
**Time:** 06:17–07:19 AM  
**Domain:** `malware.xyz`

**Previously identified activity:**

- DNS query activity involving `malware.xyz`.
- Approximately 19 HTTPS requests were reported during the period.

**Analysis:**

This activity may represent additional suspicious outbound communication.

However, the querying endpoint, DNS response IP and corresponding firewall destination IP have not yet been established.

These fields must be correlated before attributing the activity to `203.0