# Investigation Timeline
## Multi-Source Security Incident Analysis

**Investigation period:** 2–5 June 2025  
**SIEM:** Splunk  
**Timezone:** UAE time (UTC+4), where verified

This timeline summarizes the suspicious events identified during the investigation. Events are ordered chronologically to illustrate the progression of observed activity across the environment.

| Date | Time (UAE) | Source | Destination | Observed activity |
|---|---|---|---|---|
| 2 June | 03:40–03:45 | `198.51.100.23` | Linux `192.168.1.15` | Approximately 124 firewall connection attempts across multiple ports; all dropped. |
| 2 June | 05:20–05:32 | `198.51.100.23` | Apache server | Endpoint enumeration involving administrative and potentially sensitive paths. |
| 2 June | 06:41–06:44 | `198.51.100.99` | Apache server | Separate cluster of approximately 15 suspicious web events. |
| 3 June | ~04:19 | `203.0.113.50` | Linux `192.168.1.15` | Successful root SSH login following approximately 68 failed authentication attempts. |
| 3 June | After ~04:19 | `203.0.113.50` | Linux `192.168.1.15` | Reported `payload.sh` download activity; execution not established. |
| 3 June | 04:50:24 | Linux `192.168.1.15` | DNS `10.0.0.2` | `evil-update.net` resolved to `203.0.113.50`. |
| 3 June | 04:50:25 | Linux `192.168.1.15` | `203.0.113.50:443` | Firewall allowed an outbound TCP connection. |
| 4 June | 06:17–07:19 | Pending attribution | Pending attribution | Approximately 19 HTTPS requests associated with `malware.xyz`; endpoint and resolved IP require validation. |
| 5 June | Exact time pending | `203.0.113.77` | Windows `192.168.1.10` | Approximately 40 failed RDP authentication attempts followed by a successful remote interactive login. |

## Key Correlation Points

### 1. Suspected Linux compromise

The SSH authentication activity involving `203.0.113.50` was followed by a successful root login and reported payload download activity.

The subsequent DNS resolution of `evil-update.net` to the same external IP, followed one second later by an allowed outbound HTTPS connection, provides additional context for investigating possible post-compromise communication.

### 2. Suspected Windows compromise

The RDP authentication activity involving `203.0.113.77` was followed by a successful remote interactive login.

Windows Security events 4672 and 4720 provide additional investigation leads involving privileged logon activity and account creation. Their relationship to the successful remote session remains subject to correlation.

### 3. Earlier reconnaissance

The activity involving `198.51.100.23` indicates network reconnaissance and Apache endpoint enumeration.

The separate Apache activity involving `198.51.100.99` remains unlinked to the other observed sources.

## Timeline Limitations

- The Windows successful-login timestamp requires confirmation from the original event.
- The `malware.xyz` endpoint and destination IP have not been established.
- The reported payload download requires raw-event validation.
- The June 3 DNS and firewall timestamps have been normalized to UAE time. Other timestamps should be checked against raw event timestamps.
- Temporal proximity does not independently establish that separate events were performed by the same threat actor.

**Assessment:** The timeline supports further investigation of suspected Linux and Windows compromise, while keeping separate reconnaissance activity and unconfirmed relationships distinct.