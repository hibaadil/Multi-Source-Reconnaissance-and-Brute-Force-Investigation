# Multi-Source Reconnaissance and Brute-Force Investigation

## Project Overview

This project documents a hands-on SOC investigation conducted using Splunk, focusing on identifying, analyzing, and correlating suspicious activities across multiple security log sources.

Rather than relying on clearly labeled attack traffic, I worked with an existing synthetic dataset containing a mixture of legitimate activity, benign events, and false positives to practice a more realistic investigation workflow.

The investigation involved correlating events across four main environments:

- **Linux:** SSH authentication activity and suspicious post-authentication behavior.
- **Windows:** Security events, RDP authentication attempts, and account activity.
- **Apache:** Web server requests and suspicious endpoint probing.
- **Network logs:** DNS queries and firewall traffic.

## Investigation Scope

The investigation covered the following activities:

- Network reconnaissance and port scanning.
- SSH brute-force attempts against a Linux server.
- RDP brute-force attempts against a Windows host.
- Apache web server reconnaissance and suspicious requests.
- DNS resolution and outbound network connection analysis.
- Cross-source event correlation and timeline reconstruction.

## Investigation Approach

The investigation followed a practical SOC workflow:

1. Identify unusual patterns and suspicious events.
2. Investigate authentication activity and network behavior.
3. Examine relevant events across different log sources.
4. Correlate timestamps, IP addresses, hosts, and related indicators.
5. Distinguish confirmed findings from suspicious but unverified activity.
6. Build an incident timeline and document the findings.

## Tools and Technologies

- Splunk Enterprise
- SPL (Search Processing Language)
- Windows Security Logs
- Linux Authentication Logs
- Apache Access Logs
- DNS Logs
- Firewall Logs

## Dataset Attribution

The investigation uses a synthetic security dataset from the following original repository:

[MadzidBT – Splunk SOC Detection Lab](https://github.com/MadzidBT/Splunk-Soc-Detection-Lab)

The original dataset remains the property of its respective creator. This repository does not redistribute the original raw dataset.

The investigation queries, analysis, event correlation, timelines, and documentation presented here represent my own work.

## Repository Contents

*Investigation reports, Splunk queries, timelines, and supporting screenshots will be added as the project documentation develops.*

## Disclaimer

This project was conducted for educational and cybersecurity skill-development purposes using synthetic security data. Findings represent analysis of the provided lab dataset and should not be interpreted as evidence of a real-world incident.