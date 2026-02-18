# Linux Security Audit Scanner (LinSec-Audit)

A comprehensive bash-based security scanning tool for Linux systems that performs vulnerability assessment, compliance checking, threat detection, and generates detailed security reports in multiple formats.

![Version](https://img.shields.io/badge/version-1.0.0-blue)
![License](https://img.shields.io/badge/license-Open%20Source-green)
![Platform](https://img.shields.io/badge/platform-Linux-orange)

---

## Table of Contents

1. [Overview](#overview)
2. [Features](#features)
3. [Quick Start](#quick-start)
4. [Command-Line Options](#command-line-options)
5. [Report Formats](#report-formats)
6. [Output & Progress](#output--progress)
7. [Scan Modules](#scan-modules)
8. [Compliance Frameworks](#compliance-frameworks)
9. [Risk Levels](#risk-levels)
10. [Remediation Guide](#remediation-guide)
11. [Examples](#examples)
12. [Troubleshooting](#troubleshooting)
13. [Security Considerations](#security-considerations)

---

## Overview

LinSec-Audit is a production-ready security auditing tool that scans your Linux system for security vulnerabilities, misconfigurations, and potential threats. It provides real-time progress tracking and generates comprehensive reports in multiple formats (TXT, CSV, JSON, XML, HTML, HTML5).

### Key Capabilities

- **15 Security Scan Modules** covering all critical areas
- **Multi-Format Reports** for different use cases
- **Real-Time Progress** with ETA calculation
- **Compliance Checking** against industry standards
- **Detailed Remediation** recommendations

---

## Features

### 1. System Information Gathering
- Operating system detection
- Kernel version analysis
- Running services audit
- Available security updates

### 2. User & Authentication Security
- User accounts analysis
- Password policy verification
- Sudoers configuration audit
- SSH hardening checks
- PAM configuration analysis
- Last login analysis

### 3. Network Security
- Open ports scanning
- Firewall configuration audit
- Network interfaces analysis
- Listening services analysis
- DNS configuration checks

### 4. Critical Configuration Files
- /etc/passwd integrity
- /etc/shadow permissions
- Kernel hardening (sysctl)
- Cron jobs security
- Log file permissions

### 5. Vulnerability Detection
- SUID/SGID files scanning
- World-writable files detection
- Orphaned files detection
- Sensitive file exposure checks
- Private key permissions

### 6. Compliance Checking
- CIS Linux Benchmark
- PCI-DSS requirements
- NIST guidelines
- ISO 27001 controls

### 7. Threat & Anomaly Detection
- Suspicious process detection
- Rootkit indicators
- Log analysis for threats
- File integrity monitoring
- Brute force attack detection

### 8. Web Server Security
- Apache configuration audit
- Nginx configuration audit
- Sensitive file exposure

### 9. Database Security
- MySQL/MariaDB security
- PostgreSQL security
- MongoDB security
- Redis security

### 10. Container Security
- Docker security checks
- Container escape detection

### 11. SSL/TLS Security
- Certificate expiration checks
- TLS configuration analysis

### 12. Malware Detection
- Suspicious file patterns
- Common malware signatures

### 13. Memory & System Resources
- Memory usage analysis
- Swap security
- Kernel module auditing

### 14. CIS Linux Benchmark
- Comprehensive CIS compliance checks

### 15. Report Generation
- Multi-format output generation

---

## Quick Start

### Prerequisites

| Requirement | Description |
|-------------|-------------|
| Root Access | Must run with sudo/root privileges |
| Linux OS | Debian, Ubuntu, CentOS, RHEL, Fedora |
| Utilities | grep, awk, sed, find, stat (standard Linux tools) |

### Installation

```bash
# Clone or download the script
git clone <repository-url>
cd audit

# Make executable
chmod +x linsec-audit.sh
```

### Basic Usage

```bash
# Run full security scan
sudo ./linsec-audit.sh

# View help
sudo ./linsec-audit.sh --help
```

---

## Command-Line Options

### Full Options List

| Short | Long | Description | Example |
|-------|------|-------------|---------|
| -v | --verbose | Show detailed progress output | -v |
| -q | --quiet | Minimal output for automation | -q |
| -m | --modules N | Run specific modules | -m 1,2,3 |
| -s | --skip N | Skip specific modules | -s 7,8 |
| -f | --format FMT | Report format | -f json |
| -c | --checkpoint | Enable checkpoint saving | -c |
| -r | --resume | Resume from checkpoint | -r |
| -h | --help | Show help message | -h |

### Report Formats

| Format | Extension | Use Case |
|--------|-----------|-----------|
| txt | .txt | Default, human-readable |
| csv | .csv | Spreadsheet import |
| json | .json | API integration |
| xml | .xml | Enterprise systems |
| html | .html | Simple web view |
| html5 | .html | Rich interactive report |

---

## Report Formats

### TXT Format (Default)
Human-readable plain text report with color-coded severity levels.

```bash
sudo ./linsec-audit.sh -f txt
```

### CSV Format
Import into Excel, Google Sheets, or databases.

```bash
sudo ./linsec-audit.sh -f csv
# Output: reports/security_audit_server1_20240115_143022.csv
```

**CSV Structure:**
```
Severity,Category,Finding,Remediation
CRITICAL,Security,"[SSH] Root login enabled","See remediation guide"
HIGH,Security,"[Firewall] No firewall active","Enable firewall"
```

### JSON Format
Programmatic access for automation and CI/CD pipelines.

```bash
sudo ./linsec-audit.sh -f json
```

**JSON Structure:**
```json
{
  "report": {
    "generated": "2024-01-15 14:30:22",
    "system": "server1",
    "os": "Ubuntu 22.04 LTS",
    "kernel": "5.15.0-91-generic"
  },
  "summary": {
    "critical": 2,
    "high": 5,
    "medium": 12,
    "low": 8
  },
  "findings": {
    "critical": ["finding 1", "finding 2"]
  }
}
```

### XML Format
Enterprise integration and legacy system compatibility.

```bash
sudo ./linsec-audit.sh -f xml
```

### HTML Format
Simple web-viewable report.

```bash
sudo ./linsec-audit.sh -f html
```

### HTML5 Format (Recommended)
Modern, interactive report with:
- Gradient color scheme
- Summary cards
- Risk level banner
- Color-coded findings
- Responsive design
- No external dependencies

```bash
sudo ./linsec-audit.sh -f html5
```

---

## Output & Progress

### Real-Time Progress Bar

During scanning, you'll see:

```
┌───────────────────────────────────────────────────────────────────────────┐
│  LinSec-Audit Security Scanner - Progress View                    │
└───────────────────────────────────────────────────────────────────────────┘

│ ██████████████░░░░░░░░░░░░░░░░░░░░░░░░░░░ 35% │ ⏱ 02:15 │ ETA: 04:05 │ Network Security
│ Findings: 🔴3 🟠7 🟡12 🔵5 ⚪8   
```

### Progress Indicators

| Symbol | Meaning |
|--------|---------|
| █ | Completed progress |
| ░ | Remaining progress |
| ⏱ | Elapsed time |
| ETA | Estimated time remaining |

### Findings Counter

Real-time display of findings:
- 🔴 Critical - Immediate action required
- 🟠 High - Significant security risk
- 🟡 Medium - Moderate risk
- 🔵 Low - Minor improvements
- ⚪ Info - Informational

---

## Scan Modules

| # | Module | Description |
|---|--------|-------------|
| 1 | System Information | OS, kernel, hostname, uptime |
| 2 | User & Authentication | Users, passwords, SSH, PAM |
| 3 | Network Security | Ports, firewall, interfaces |
| 4 | Configuration Files | Passwd, shadow, sysctl |
| 5 | Vulnerability Detection | SUID, world-writable, sensitive files |
| 6 | Compliance Checking | CIS, PCI-DSS, NIST, ISO27001 |
| 7 | Threat Detection | Anomalies, rootkits, brute force |
| 8 | Web Server Security | Apache, Nginx configs |
| 9 | Database Security | MySQL, PostgreSQL, MongoDB |
| 10 | Container Security | Docker, container escape |
| 11 | SSL/TLS Security | Certificates, TLS config |
| 12 | Malware Detection | Suspicious files, signatures |
| 13 | Memory Security | Memory, swap, kernel modules |
| 14 | CIS Benchmark | Full CIS compliance |
| 15 | Report Generation | Generate output reports |

### Running Specific Modules

```bash
# Run only modules 1, 2, and 3
sudo ./linsec-audit.sh -m 1,2,3

# Skip modules 7 and 8 (Threat Detection and Web Server)
sudo ./linsec-audit.sh -s 7,8
```

---

## Compliance Frameworks

### Supported Standards

| Framework | Description |
|-----------|-------------|
| CIS Benchmarks | Center for Internet Security Linux Benchmark |
| PCI-DSS | Payment Card Industry Data Security Standard |
| NIST | National Institute of Standards and Technology |
| ISO 27001 | Information Security Management |

---

## Risk Levels

| Level | Color | Score Range | Action Required |
|-------|-------|-------------|-----------------|
| CRITICAL | 🔴 | >=500 | Immediate |
| HIGH | 🟠 | 200-499 | Within 24-48 hours |
| MEDIUM | 🟡 | 50-199 | Within 1 week |
| LOW | 🔵 | 1-49 | Best practice |
| MINIMAL | 🟢 | 0 | No action |

---

## Remediation Guide

### Critical Issues

#### 1. Disable Root Login
```bash
# Edit SSH config
sudo nano /etc/ssh/sshd_config

# Set these values
PermitRootLogin no
PasswordAuthentication no
PubkeyAuthentication yes

# Restart SSH
sudo systemctl restart sshd
```

#### 2. Enable Firewall
```bash
# UFW (Ubuntu/Debian)
sudo ufw enable
sudo ufw default deny incoming
sudo ufw allow ssh

# firewalld (RHEL/CentOS)
sudo firewall-cmd --permanent --zone=public --add-service=ssh
sudo firewall-cmd --permanent --zone=public --add-service=https
sudo firewall-cmd --reload
```

#### 3. Secure Password Policy
```bash
# Edit /etc/login.defs
sudo nano /etc/login.defs

# Set:
PASS_MIN_LEN 12
PASS_MAX_DAYS 90
PASS_MIN_DAYS 1
PASS_WARN_AGE 14
```

### High Issues

#### 4. Disable Unused Services
```bash
# List active services
systemctl list-units --type=service --state=running

# Disable unnecessary services
sudo systemctl disable <service-name>
sudo systemctl stop <service-name>
```

#### 5. Set Proper File Permissions
```bash
# Secure sensitive files
sudo chmod 600 /etc/shadow
sudo chmod 600 /etc/gshadow
sudo chmod 644 /etc/passwd
sudo chmod 644 /etc/group
```

---

## Examples

### Example 1: Quick Scan with HTML5 Report
```bash
sudo ./linsec-audit.sh -f html5
```

### Example 2: Verbose Scan with JSON Output
```bash
sudo ./linsec-audit.sh -v -f json
```

### Example 3: Scan Specific Modules for CI/CD
```bash
sudo ./linsec-audit.sh -m 1,2,3,5,6 -f json -q
```

### Example 4: Skip Time-Consuming Modules
```bash
sudo ./linsec-audit.sh -s 7,10,12,14 -f html5
```

### Example 5: Resume Interrupted Scan
```bash
# First run with checkpoint
sudo ./linsec-audit.sh -c

# Later, resume from checkpoint
sudo ./linsec-audit.sh -r
```

### Example 6: Generate All Report Formats
```bash
for format in txt csv json xml html html5; do
    sudo ./linsec-audit.sh -f $format
done
```

---

## Troubleshooting

### Error: "This script must be run as root"
```bash
# Always use sudo
sudo ./linsec-audit.sh
```

### Error: "Permission denied" on reports directory
```bash
# Check directory permissions
ls -la reports/ logs/

# Fix if needed
sudo chown root:root reports/ logs/
sudo chmod 700 reports/ logs/
```

### Scan Takes Too Long
```bash
# Skip time-consuming modules
sudo ./linsec-audit.sh -s 7,10,12,14

# Or use quiet mode
sudo ./linsec-audit.sh -q
```

### Report Not Generated
```bash
# Check reports directory
ls -la reports/

# Check logs for errors
cat logs/audit.log
```

---

## Security Considerations

### Important Warnings

1. **Run with sudo** - Required for reading shadow files and system configs
2. **Sensitive Results** - Reports contain confidential system information
3. **Restricted Access** - Reports directory has 700 permissions (root only)
4. **Audit Logging** - All scans are logged for accountability
5. **Network Exposure** - Don't share reports publicly

### Best Practices

- Run scans regularly (weekly/monthly)
- Review reports promptly
- Address critical findings immediately
- Track remediation progress
- Archive reports securely

---

## Output Files

| File Type | Location | Format |
|-----------|----------|--------|
| Reports | reports/ | security_audit_host_date.ext |
| Logs | logs/audit.log | Plain text |
| Checkpoint | logs/checkpoint.dat | Shell script variables |

---

## Performance

| Factor | Impact |
|--------|--------|
| System Size | More files = longer scan |
| Network Config | Complex networks take longer |
| Running Services | More services = more checks |
| Disk Speed | SSD = faster scanning |

**Typical scan time:** 2-10 minutes depending on system configuration

---

## Exit Codes

| Code | Meaning |
|------|---------|
| 0 | Success - Scan completed |
| 1 | Error - Not running as root |
| 2 | Error - Invalid arguments |

---

## Getting Help

```bash
# Show help
sudo ./linsec-audit.sh --help

# Check version
grep "Version:" linsec-audit.sh
```

---

## License

Open Source - Use at your own risk

---

## Disclaimer

**IMPORTANT**: This tool is for security assessment purposes only. Always:
- Review remediation steps before applying
- Test in non-production environment first
- Create system backups
- Have rollback plan ready

---

## Author

**LinSec-Audit** - Linux Security Scanner v1.0.0

- **Developer**: Kanneci <kanneci@audit.local>
- **GitHub**: https://github.com/kanneci/linsec-audit
- **License**: MIT License

Security Audit Tool - For authorized security assessments only

---

*Last Updated: 2026-02-23*
