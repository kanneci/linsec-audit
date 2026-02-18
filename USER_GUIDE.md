# LinSec-Audit User Guide

## Table of Contents
1. [Introduction](#introduction)
2. [Quick Start](#quick-start)
3. [Running Your First Scan](#running-your-first-scan)
4. [Understanding Results](#understanding-results)
5. [Report Formats Explained](#report-formats-explained)
6. [Common Use Cases](#common-use-cases)
7. [Frequently Asked Questions](#frequently-asked-questions)

---

## Introduction

LinSec-Audit is a security scanning tool that helps you identify vulnerabilities and security issues on your Linux systems. It performs comprehensive checks across 15 different security areas.

### What It Does

- Scans your system for security vulnerabilities
- Checks compliance with industry standards (CIS, PCI-DSS, NIST, ISO 27001)
- Detects threats and anomalies
- Generates detailed reports in multiple formats

### Who Should Use This

- System administrators
- Security professionals
- DevOps engineers
- IT auditors

---

## Quick Start

### Step 1: Prerequisites

Ensure you have:
- Linux operating system (Ubuntu, Debian, CentOS, RHEL, or Fedora)
- Root/sudo access
- Standard Linux utilities (grep, awk, sed, find)

### Step 2: Make Executable

```bash
chmod +x linsec-audit.sh
```

### Step 3: Run Your First Scan

```bash
sudo ./linsec-audit.sh
```

That's it! The tool will:
1. Check for root privileges
2. Create necessary directories
3. Run all security scans
4. Generate a report
5. Display summary on screen

---

## Running Your First Scan

### Basic Scan

```bash
sudo ./linsec-audit.sh
```

You'll see:
- A welcome banner
- Progress bar showing scan status
- Real-time findings counter
- Final summary

### What Happens During Scan

The tool runs 15 different scan modules:

1. **System Information** - Collects OS, kernel, hostname
2. **User & Authentication** - Checks users, passwords, SSH
3. **Network Security** - Scans ports, firewall, interfaces
4. **Configuration Files** - Audits passwd, shadow, sysctl
5. **Vulnerability Detection** - Finds SUID files, weak permissions
6. **Compliance Checking** - CIS, PCI-DSS, NIST, ISO27001
7. **Threat Detection** - Rootkits, brute force, anomalies
8. **Web Server Security** - Apache, Nginx configurations
9. **Database Security** - MySQL, PostgreSQL, MongoDB
10. **Container Security** - Docker checks
11. **SSL/TLS Security** - Certificates, TLS versions
12. **Malware Detection** - Suspicious files
13. **Memory Security** - RAM, swap, kernel modules
14. **CIS Benchmark** - Full CIS compliance
15. **Report Generation** - Creates output files

---

## Understanding Results

### Risk Levels

After scanning, you'll see a risk assessment:

| Level | Meaning | Action Needed |
|-------|---------|---------------|
| 🔴 CRITICAL | Severe vulnerabilities | Fix immediately |
| 🟠 HIGH | Significant risks | Fix within 24-48 hours |
| 🟡 MEDIUM | Moderate issues | Fix within a week |
| 🔵 LOW | Minor improvements | Best practice fixes |
| ⚪ INFO | Informational | Review when convenient |

### Example Output

```
================================================================================
                         EXECUTIVE SUMMARY
================================================================================

OVERVIEW
--------
Total Security Findings: 12
  Critical: 2
  High: 3
  Medium: 5
  Low: 2
  Info: 4

RISK LEVEL ASSESSMENT
---------------------
OVERALL RISK: HIGH

Significant security risks detected. Recommended to address these
issues within 24-48 hours to prevent potential attacks.
```

---

## Report Formats Explained

### Which Format Should I Choose?

| If You Need... | Choose... |
|----------------|-----------|
| Quick human review | TXT (default) |
| Import to spreadsheet | CSV |
| API automation | JSON |
| Enterprise systems | XML |
| Web viewing (simple) | HTML |
| Beautiful interactive report | HTML5 (recommended) |

### TXT Format (Default)
Plain text - open in any editor
```bash
sudo ./linsec-audit.sh -f txt
```

### CSV Format
For Excel, Google Sheets
```bash
sudo ./linsec-audit.sh -f csv
```

### JSON Format
For scripts and APIs
```bash
sudo ./linsec-audit.sh -f json
```

### XML Format
For enterprise integration
```bash
sudo ./linsec-audit.sh -f xml
```

### HTML Format
Simple web page
```bash
sudo ./linsec-audit.sh -f html
```

### HTML5 Format (Best Experience)
Modern, colorful, interactive report
```bash
sudo ./linsec-audit.sh -f html5
```

### Opening HTML Reports

```bash
# View in browser
firefox reports/security_audit_*.html

# Or use Python
python3 -m http.server 8000
# Then open http://localhost:8000/reports/
```

---

## Common Use Cases

### Use Case 1: Quick Security Check

Want a fast overview of your system security?

```bash
sudo ./linsec-audit.sh -q -f html5
```

### Use Case 2: CI/CD Integration

Automate security scanning in your pipeline?

```bash
sudo ./linsec-audit.sh -q -f json -m 1,2,3,5,6
```

### Use Case 3: Compliance Audit

Generate a report for auditors?

```bash
sudo ./linsec-audit.sh -f html5
# Open the HTML5 report and print to PDF
```

### Use Case 4: Focused Scanning

Only check specific areas?

```bash
# Scan only network and user security
sudo ./linsec-audit.sh -m 2,3 -f json

# Skip time-consuming scans
sudo ./linsec-audit.sh -s 7,10,12,14 -f html5
```

### Use Case 5: Scheduled Scans

Run regular scans automatically?

```bash
# Add to crontab
sudo crontab -e

# Add this line for weekly scan
0 2 * * 0 /path/to/linsec-audit.sh -q -f html5
```

---

## Frequently Asked Questions

### Q: Do I need to run as root?
**A:** Yes, sudo/root is required to read system files like /etc/shadow

### Q: How long does a scan take?
**A:** Typically 2-10 minutes depending on system size

### Q: Will it make changes to my system?
**A:** No, it's a read-only audit tool

### Q: Can I skip certain scans?
**A:** Yes, use -s option: `-s 7,8,10`

### Q: Can I run only specific scans?
**A:** Yes, use -m option: `-m 1,2,3`

### Q: Where are reports saved?
**A:** In the `reports/` directory

### Q: Can I generate multiple formats at once?
**A:** Yes, run the command multiple times or in a loop

### Q: What if I get interrupted?
**A:** Use checkpoint: `-c` to save, `-r` to resume

### Q: Is it safe to run in production?
**A:** Yes, it's read-only but ensure you have backups

### Q: How often should I run it?
**A:** Weekly for active systems, monthly for stable systems

---

## Next Steps

After Running Your First Scan:

1. **Review the Report**
   - Open the generated report
   - Focus on CRITICAL and HIGH findings first

2. **Prioritize Fixes**
   - Address CRITICAL issues immediately
   - Plan fixes for HIGH issues within 48 hours

3. **Implement Remediations**
   - Use the remediation guide in this document
   - Test changes in non-production first

4. **Re-scan**
   - Run again after fixing issues
   - Verify improvements

5. **Schedule Regular Scans**
   - Set up weekly or monthly scans
   - Track security posture over time

---

## Getting Help

### View All Options
```bash
sudo ./linsec-audit.sh --help
```

### Check Version
```bash
grep "Version:" linsec-audit.sh
```

### View Logs
```bash
cat logs/audit.log
```

---

## Security Notice

This tool scans for security issues but does not fix them. Always:
- Review changes before applying
- Test in non-production first
- Maintain system backups
- Follow change management procedures

---

## Support

For issues or questions:
1. Check the troubleshooting section
2. Review logs in logs/audit.log
3. Check system requirements
4. Contact: kanneci@gmail.com

---

## Author

**Developer**: Kanneci <kanneci@gmail.com>
**GitHub**: https://github.com/kanneci/linsec-audit

---

*End of User Guide*
