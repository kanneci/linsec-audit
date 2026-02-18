#!/bin/bash
###############################################################################
# Linux Security Audit Scanner (LinSec-Audit)
# Version: 1.0.0
# Purpose: Comprehensive security scanning, vulnerability assessment, 
#          compliance checking, and threat detection for Linux systems
# Author: Kanneci <kanneci@audit.local>
# License: MIT License
# GitHub: https://github.com/kanneci/linsec-audit
###############################################################################

# Color codes for output
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
MAGENTA='\033[0;35m'
CYAN='\033[0;36m'
NC='\033[0m' # No Color
BOLD='\033[1m'

# Progress bar variables
TOTAL_MODULES=15
CURRENT_MODULE=0

# Enhanced progress tracking
declare -a MODULE_TIMES=()
MODULE_START_TIME=0
SCAN_START_TIME=0
SCAN_END_TIME=0

# Verbose and quiet modes
VERBOSE_MODE=false
QUIET_MODE=false

# Checkpoint file
CHECKPOINT_FILE="${LOG_DIR}/checkpoint.dat"

# Checkpoint and resume variables
CHECKPOINT_ENABLED=false
RESUME_ENABLED=false

# Report format (txt, csv, json, xml, html, html5)
REPORT_FORMAT="txt"

# Module selection
SKIP_MODULES=""
SELECTED_MODULES=""

# Script directory
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPORT_DIR="${SCRIPT_DIR}/reports"
LOG_DIR="${SCRIPT_DIR}/logs"
CONFIG_DIR="${SCRIPT_DIR}/config"

# Initialize arrays for findings
declare -a CRITICAL_FINDINGS=()
declare -a HIGH_FINDINGS=()
declare -a MEDIUM_FINDINGS=()
declare -a LOW_FINDINGS=()
declare -a INFO_FINDINGS=()
declare -a COMPLIANCE_ISSUES=()

# Counters
TOTAL_CHECKS=0
PASSED_CHECKS=0
FAILED_CHECKS=0

# Start time
START_TIME=$(date +%s)

# ============================================================================
# COMMAND LINE PARSING
# ============================================================================

# Show usage information
show_usage() {
    echo "Usage: sudo $0 [options]"
    echo ""
    echo "Options:"
    echo "  -v, --verbose       Show detailed progress output"
    echo "  -q, --quiet         Minimal output (quiet mode)"
    echo "  -m, --modules N     Run specific modules (e.g., 1,3,5)"
    echo "  -s, --skip N        Skip specific modules (e.g., 7,8)"
    echo "  -f, --format FMT    Report format: txt, csv, json, xml, html, html5"
    echo "  -c, --checkpoint    Enable checkpoint saving"
    echo "  -r, --resume        Resume from last checkpoint"
    echo "  -h, --help          Show this help message"
    echo ""
    echo "Examples:"
    echo "  sudo $0                     # Run all scans"
    echo "  sudo $0 -v                  # Run with verbose output"
    echo "  sudo $0 -q                  # Run in quiet mode"
    echo "  sudo $0 -m 1,2,3           # Run only modules 1, 2, 3"
    echo "  sudo $0 -s 7,8             # Skip modules 7 and 8"
    echo "  sudo $0 -f json            # Generate JSON report"
    echo "  sudo $0 -f html5           # Generate HTML5 report"
    exit 0
}

# Save checkpoint
save_checkpoint() {
    if [[ "$CHECKPOINT_ENABLED" == "true" ]]; then
        echo "CURRENT_MODULE=$CURRENT_MODULE" > "$CHECKPOINT_FILE"
        echo "SCAN_START_TIME=$SCAN_START_TIME" >> "$CHECKPOINT_FILE"
        echo "START_TIME=$START_TIME" >> "$CHECKPOINT_FILE"
        log_message "Checkpoint saved at module $CURRENT_MODULE"
    fi
}

# Load checkpoint
load_checkpoint() {
    if [[ "$RESUME_ENABLED" == "true" && -f "$CHECKPOINT_FILE" ]]; then
        source "$CHECKPOINT_FILE"
        log_message "Resuming from checkpoint at module $CURRENT_MODULE"
        echo -e "${YELLOW}[*] Resuming from checkpoint (Module $CURRENT_MODULE)${NC}"
        return 0
    fi
    return 1
}

# Parse command line arguments
parse_arguments() {
    while [[ $# -gt 0 ]]; do
        case $1 in
            -v|--verbose)
                VERBOSE_MODE=true
                shift
                ;;
            -q|--quiet)
                QUIET_MODE=true
                shift
                ;;
            -m|--modules)
                SELECTED_MODULES="$2"
                shift 2
                ;;
            -s|--skip)
                SKIP_MODULES="$2"
                shift 2
                ;;
            -c|--checkpoint)
                CHECKPOINT_ENABLED=true
                shift
                ;;
            -r|--resume)
                RESUME_ENABLED=true
                shift
                ;;
            -f|--format)
                REPORT_FORMAT="$2"
                shift 2
                ;;
            -h|--help)
                show_usage
                ;;
            *)
                echo "Unknown option: $1"
                show_usage
                ;;
        esac
    done
}

# Check if module should be skipped
should_skip_module() {
    local module_num=$1
    
    if [[ -n "$SKIP_MODULES" ]]; then
        IFS=',' read -ra SKIP_ARRAY <<< "$SKIP_MODULES"
        for skip in "${SKIP_ARRAY[@]}"; do
            if [[ "$skip" == "$module_num" ]]; then
                return 0  # Skip this module
            fi
        done
    fi
    
    return 1  # Don't skip
}

# Check if module should be run
should_run_module() {
    local module_num=$1
    
    if [[ -n "$SELECTED_MODULES" ]]; then
        IFS=',' read -ra RUN_ARRAY <<< "$SELECTED_MODULES"
        for run in "${RUN_ARRAY[@]}"; do
            if [[ "$run" == "$module_num" ]]; then
                return 0  # Run this module
            fi
        done
        return 1  # Don't run
    fi
    
    return 0  # Run all by default
}

###############################################################################
# UTILITY FUNCTIONS
###############################################################################

# Check if running as root
check_root() {
    if [[ $EUID -ne 0 ]]; then
        echo -e "${RED}Error: This script must be run as root${NC}"
        echo "Usage: sudo $0 [options]"
        exit 1
    fi
}

# Create necessary directories
setup_directories() {
    mkdir -p "$REPORT_DIR" "$LOG_DIR" "$CONFIG_DIR"
    chmod 700 "$REPORT_DIR" "$LOG_DIR"
}

# Print banner
print_banner() {
    clear
    echo -e "${CYAN}╔═══════════════════════════════════════════════════════════════════════╗${NC}"
    echo -e "${CYAN}║                                                                       ║${NC}"
    echo -e "${CYAN}║    ${GREEN}Linux Security Audit Scanner${CYAN} (LinSec-Audit v1.0.0)${CYAN}                ║${NC}"
    echo -e "${CYAN}║                                                                       ║${NC}"
    echo -e "${CYAN}║    Comprehensive Security Scanning & Compliance Tool                ║${NC}"
    echo -e "${CYAN}║                                                                       ║${NC}"
    echo -e "${CYAN}╚═══════════════════════════════════════════════════════════════════════╝${NC}"
    echo ""
}

# Print section header
print_section() {
    echo ""
    echo -e "${BOLD}${MAGENTA}═══════════════════════════════════════════════════════════════════════${NC}"
    echo -e "${BOLD}${MAGENTA}  $1${NC}"
    echo -e "${BOLD}${MAGENTA}═══════════════════════════════════════════════════════════════════════${NC}"
}

# Add finding to appropriate array
add_finding() {
    local severity="$1"
    local category="$2"
    local finding="$3"
    local remediation="$4"
    
    local finding_entry="[${category}] ${finding}"
    if [[ -n "$remediation" ]]; then
        finding_entry="${finding_entry} | Remediation: ${remediation}"
    fi
    
    case "$severity" in
        CRITICAL)
            CRITICAL_FINDINGS+=("$finding_entry")
            ;;
        HIGH)
            HIGH_FINDINGS+=("$finding_entry")
            ;;
        MEDIUM)
            MEDIUM_FINDINGS+=("$finding_entry")
            ;;
        LOW)
            LOW_FINDINGS+=("$finding_entry")
            ;;
        INFO)
            INFO_FINDINGS+=("$finding_entry")
            ;;
    esac
    ((TOTAL_CHECKS++))
}

# Log message
log_message() {
    local message="$1"
    local timestamp=$(date '+%Y-%m-%d %H:%M:%S')
    echo "[${timestamp}] ${message}" >> "${LOG_DIR}/audit.log"
}

# Check if command exists
command_exists() {
    command -v "$1" >/dev/null 2>&1
}

# Verbose output function
verbose_log() {
    if [[ "$VERBOSE_MODE" == "true" ]]; then
        echo -e "${CYAN}[VERBOSE]${NC} $1"
    fi
}

# Enhanced progress bar with statistics
show_progress() {
    local current=$1
    local total=$2
    local module_name="$3"
    
    # Record module time if completing a module
    if [[ $MODULE_START_TIME -gt 0 ]]; then
        local module_duration=$(($(date +%s) - MODULE_START_TIME))
        MODULE_TIMES+=($module_duration)
    fi
    MODULE_START_TIME=$(date +%s)
    
    local elapsed=$(($(date +%s) - SCAN_START_TIME))
    local percent=$((current * 100 / total))
    local filled=$((percent / 2))
    local empty=$((50 - filled))
    
    # Calculate ETA
    local eta="--:--"
    if [[ $current -gt 0 ]]; then
        local avg_time=$((elapsed / current))
        local remaining=$((total - current))
        local eta_seconds=$((avg_time * remaining))
        local eta_mins=$((eta_seconds / 60))
        local eta_secs=$((eta_seconds % 60))
        eta=$(printf "%02d:%02d" $eta_mins $eta_secs)
    fi
    
    # Format elapsed time
    local elapsed_mins=$((elapsed / 60))
    local elapsed_secs=$((elapsed % 60))
    local elapsed_formatted=$(printf "%02d:%02d" $elapsed_mins $elapsed_secs)
    
    # Build progress bar
    local bar=""
    for ((i=0; i<filled; i++)); do
        bar="${bar}█"
    done
    for ((i=0; i<empty; i++)); do
        bar="${bar}░"
    done
    
    # Count findings
    local critical=${#CRITICAL_FINDINGS[@]}
    local high=${#HIGH_FINDINGS[@]}
    local medium=${#MEDIUM_FINDINGS[@]}
    local low=${#LOW_FINDINGS[@]}
    local info=${#INFO_FINDINGS[@]}
    
    # Get progress color
    local prog_color=$GREEN
    if [[ $percent -lt 25 ]]; then
        prog_color=$RED
    elif [[ $percent -lt 50 ]]; then
        prog_color=$YELLOW
    elif [[ $percent -lt 75 ]]; then
        prog_color=$CYAN
    fi
    
    # Clear line and show progress
    printf "\r\033[K"
    printf "${CYAN}│ ${prog_color}${bar}${NC} ${percent}%% "
    printf "${CYAN}⏱ ${elapsed_formatted}${NC} "
    printf "${CYAN}│ ETA: ${eta}${NC} "
    printf "${CYAN}│ ${YELLOW}%s${NC}\n" "$module_name"
    printf "${CYAN}│ Findings: ${RED}🔴${critical} ${RED}🟠${high} ${YELLOW}🟡${medium} ${BLUE}🔵${low} ${CYAN}⚪${info}${NC}   \r"
    
    if [[ $current -eq $total ]]; then
        echo ""
    fi
}

# Update progress
update_progress() {
    CURRENT_MODULE=$((CURRENT_MODULE + 1))
    show_progress $CURRENT_MODULE $TOTAL_MODULES "Scanning..."
}

# Get system information
get_system_info() {
    SYSTEM_HOSTNAME=$(hostname 2>/dev/null || echo "Unknown")
    SYSTEM_OS=$(cat /etc/os-release 2>/dev/null | grep "PRETTY_NAME" | cut -d'"' -f2)
    SYSTEM_KERNEL=$(uname -r)
    SYSTEM_ARCH=$(uname -m)
    SYSTEM_UPTIME=$(uptime -p 2>/dev/null || uptime)
    SYSTEM_LOAD=$(cat /proc/loadavg 2>/dev/null | awk '{print $1, $2, $3}')
}

###############################################################################
# SYSTEM INFORMATION MODULE
###############################################################################

scan_system_info() {
    print_section "1. SYSTEM INFORMATION"
    
    log_message "Starting system information scan"
    
    # Operating System
    echo -e "${CYAN}[*] Operating System:${NC} ${SYSTEM_OS}"
    
    # Kernel Version
    echo -e "${CYAN}[*] Kernel Version:${NC} ${SYSTEM_KERNEL}"
    
    # Architecture
    echo -e "${CYAN}[*] Architecture:${NC} ${SYSTEM_ARCH}"
    
    # Hostname
    echo -e "${CYAN}[*] Hostname:${NC} ${SYSTEM_HOSTNAME}"
    
    # Uptime
    echo -e "${CYAN}[*] System Uptime:${NC} ${SYSTEM_UPTIME}"
    
    # Load Average
    echo -e "${CYAN}[*] Load Average:${NC} ${SYSTEM_LOAD}"
    
    # Check for available updates
    check_updates
    
    # Running services
    scan_running_services
    
    log_message "System information scan completed"
}

check_updates() {
    echo ""
    echo -e "${YELLOW}  [*] Checking for security updates...${NC}"
    
    if command_exists apt-get; then
        security_updates=$(apt-get -s upgrade 2>/dev/null | grep -i security | wc -l)
        if [[ $security_updates -gt 0 ]]; then
            add_finding "MEDIUM" "System" "Available security updates: ${security_updates}" "Run: apt-get update && apt-get upgrade"
            echo -e "    ${YELLOW}[!]${NC} ${security_updates} security updates available"
        else
            echo -e "    ${GREEN}[✓]${NC} System is up to date"
            ((PASSED_CHECKS++))
        fi
    elif command_exists yum; then
        security_updates=$(yum check-update --security 2>/dev/null | grep -i "security" | wc -l)
        if [[ $security_updates -gt 0 ]]; then
            add_finding "MEDIUM" "System" "Available security updates: ${security_updates}" "Run: yum update --security"
            echo -e "    ${YELLOW}[!]${NC} ${security_updates} security updates available"
        else
            echo -e "    ${GREEN}[✓]${NC} System is up to date"
            ((PASSED_CHECKS++))
        fi
    fi
}

scan_running_services() {
    echo ""
    echo -e "${YELLOW}  [*] Analyzing running services...${NC}"
    
    # Count running services
    if command_exists systemctl; then
        running_services=$(systemctl list-units --type=service --state=running 2>/dev/null | grep "\.service" | wc -l)
        echo -e "    ${CYAN}[i]${NC} Running services: ${running_services}"
        
        # Check for inactive but enabled services
        inactive_enabled=$(systemctl list-units --type=service --state=inactive --all 2>/dev/null | grep "\.service" | wc -l)
        if [[ $inactive_enabled -gt 0 ]]; then
            add_finding "LOW" "Services" "Inactive but enabled services: ${inactive_enabled}" "Disable unused services to reduce attack surface"
            echo -e "    ${YELLOW}[!]${NC} Inactive but enabled services: ${inactive_enabled}"
        fi
    fi
}

###############################################################################
# USER & AUTHENTICATION SECURITY MODULE
###############################################################################

scan_user_auth() {
    print_section "2. USER & AUTHENTICATION SECURITY"
    
    log_message "Starting user and authentication security scan"
    
    scan_user_accounts
    scan_password_policy
    scan_sudoers
    scan_ssh_config
    scan_pam_config
    scan_last_logins
    scan_ssh_keys
    scan_account_expiration
    
    log_message "User and authentication security scan completed"
}

scan_user_accounts() {
    echo ""
    echo -e "${YELLOW}  [*] Analyzing user accounts...${NC}"
    
    # Check for accounts with empty passwords
    empty_passwd=$(awk -F: '($2 == "") {print $1}' /etc/passwd 2>/dev/null)
    if [[ -n "$empty_passwd" ]]; then
        add_finding "CRITICAL" "Users" "Accounts with empty passwords: ${empty_passwd}" "Set passwords immediately or lock accounts"
        echo -e "    ${RED}[!]${NC} CRITICAL: Accounts with empty passwords found!"
    else
        echo -e "    ${GREEN}[✓]${NC} No accounts with empty passwords"
        ((PASSED_CHECKS++))
    fi
    
    # Check for UID 0 accounts (root-equivalent)
    root_accounts=$(awk -F: '($3 == 0) {print $1}' /etc/passwd 2>/dev/null)
    root_count=$(echo "$root_accounts" | wc -l)
    if [[ $root_count -gt 1 ]]; then
        add_finding "HIGH" "Users" "Multiple UID 0 accounts found: $(echo $root_accounts | tr '\n' ', ')" "Review and remove unnecessary root-equivalent accounts"
        echo -e "    ${RED}[!]${NC} Multiple UID 0 accounts: $(echo $root_accounts | tr '\n' ' ')"
    else
        echo -e "    ${GREEN}[✓]${NC} Single root account (secure)"
        ((PASSED_CHECKS++))
    fi
    
    # Check for accounts with UID < 1000 (system accounts)
    system_accounts=$(awk -F: '($3 < 1000 && $3 != 0) {print $1, $3}' /etc/passwd 2>/dev/null)
    system_count=$(echo "$system_accounts" | wc -l)
    if [[ $system_count -gt 0 ]]; then
        echo -e "    ${CYAN}[i]${NC} System accounts (< UID 1000): ${system_count}"
    fi
    
    # Check for accounts with login shell
    no_shell_users=$(awk -F: '($7 == "/sbin/nologin" || $7 == "/bin/false") {print $1}' /etc/passwd 2>/dev/null)
    no_shell_count=$(echo "$no_shell_users" | wc -l)
    echo -e "    ${CYAN}[i]${NC} Users with no login shell: ${no_shell_count}"
}

scan_password_policy() {
    echo ""
    echo -e "${YELLOW}  [*] Checking password policy...${NC}"
    
    # Check password aging
    if [[ -f /etc/login.defs ]]; then
        max_days=$(grep "^MAX_DAYS" /etc/login.defs 2>/dev/null | awk '{print $2}')
        min_days=$(grep "^MIN_DAYS" /etc/login.defs 2>/dev/null | awk '{print $2}')
        
        if [[ -z "$max_days" || "$max_days" -gt 90 ]]; then
            add_finding "MEDIUM" "Password Policy" "Maximum password age: ${max_days:-unset} (recommended: 90)" "Set MAX_DAYS to 90 in /etc/login.defs"
            echo -e "    ${YELLOW}[!]${NC} Maximum password age: ${max_days:-unset} days (should be ≤90)"
        else
            echo -e "    ${GREEN}[✓]${NC} Maximum password age: ${max_days} days"
            ((PASSED_CHECKS++))
        fi
        
        if [[ -z "$min_days" || "$min_days" -lt 1 ]]; then
            add_finding "LOW" "Password Policy" "Minimum password age: ${min_days:-unset} (recommended: 1)" "Set MIN_DAYS to 1 in /etc/login.defs"
            echo -e "    ${YELLOW}[!]${NC} Minimum password age: ${min_days:-unset} days (should be ≥1)"
        else
            echo -e "    ${GREEN}[✓]${NC} Minimum password age: ${min_days} days"
            ((PASSED_CHECKS++))
        fi
        
        # Check PASS_MIN_LEN - password minimum length
        pass_min_len=$(grep "^PASS_MIN_LEN" /etc/login.defs 2>/dev/null | awk '{print $2}')
        if [[ -z "$pass_min_len" || "$pass_min_len" -lt 12 ]]; then
            add_finding "MEDIUM" "Password Policy" "Minimum password length: ${pass_min_len:-unset} (recommended: 12)" "Set PASS_MIN_LEN 12 in /etc/login.defs"
            echo -e "    ${YELLOW}[!]${NC} Minimum password length: ${pass_min_len:-unset} (should be ≥12)"
        else
            echo -e "    ${GREEN}[✓]${NC} Minimum password length: ${pass_min_len}"
            ((PASSED_CHECKS++))
        fi
        
        # Check PASS_WARN_AGE - password warning age
        pass_warn_age=$(grep "^PASS_WARN_AGE" /etc/login.defs 2>/dev/null | awk '{print $2}')
        if [[ -z "$pass_warn_age" || "$pass_warn_age" -lt 7 ]]; then
            add_finding "LOW" "Password Policy" "Password warning age: ${pass_warn_age:-unset} (recommended: 7)" "Set PASS_WARN_AGE 7 in /etc/login.defs"
            echo -e "    ${YELLOW}[!]${NC} Password warning age: ${pass_warn_age:-unset} days (should be ≥7)"
        else
            echo -e "    ${GREEN}[✓]${NC} Password warning age: ${pass_warn_age} days"
            ((PASSED_CHECKS++))
        fi
    fi
    
    # Check password hashing algorithm
    if [[ -f /etc/login.defs ]]; then
        encrypt_method=$(grep "^ENCRYPT_METHOD" /etc/login.defs 2>/dev/null | awk '{print $2}')
        if [[ "$encrypt_method" != "sha512" ]]; then
            add_finding "HIGH" "Password Policy" "Password encryption: ${encrypt_method:-DES} (recommended: SHA512)" "Set ENCRYPT_METHOD sha512 in /etc/login.defs"
            echo -e "    ${RED}[!]${NC} Password encryption: ${encrypt_method:-DES} (should be SHA512)"
        else
            echo -e "    ${GREEN}[✓]${NC} Password encryption: SHA512"
            ((PASSED_CHECKS++))
        fi
    fi
    
    # Check shadow password configuration
    if [[ -f /etc/shadow ]]; then
        shadow_perms=$(stat -c "%a" /etc/shadow 2>/dev/null)
        if [[ "$shadow_perms" != "640" && "$shadow_perms" != "400" ]]; then
            add_finding "HIGH" "File Permissions" "/etc/shadow permissions: ${shadow_perms} (recommended: 640 or 400)" "Run: chmod 640 /etc/shadow"
            echo -e "    ${RED}[!]${NC} /etc/shadow has insecure permissions: ${shadow_perms}"
        else
            echo -e "    ${GREEN}[✓]${NC} /etc/shadow permissions: ${shadow_perms}"
            ((PASSED_CHECKS++))
        fi
    fi
}

scan_sudoers() {
    echo ""
    echo -e "${YELLOW}  [*] Analyzing sudoers configuration...${NC}"
    
    # Check sudoers file permissions
    if [[ -f /etc/sudoers ]]; then
        sudoers_perms=$(stat -c "%a" /etc/sudoers 2>/dev/null)
        if [[ "$sudoers_perms" != "440" ]]; then
            add_finding "HIGH" "Sudoers" "/etc/sudoers permissions: ${sudoers_perms} (recommended: 440)" "Run: chmod 440 /etc/sudoers"
            echo -e "    ${RED}[!]${NC} /etc/sudoers has insecure permissions: ${sudoers_perms}"
        else
            echo -e "    ${GREEN}[✓]${NC} /etc/sudoers permissions: ${sudoers_perms}"
            ((PASSED_CHECKS++))
        fi
    fi
    
    # Check for NOPASSWD in sudoers
    nopasswd_users=$(grep -r "NOPASSWD" /etc/sudoers /etc/sudoers.d/ 2>/dev/null | grep -v "^#" | grep -v "^$")
    if [[ -n "$nopasswd_users" ]]; then
        add_finding "HIGH" "Sudoers" "NOPASSWD configured for some users (passwordless sudo)" "Remove NOPASSWD directives unless absolutely necessary"
        echo -e "    ${RED}[!]${NC} NOPASSWD sudo access found:"
        echo "$nopasswd_users" | head -5 | while read line; do
            echo "      - $line"
        done
    else
        echo -e "    ${GREEN}[✓]${NC} No NOPASSWD sudo configurations"
        ((PASSED_CHECKS++))
    fi
    
    # Check for ALL=(ALL) in sudoers
    all_privs=$(grep -r "ALL=(ALL:ALL) ALL" /etc/sudoers /etc/sudoers.d/ 2>/dev/null | grep -v "^#" | grep -v "^$")
    if [[ -n "$all_privs" ]]; then
        add_finding "MEDIUM" "Sudoers" "Full sudo privileges configured without restrictions" "Review and limit sudo access"
        echo -e "    ${YELLOW}[!]${NC} Full sudo privileges found"
    fi
}

scan_ssh_config() {
    echo ""
    echo -e "${YELLOW}  [*] Checking SSH configuration...${NC}"
    
    if [[ -f /etc/ssh/sshd_config ]]; then
        # Check root login
        root_login=$(grep "^PermitRootLogin" /etc/ssh/sshd_config 2>/dev/null | awk '{print $2}')
        if [[ "$root_login" == "yes" ]]; then
            add_finding "HIGH" "SSH" "Root login enabled (recommended: prohibit-password or no)" "Set PermitRootLogin prohibit-password in /etc/ssh/sshd_config"
            echo -e "    ${RED}[!]${NC} Root login enabled"
        else
            echo -e "    ${GREEN}[✓]${NC} Root login disabled or restricted"
            ((PASSED_CHECKS++))
        fi
        
        # Check password authentication
        pass_auth=$(grep "^PasswordAuthentication" /etc/ssh/sshd_config 2>/dev/null | awk '{print $2}')
        if [[ "$pass_auth" == "yes" ]]; then
            add_finding "MEDIUM" "SSH" "Password authentication enabled (recommended: no)" "Set PasswordAuthentication no for key-based auth"
            echo -e "    ${YELLOW}[!]${NC} Password authentication enabled"
        else
            echo -e "    ${GREEN}[✓]${NC} Password authentication disabled"
            ((PASSED_CHECKS++))
        fi
        
        # Check protocol version
        protocol_ver=$(grep "^Protocol" /etc/ssh/sshd_config 2>/dev/null | awk '{print $2}')
        if [[ "$protocol_ver" == "1" ]]; then
            add_finding "CRITICAL" "SSH" "SSH Protocol 1 enabled (insecure)" "Set Protocol 2 in /etc/ssh/sshd_config"
            echo -e "    ${RED}[!]${NC} SSH Protocol 1 is enabled (CRITICAL)"
        else
            echo -e "    ${GREEN}[✓]${NC} SSH Protocol 2 (secure)"
            ((PASSED_CHECKS++))
        fi
        
        # Check empty passwords
        empty_pass=$(grep "^PermitEmptyPasswords" /etc/ssh/sshd_config 2>/dev/null | awk '{print $2}')
        if [[ "$empty_pass" == "yes" ]]; then
            add_finding "CRITICAL" "SSH" "Empty passwords permitted" "Set PermitEmptyPasswords no"
            echo -e "    ${RED}[!]${NC} Empty passwords permitted"
        else
            echo -e "    ${GREEN}[✓]${NC} Empty passwords not permitted"
            ((PASSED_CHECKS++))
        fi
        
        # Check X11Forwarding
        x11_forward=$(grep "^X11Forwarding" /etc/ssh/sshd_config 2>/dev/null | awk '{print $2}')
        if [[ "$x11_forward" == "yes" ]]; then
            add_finding "LOW" "SSH" "X11 Forwarding enabled" "Disable X11Forwarding if not needed"
            echo -e "    ${CYAN}[i]${NC} X11 Forwarding enabled"
        fi
        
        # Check SSH permissions
        sshd_perms=$(stat -c "%a" /usr/sbin/sshd 2>/dev/null)
        if [[ "$sshd_perms" != "755" && "$sshd_perms" != "555" ]]; then
            add_finding "MEDIUM" "SSH" "/usr/sbin/sshd permissions: ${sshd_perms}" "Run: chmod 755 /usr/sbin/sshd"
        fi
        
        # Extended SSH Hardening Checks
        # ClientAliveInterval - Check for idle timeout
        client_alive=$(grep "^ClientAliveInterval" /etc/ssh/sshd_config 2>/dev/null | awk '{print $2}')
        if [[ -z "$client_alive" ]]; then
            add_finding "MEDIUM" "SSH" "ClientAliveInterval not set (recommended: 300)" "Set ClientAliveInterval 300 in /etc/ssh/sshd_config"
            echo -e "    ${YELLOW}[!]${NC} ClientAliveInterval not configured"
        elif [[ "$client_alive" -gt 300 || "$client_alive" -eq 0 ]]; then
            add_finding "MEDIUM" "SSH" "ClientAliveInterval: ${client_alive}s (recommended: 300)" "Set ClientAliveInterval 300"
            echo -e "    ${YELLOW}[!]${NC} ClientAliveInterval: ${client_alive}s (should be 300)"
        else
            echo -e "    ${GREEN}[✓]${NC} ClientAliveInterval: ${client_alive}s"
            ((PASSED_CHECKS++))
        fi
        
        # ClientAliveCountMax - Check keepalive count
        client_alive_max=$(grep "^ClientAliveCountMax" /etc/ssh/sshd_config 2>/dev/null | awk '{print $2}')
        if [[ -z "$client_alive_max" ]]; then
            add_finding "LOW" "SSH" "ClientAliveCountMax not set (recommended: 3)" "Set ClientAliveCountMax 3"
            echo -e "    ${CYAN}[i]${NC} ClientAliveCountMax not configured"
        elif [[ "$client_alive_max" -gt 3 ]]; then
            add_finding "MEDIUM" "SSH" "ClientAliveCountMax: ${client_alive_max} (recommended: 3)" "Set ClientAliveCountMax 3"
            echo -e "    ${YELLOW}[!]${NC} ClientAliveCountMax: ${client_alive_max} (should be ≤3)"
        else
            echo -e "    ${GREEN}[✓]${NC} ClientAliveCountMax: ${client_alive_max}"
            ((PASSED_CHECKS++))
        fi
        
        # MaxAuthTries - Check authentication attempts
        max_auth=$(grep "^MaxAuthTries" /etc/ssh/sshd_config 2>/dev/null | awk '{print $2}')
        if [[ -z "$max_auth" ]]; then
            add_finding "MEDIUM" "SSH" "MaxAuthTries not set (recommended: 3)" "Set MaxAuthTries 3"
            echo -e "    ${YELLOW}[!]${NC} MaxAuthTries not configured"
        elif [[ "$max_auth" -gt 3 ]]; then
            add_finding "MEDIUM" "SSH" "MaxAuthTries: ${max_auth} (recommended: 3)" "Set MaxAuthTries 3"
            echo -e "    ${YELLOW}[!]${NC} MaxAuthTries: ${max_auth} (should be ≤3)"
        else
            echo -e "    ${GREEN}[✓]${NC} MaxAuthTries: ${max_auth}"
            ((PASSED_CHECKS++))
        fi
        
        # AllowTcpForwarding - Check TCP forwarding
        tcp_forward=$(grep "^AllowTcpForwarding" /etc/ssh/sshd_config 2>/dev/null | awk '{print $2}')
        if [[ "$tcp_forward" == "yes" ]]; then
            add_finding "LOW" "SSH" "TCP forwarding enabled (recommended: no)" "Set AllowTcpForwarding no"
            echo -e "    ${CYAN}[i]${NC} TCP forwarding enabled"
        else
            echo -e "    ${GREEN}[✓]${NC} TCP forwarding disabled or not set"
            ((PASSED_CHECKS++))
        fi
        
        # PrintMotd - Check MOTD printing
        print_motd=$(grep "^PrintMotd" /etc/ssh/sshd_config 2>/dev/null | awk '{print $2}')
        if [[ "$print_motd" == "yes" ]]; then
            add_finding "LOW" "SSH" "PrintMotd enabled (recommended: no)" "Set PrintMotd no"
            echo -e "    ${CYAN}[i]${NC} PrintMotd enabled"
        else
            echo -e "    ${GREEN}[✓]${NC} PrintMotd disabled"
            ((PASSED_CHECKS++))
        fi
        
        # IgnoreRhosts - Check Rhosts authentication
        ignore_rhosts=$(grep "^IgnoreRhosts" /etc/ssh/sshd_config 2>/dev/null | awk '{print $2}')
        if [[ "$ignore_rhosts" != "yes" ]]; then
            add_finding "MEDIUM" "SSH" "IgnoreRhosts not enabled (recommended: yes)" "Set IgnoreRhosts yes"
            echo -e "    ${YELLOW}[!]${NC} IgnoreRhosts not enabled"
        else
            echo -e "    ${GREEN}[✓]${NC} IgnoreRhosts enabled"
            ((PASSED_CHECKS++))
        fi
        
        # Banner - Check login banner
        banner=$(grep "^Banner" /etc/ssh/sshd_config 2>/dev/null | awk '{print $2}')
        if [[ -z "$banner" ]]; then
            add_finding "LOW" "SSH" "Login banner not configured (recommended: /etc/issue.net)" "Set Banner /etc/issue.net"
            echo -e "    ${CYAN}[i]${NC} Login banner not set"
        else
            echo -e "    ${GREEN}[✓]${NC} Login banner: $banner"
            ((PASSED_CHECKS++))
        fi
        
        # PermitUserEnvironment - Check user environment
        permit_env=$(grep "^PermitUserEnvironment" /etc/ssh/sshd_config 2>/dev/null | awk '{print $2}')
        if [[ "$permit_env" == "yes" ]]; then
            add_finding "MEDIUM" "SSH" "User environment allowed (recommended: no)" "Set PermitUserEnvironment no"
            echo -e "    ${YELLOW}[!]${NC} User environment allowed"
        else
            echo -e "    ${GREEN}[✓]${NC} User environment not allowed"
            ((PASSED_CHECKS++))
        fi
        
        # UsePAM - Check PAM usage
        use_pam=$(grep "^UsePAM" /etc/ssh/sshd_config 2>/dev/null | awk '{print $2}')
        if [[ "$use_pam" == "no" ]]; then
            add_finding "HIGH" "SSH" "PAM disabled (recommended: yes)" "Set UsePAM yes"
            echo -e "    ${RED}[!]${NC} PAM is disabled"
        else
            echo -e "    ${GREEN}[✓]${NC} PAM enabled"
            ((PASSED_CHECKS++))
        fi
    else
        echo -e "    ${YELLOW}[!]${NC} SSH configuration not found"
    fi
}

scan_pam_config() {
    echo ""
    echo -e "${YELLOW}  [*] Analyzing PAM configuration...${NC}"
    
    # Check common PAM configuration files
    pam_files=("/etc/pam.d/common-auth" "/etc/pam.d/system-auth" "/etc/pam.d/password-auth")
    
    for pam_file in "${pam_files[@]}"; do
        if [[ -f "$pam_file" ]]; then
            # Check for pam_unix (local authentication)
            if grep -q "pam_unix.so" "$pam_file" 2>/dev/null; then
                echo -e "    ${GREEN}[✓]${NC} PAM: pam_unix configured in $(basename $pam_file)"
            fi
            
            # Check for pam_faillock (account locking)
            if grep -q "pam_faillock.so" "$pam_file" 2>/dev/null; then
                echo -e "    ${GREEN}[✓]${NC} Account lockout enabled in $(basename $pam_file)"
                ((PASSED_CHECKS++))
            else
                add_finding "MEDIUM" "PAM" "Account lockout not configured in $(basename $pam_file)" "Configure pam_faillock for account locking"
                echo -e "    ${YELLOW}[!]${NC} Account lockout not configured in $(basename $pam_file)"
            fi
            
            # Check for pam_cracklib (password complexity)
            if grep -q "pam_cracklib.so\|pam_pwquality.so" "$pam_file" 2>/dev/null; then
                echo -e "    ${GREEN}[✓]${NC} Password complexity check enabled in $(basename $pam_file)"
                ((PASSED_CHECKS++))
            else
                add_finding "MEDIUM" "PAM" "Password complexity not enforced in $(basename $pam_file)" "Add pam_pwquality.so to enforce password complexity"
                echo -e "    ${YELLOW}[!]${NC} Password complexity not configured in $(basename $pam_file)"
            fi
            
            # Check for pam_passwdqc (password quality)
            if grep -q "pam_passwdqc.so" "$pam_file" 2>/dev/null; then
                echo -e "    ${GREEN}[✓]${NC} pam_passwdqc configured in $(basename $pam_file)"
                ((PASSED_CHECKS++))
            else
                add_finding "LOW" "PAM" "pam_passwdqc not configured in $(basename $pam_file)" "Consider adding pam_passwdqc for password quality enforcement"
                echo -e "    ${CYAN}[i]${NC} pam_passwdqc not configured"
            fi
            
            # Check for pam_securetty
            if grep -q "pam_securetty.so" "$pam_file" 2>/dev/null; then
                echo -e "    ${GREEN}[✓]${NC} pam_securetty configured in $(basename $pam_file)"
                ((PASSED_CHECKS++))
            else
                add_finding "LOW" "PAM" "pam_securetty not configured" "Configure /etc/securetty and add pam_securetty for root login restrictions"
                echo -e "    ${CYAN}[i]${NC} pam_securetty not configured"
            fi
            
            # Check for pam_time
            if grep -q "pam_time.so" "$pam_file" 2>/dev/null; then
                echo -e "    ${GREEN}[✓]${NC} pam_time configured in $(basename $pam_file)"
                ((PASSED_CHECKS++))
            else
                add_finding "LOW" "PAM" "pam_time not configured in $(basename $pam_file)" "Consider adding pam_time.so for time-based restrictions"
                echo -e "    ${CYAN}[i]${NC} pam_time not configured"
            fi
            
            # Check for pam_limits
            if grep -q "pam_limits.so" "$pam_file" 2>/dev/null; then
                echo -e "    ${GREEN}[✓]${NC} pam_limits configured in $(basename $pam_file)"
                ((PASSED_CHECKS++))
            else
                add_finding "LOW" "PAM" "pam_limits not configured in $(basename $pam_file)" "Configure /etc/security/limits.conf and add pam_limits.so"
                echo -e "    ${CYAN}[i]${NC} pam_limits not configured"
            fi
        fi
    done
}

scan_last_logins() {
    echo ""
    echo -e "${YELLOW}  [*] Analyzing recent login activity...${NC}"
    
    # Check last logins
    if command_exists last; then
        recent_logins=$(last -n 20 2>/dev/null | head -10)
        echo -e "    ${CYAN}[i]${NC} Recent login sessions:"
        echo "$recent_logins" | while read line; do
            echo "      $line"
        done
        
        # Check for suspicious IPs
        suspicious_ips=$(last 2>/dev/null | awk '{print $3}' | grep -E "^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$" | sort | uniq -c | sort -rn | head -5)
        if [[ -n "$suspicious_ips" ]]; then
            echo -e "    ${CYAN}[i]${NC} Top connecting IPs:"
            echo "$suspicious_ips" | while read count ip; do
                echo "      $ip: $count connections"
            done
        fi
    fi
    
    # Check failed login attempts
    if command_exists lastb; then
        failed_logins=$(lastb 2>/dev/null | wc -l)
        if [[ $failed_logins -gt 10 ]]; then
            add_finding "MEDIUM" "Authentication" "Failed login attempts: ${failed_logins}" "Review and implement account lockout policies"
            echo -e "    ${YELLOW}[!]${NC} Failed login attempts: ${failed_logins}"
        else
            echo -e "    ${GREEN}[✓]${NC} Failed login attempts: ${failed_logins} (normal)"
            ((PASSED_CHECKS++))
        fi
    fi
}

scan_ssh_keys() {
    echo ""
    echo -e "${YELLOW}  [*] Checking SSH key directory permissions...${NC}"
    
    # Check for SSH directories in user homes
    while IFS=: read -r user home shell; do
        if [[ -d "$home/.ssh" ]]; then
            # Check .ssh directory permissions
            ssh_dir_perms=$(stat -c "%a" "$home/.ssh" 2>/dev/null)
            if [[ "$ssh_dir_perms" != "700" ]]; then
                add_finding "HIGH" "SSH" "$home/.ssh has permissions: ${ssh_dir_perms} (recommended: 700)" "Run: chmod 700 $home/.ssh"
                echo -e "    ${RED}[!]${NC} $home/.ssh permissions: ${ssh_dir_perms}"
            else
                echo -e "    ${GREEN}[✓]${NC} $home/.ssh permissions: ${ssh_dir_perms}"
                ((PASSED_CHECKS++))
            fi
            
            # Check authorized_keys
            if [[ -f "$home/.ssh/authorized_keys" ]]; then
                auth_keys_perms=$(stat -c "%a" "$home/.ssh/authorized_keys" 2>/dev/null)
                if [[ "$auth_keys_perms" != "600" ]]; then
                    add_finding "HIGH" "SSH" "$home/.ssh/authorized_keys has permissions: ${auth_keys_perms} (recommended: 600)" "Run: chmod 600 $home/.ssh/authorized_keys"
                    echo -e "    ${RED}[!]${NC} authorized_keys permissions: ${auth_keys_perms}"
                else
                    echo -e "    ${GREEN}[✓]${NC} authorized_keys permissions: ${auth_keys_perms}"
                    ((PASSED_CHECKS++))
                fi
            fi
        fi
        
        # Check for private keys
        if [[ -f "$home/.ssh/id_rsa" ]]; then
            id_rsa_perms=$(stat -c "%a" "$home/.ssh/id_rsa" 2>/dev/null)
            if [[ "$id_rsa_perms" != "600" ]]; then
                add_finding "HIGH" "SSH" "$home/.ssh/id_rsa has permissions: ${id_rsa_perms} (recommended: 600)" "Run: chmod 600 $home/.ssh/id_rsa"
                echo -e "    ${RED}[!]${NC} id_rsa permissions: ${id_rsa_perms}"
            else
                echo -e "    ${GREEN}[✓]${NC} id_rsa permissions: ${id_rsa_perms}"
                ((PASSED_CHECKS++))
            fi
        fi
        
        # Check known_hosts
        if [[ -f "$home/.ssh/known_hosts" ]]; then
            known_hosts_perms=$(stat -c "%a" "$home/.ssh/known_hosts" 2>/dev/null)
            if [[ "$known_hosts_perms" != "644" ]]; then
                add_finding "LOW" "SSH" "$home/.ssh/known_hosts has permissions: ${known_hosts_perms}" "Run: chmod 644 $home/.ssh/known_hosts"
                echo -e "    ${YELLOW}[!]${NC} known_hosts permissions: ${known_hosts_perms}"
            fi
        fi
    done < /etc/passwd
}

scan_account_expiration() {
    echo ""
    echo -e "${YELLOW}  [*] Checking account expiration and inactivity...${NC}"
    
    # Check for expired accounts
    expired_count=0
    while IFS=: read -r user pass uid gid gecos home shell; do
        if [[ -n "$shell" && "$shell" != "/sbin/nologin" && "$shell" != "/bin/false" ]]; then
            # Check if account is expired
            expire_date=$(passwd -S "$user" 2>/dev/null | awk '{print $8}')
            if [[ -n "$expire_date" && "$expire_date" != "NP" && "$expire_date" != "PS" ]]; then
                expire_epoch=$(date -d "$expire_date" +%s 2>/dev/null)
                current_epoch=$(date +%s)
                if [[ -n "$expire_epoch" && "$expire_epoch" -lt "$current_epoch" ]]; then
                    add_finding "HIGH" "Users" "Account $user has expired" "Lock or remove expired account: usermod -L $user"
                    echo -e "    ${RED}[!]${NC} Expired account: $user"
                    ((expired_count++))
                fi
            fi
        fi
    done < /etc/passwd
    
    if [[ $expired_count -eq 0 ]]; then
        echo -e "    ${GREEN}[✓]${NC} No expired accounts found"
        ((PASSED_CHECKS++))
    fi
    
    # Check for accounts with passwords not changed in > 90 days
    old_passwords=0
    while IFS=: read -r user pass uid gid gecos home shell; do
        if [[ -n "$shell" && "$shell" != "/sbin/nologin" && "$shell" != "/bin/false" ]]; then
            last_change=$(passwd -S "$user" 2>/dev/null | awk '{print $3}')
            if [[ -n "$last_change" && "$last_change" != "NP" ]]; then
                # Convert date to epoch
                last_epoch=$(date -d "$last_change" +%s 2>/dev/null)
                current_epoch=$(date +%s)
                if [[ -n "$last_epoch" ]]; then
                    days_since=$(( (current_epoch - last_epoch) / 86400 ))
                    if [[ $days_since -gt 90 ]]; then
                        add_finding "MEDIUM" "Users" "Password for $user not changed in ${days_since} days" "Force password change: passwd -e $user"
                        echo -e "    ${YELLOW}[!]${NC} Old password: $user (${days_since} days)"
                        ((old_passwords++))
                    fi
                fi
            fi
        fi
    done < /etc/passwd
    
    if [[ $old_passwords -eq 0 ]]; then
        echo -e "    ${GREEN}[✓]${NC} No accounts with old passwords"
    fi
}

###############################################################################
# NETWORK SECURITY MODULE
###############################################################################

scan_network_security() {
    print_section "3. NETWORK SECURITY ANALYSIS"
    
    log_message "Starting network security scan"
    
    scan_open_ports
    scan_firewall
    scan_network_interfaces
    scan_listening_services
    scan_deprecated_services
    scan_dns_config
    scan_r_commands
    scan_nfs_security
    
    log_message "Network security scan completed"
}

scan_open_ports() {
    echo ""
    echo -e "${YELLOW}  [*] Scanning open ports...${NC}"
    
    # Get listening ports using multiple methods
    if command_exists ss; then
        listening_ports=$(ss -tuln 2>/dev/null | grep LISTEN | awk '{print $5}' | awk -F: '{print $NF}' | sort -n | uniq)
    elif command_exists netstat; then
        listening_ports=$(netstat -tuln 2>/dev/null | grep LISTEN | awk '{print $4}' | awk -F: '{print $NF}' | sort -n | uniq)
    fi
    
    port_count=$(echo "$listening_ports" | wc -l)
    echo -e "    ${CYAN}[i]${NC} Listening ports: ${port_count}"
    
    # Check for dangerous ports
    dangerous_ports=("21" "23" "512" "513" "514" "515" "1080" "3128" "3306" "5432" "6379" "9200" "27017")
    for port in $listening_ports; do
        case $port in
            21)
                add_finding "HIGH" "Network" "FTP port (21) is open" "Disable FTP, use SFTP instead"
                echo -e "    ${RED}[!]${NC} FTP (21) - INSECURE"
                ;;
            23)
                add_finding "CRITICAL" "Network" "Telnet port (23) is open" "Disable Telnet immediately, use SSH"
                echo -e "    ${RED}[!]${NC} Telnet (23) - CRITICAL"
                ;;
            3306)
                add_finding "MEDIUM" "Network" "MySQL port (3306) is open" "Bind to localhost or enable firewall"
                echo -e "    ${YELLOW}[!]${NC} MySQL (3306)"
                ;;
            5432)
                add_finding "MEDIUM" "Network" "PostgreSQL port (5432) is open" "Bind to localhost or enable firewall"
                echo -e "    ${YELLOW}[!]${NC} PostgreSQL (5432)"
                ;;
            6379)
                add_finding "MEDIUM" "Network" "Redis port (6379) is open" "Bind to localhost or enable authentication"
                echo -e "    ${YELLOW}[!]${NC} Redis (6379)"
                ;;
            *)
                echo -e "    ${GREEN}[✓]${NC} Port $port"
                ;;
        esac
    done
    
    # Check for listening on all interfaces (0.0.0.0)
    all_interface=$(ss -tuln 2>/dev/null | grep "0.0.0.0:" | wc -l)
    if [[ $all_interface -gt 0 ]]; then
        add_finding "MEDIUM" "Network" "${all_interface} services listening on all interfaces" "Bind to localhost where possible"
        echo -e "    ${YELLOW}[!]${NC} ${all_interface} services listening on all interfaces"
    fi
}

scan_firewall() {
    echo ""
    echo -e "${YELLOW}  [*] Checking firewall configuration...${NC}"
    
    # Check iptables
    if command_exists iptables; then
        iptables_rules=$(iptables -L -n 2>/dev/null | grep -c "^Chain")
        if [[ $iptables_rules -gt 0 ]]; then
            echo -e "    ${GREEN}[✓]${NC} iptables configured (${iptables_rules} chains)"
            ((PASSED_CHECKS++))
            
            # Check for default DROP policy
            input_policy=$(iptables -L INPUT 2>/dev/null | head -3 | grep "Policy" | awk '{print $3}')
            if [[ "$input_policy" == "DROP" ]]; then
                echo -e "    ${GREEN}[✓]${NC} Default INPUT policy: DROP"
                ((PASSED_CHECKS++))
            else
                add_finding "MEDIUM" "Firewall" "Default INPUT policy: ${input_policy:-ACCEPT}" "Set default INPUT policy to DROP"
                echo -e "    ${YELLOW}[!]${NC} Default INPUT policy: ${input_policy:-ACCEPT}"
            fi
        else
            add_finding "CRITICAL" "Firewall" "No iptables rules configured" "Configure firewall rules immediately"
            echo -e "    ${RED}[!]${NC} No iptables rules configured"
        fi
    fi
    
    # Check UFW
    if command_exists ufw; then
        ufw_status=$(ufw status 2>/dev/null | head -1)
        if echo "$ufw_status" | grep -q "Status: active"; then
            echo -e "    ${GREEN}[✓]${NC} UFW firewall is active"
            ((PASSED_CHECKS++))
        else
            add_finding "MEDIUM" "Firewall" "UFW firewall is not active" "Enable UFW with: ufw enable"
            echo -e "    ${YELLOW}[!]${NC} UFW firewall is not active"
        fi
    fi
    
    # Check firewalld
    if command_exists firewall-cmd; then
        fw_status=$(firewall-cmd --state 2>/dev/null)
        if [[ "$fw_status" == "running" ]]; then
            echo -e "    ${GREEN}[✓]${NC} firewalld is running"
            ((PASSED_CHECKS++))
        else
            add_finding "MEDIUM" "Firewall" "firewalld is not active" "Enable firewalld"
            echo -e "    ${YELLOW}[!]${NC} firewalld is not active"
        fi
    fi
}

scan_network_interfaces() {
    echo ""
    echo -e "${YELLOW}  [*] Analyzing network interfaces...${NC}"
    
    # Get network interfaces
    interfaces=$(ip -br addr show 2>/dev/null | awk '{print $1}')
    
    for iface in $interfaces; do
        ip_addr=$(ip -br addr show "$iface" 2>/dev/null | awk '{print $2}')
        state=$(ip -br addr show "$iface" 2>/dev/null | awk '{print $3}')
        
        if [[ "$state" == "UP" ]]; then
            echo -e "    ${GREEN}[✓]${NC} $iface: $ip_addr"
            
            # Check for default routes
            if [[ "$iface" != "lo" ]]; then
                default_route=$(ip route show default 2>/dev/null | grep "$iface")
                if [[ -n "$default_route" ]]; then
                    echo -e "      ${CYAN}[i]${NC} Default route via $iface"
                fi
            fi
        else
            echo -e "    ${YELLOW}[!]${NC} $iface: $state"
        fi
    done
    
    # Check for promiscuous mode
    promisc_count=$(ip link show 2>/dev/null | grep -c "PROMISC")
    if [[ $promisc_count -gt 0 ]]; then
        add_finding "MEDIUM" "Network" "Interfaces in promiscuous mode: ${promisc_count}" "Investigate if promiscuous mode is necessary"
        echo -e "    ${YELLOW}[!]${NC} Interfaces in promiscuous mode: ${promisc_count}"
    fi
}

scan_listening_services() {
    echo ""
    echo -e "${YELLOW}  [*] Analyzing listening services...${NC}"
    
    if command_exists ss; then
        # Get services with their PIDs
        services=$(ss -tulnp 2>/dev/null | grep LISTEN | awk '{print $6, $7}' | sort | uniq)
        
        echo -e "    ${CYAN}[i]${NC} Top listening services:"
        echo "$services" | head -10 | while read line; do
            echo "      $line"
        done
        
        # Check for unknown/unusual services
        unknown_count=$(echo "$services" | grep -vE "(sshd|apache|nginx|mysql|postgres|redis|docker|containerd)" | wc -l)
        if [[ $unknown_count -gt 5 ]]; then
            add_finding "LOW" "Services" "Multiple unknown listening services detected" "Review and document all listening services"
        fi
    fi
}

scan_deprecated_services() {
    echo ""
    echo -e "${YELLOW}  [*] Checking for deprecated/insecure services...${NC}"
    
    deprecated_found=0
    
    # Check for telnet
    if systemctl is-active --quiet telnet 2>/dev/null || pgrep -f telnet >/dev/null 2>&1; then
        add_finding "CRITICAL" "Services" "Telnet service is running" "Remove telnet: apt-get remove telnetd"
        echo -e "    ${RED}[!]${NC} Telnet service is running (CRITICAL)"
        ((deprecated_found++))
    fi
    
    # Check for rsh
    if systemctl is-active --quiet rsh 2>/dev/null || pgrep -f rsh >/dev/null 2>&1; then
        add_finding "CRITICAL" "Services" "RSH service is running" "Remove rsh: apt-get remove rsh"
        echo -e "    ${RED}[!]${NC} RSH service is running (CRITICAL)"
        ((deprecated_found++))
    fi
    
    # Check for FTP
    if systemctl is-active --quiet vsftpd 2>/dev/null || pgrep -f vsftpd >/dev/null 2>&1; then
        add_finding "HIGH" "Services" "vsftpd is running" "Review FTP config or use SFTP instead"
        echo -e "    ${RED}[!]${NC} vsftpd is running"
        ((deprecated_found++))
    fi
    
    # Check for tftp
    if systemctl is-active --quiet tftp 2>/dev/null || pgrep -f tftp >/dev/null 2>&1; then
        add_finding "HIGH" "Services" "TFTP service is running" "Disable TFTP if not needed"
        echo -e "    ${RED}[!]${NC} TFTP service is running"
        ((deprecated_found++))
    fi
    
    # Check for finger
    if systemctl is-active --quiet finger 2>/dev/null || pgrep -f finger >/dev/null 2>&1; then
        add_finding "MEDIUM" "Services" "Finger daemon is running" "Remove finger: apt-get remove finger"
        echo -e "    ${YELLOW}[!]${NC} Finger daemon is running"
        ((deprecated_found++))
    fi
    
    # Check for rlogin
    if systemctl is-active --quiet rlogin 2>/dev/null || pgrep -f rlogind >/dev/null 2>&1; then
        add_finding "CRITICAL" "Services" "Rlogin daemon is running" "Remove rlogin: apt-get remove rsh"
        echo -e "    ${RED}[!]${NC} Rlogin daemon is running (CRITICAL)"
        ((deprecated_found++))
    fi
    
    if [[ $deprecated_found -eq 0 ]]; then
        echo -e "    ${GREEN}[✓]${NC} No deprecated/insecure services detected"
        ((PASSED_CHECKS++))
    fi
}

scan_dns_config() {
    echo ""
    echo -e "${YELLOW}  [*] Checking DNS configuration...${NC}"
    
    if [[ -f /etc/resolv.conf ]]; then
        # Check for nameservers
        nameservers=$(grep "^nameserver" /etc/resolv.conf 2>/dev/null | wc -l)
        if [[ $nameservers -eq 0 ]]; then
            add_finding "HIGH" "Network" "No nameservers configured in /etc/resolv.conf" "Configure DNS nameservers"
            echo -e "    ${RED}[!]${NC} No nameservers configured"
        else
            echo -e "    ${GREEN}[✓]${NC} Nameservers configured: ${nameservers}"
            ((PASSED_CHECKS++))
        fi
        
        # Check for DNS timeout options
        if grep -q "options timeout" /etc/resolv.conf 2>/dev/null; then
            echo -e "    ${GREEN}[✓]${NC} DNS timeout configured"
            ((PASSED_CHECKS++))
        else
            add_finding "LOW" "Network" "No DNS timeout configured" "Add 'options timeout:2' to /etc/resolv.conf"
            echo -e "    ${YELLOW}[!]${NC} No DNS timeout configured"
        fi
        
        # Check for DNS attempts
        if grep -q "options attempts" /etc/resolv.conf 2>/dev/null; then
            echo -e "    ${GREEN}[✓]${NC} DNS attempts configured"
            ((PASSED_CHECKS++))
        else
            add_finding "LOW" "Network" "No DNS retry attempts configured" "Add 'options attempts:2' to /etc/resolv.conf"
            echo -e "    ${YELLOW}[!]${NC} No DNS attempts configured"
        fi
    else
        add_finding "HIGH" "Network" "/etc/resolv.conf not found" "Configure DNS settings"
        echo -e "    ${RED}[!]${NC} /etc/resolv.conf not found"
    fi
}

scan_r_commands() {
    echo ""
    echo -e "${YELLOW}  [*] Checking for R-commands security...${NC}"
    
    rcmd_found=0
    
    # Check for /etc/hosts.equiv
    if [[ -f /etc/hosts.equiv ]]; then
        hosts_equiv_size=$(wc -l < /etc/hosts.equiv 2>/dev/null)
        if [[ $hosts_equiv_size -gt 0 ]]; then
            add_finding "HIGH" "Network" "/etc/hosts.equiv exists and is not empty" "Remove /etc/hosts.equiv or review contents"
            echo -e "    ${RED}[!]${NC} /etc/hosts.equiv exists and not empty"
            ((rcmd_found++))
        else
            echo -e "    ${GREEN}[✓]${NC} /etc/hosts.equiv is empty"
            ((PASSED_CHECKS++))
        fi
    else
        echo -e "    ${GREEN}[✓]${NC} /etc/hosts.equiv not found (good)"
        ((PASSED_CHECKS++))
    fi
    
    # Check for .rhosts files
    rhosts_count=$(find /home -name ".rhosts" -type f 2>/dev/null | wc -l)
    if [[ $rhosts_count -gt 0 ]]; then
        add_finding "HIGH" "Network" ".rhosts files found: ${rhosts_count}" "Remove all .rhosts files"
        echo -e "    ${RED}[!]${NC} .rhosts files found: ${rhosts_count}"
        find /home -name ".rhosts" -type f 2>/dev/null | head -5 | while read f; do
            echo "      - $f"
        done
        ((rcmd_found++))
    else
        echo -e "    ${GREEN}[✓]${NC} No .rhosts files found"
        ((PASSED_CHECKS++))
    fi
    
    # Check for rsh package
    if dpkg -l | grep -q "^ii.*rsh" 2>/dev/null || rpm -q rsh >/dev/null 2>&1; then
        add_finding "MEDIUM" "Network" "Rsh package is installed" "Remove rsh package: apt-get remove rsh"
        echo -e "    ${YELLOW}[!]${NC} Rsh package is installed"
        ((rcmd_found++))
    else
        echo -e "    ${GREEN}[✓]${NC} Rsh package not installed"
        ((PASSED_CHECKS++))
    fi
}

scan_nfs_security() {
    echo ""
    echo -e "${YELLOW}  [*] Checking NFS security...${NC}"
    
    # Check if NFS exports exist
    if [[ -f /etc/exports ]]; then
        nfs_exports=$(cat /etc/exports 2>/dev/null)
        if [[ -n "$nfs_exports" ]]; then
            # Check for insecure options
            if echo "$nfs_exports" | grep -qE "(insecure|rw.*no_root_squash)"; then
                add_finding "HIGH" "Network" "NFS exports have insecure options" "Use (rw,root_squash,secure) options in /etc/exports"
                echo -e "    ${RED}[!]${NC} NFS exports have insecure options"
            else
                echo -e "    ${GREEN}[✓]${NC} NFS exports look secure"
                ((PASSED_CHECKS++))
            fi
        else
            echo -e "    ${GREEN}[✓]${NC} No NFS exports configured"
            ((PASSED_CHECKS++))
        fi
    else
        echo -e "    ${GREEN}[✓]${NC} No NFS exports file"
        ((PASSED_CHECKS++))
    fi
    
    # Check if nfsd is running
    if pgrep -x nfsd >/dev/null 2>&1; then
        add_finding "MEDIUM" "Network" "NFS server is running" "Disable if not needed: systemctl stop nfs-server"
        echo -e "    ${YELLOW}[!]${NC} NFS server is running"
    else
        echo -e "    ${GREEN}[✓]${NC} NFS server is not running"
        ((PASSED_CHECKS++))
    fi
}

###############################################################################
# CRITICAL CONFIGURATION FILES MODULE
###############################################################################

scan_config_files() {
    print_section "4. CRITICAL CONFIGURATION FILES AUDIT"
    
    log_message "Starting configuration files audit"
    
    check_passwd_file
    check_shadow_file
    check_group_file
    check_sysctl_config
    check_cron_jobs
    check_etc_hosts
    check_log_permissions
    check_system_banners
    check_audit_config
    check_selinux_apparmor
    
    log_message "Configuration files audit completed"
}

check_passwd_file() {
    echo ""
    echo -e "${YELLOW}  [*] Auditing /etc/passwd file...${NC}"
    
    if [[ -f /etc/passwd ]]; then
        # Check permissions
        passwd_perms=$(stat -c "%a" /etc/passwd 2>/dev/null)
        if [[ "$passwd_perms" != "644" ]]; then
            add_finding "HIGH" "File Permissions" "/etc/passwd permissions: ${passwd_perms} (recommended: 644)" "Run: chmod 644 /etc/passwd"
            echo -e "    ${RED}[!]${NC} /etc/passwd has insecure permissions: ${passwd_perms}"
        else
            echo -e "    ${GREEN}[✓]${NC} /etc/passwd permissions: ${passwd_perms}"
            ((PASSED_CHECKS++))
        fi
        
        # Check for duplicate UIDs
        dup_uids=$(awk -F: '{print $3}' /etc/passwd | sort | uniq -d | wc -l)
        if [[ $dup_uids -gt 0 ]]; then
            add_finding "HIGH" "Users" "Duplicate UIDs found in /etc/passwd" "Ensure each user has unique UID"
            echo -e "    ${RED}[!]${NC} Duplicate UIDs found: $dup_uids"
        else
            echo -e "    ${GREEN}[✓]${NC} No duplicate UIDs"
            ((PASSED_CHECKS++))
        fi
        
        # Check for duplicate GIDs
        dup_gids=$(awk -F: '{print $4}' /etc/passwd | sort | uniq -d | wc -l)
        if [[ $dup_gids -gt 0 ]]; then
            add_finding "MEDIUM" "Users" "Duplicate GIDs found in /etc/passwd" "Ensure each group has unique GID"
            echo -e "    ${YELLOW}[!]${NC} Duplicate GIDs found: $dup_gids"
        fi
    fi
}

check_shadow_file() {
    echo ""
    echo -e "${YELLOW}  [*] Auditing /etc/shadow file...${NC}"
    
    if [[ -f /etc/shadow ]]; then
        # Check permissions
        shadow_perms=$(stat -c "%a" /etc/shadow 2>/dev/null)
        shadow_owner=$(stat -c "%U:%G" /etc/shadow 2>/dev/null)
        
        if [[ "$shadow_perms" != "640" && "$shadow_perms" != "400" ]]; then
            add_finding "HIGH" "File Permissions" "/etc/shadow permissions: ${shadow_perms} (recommended: 640)" "Run: chmod 640 /etc/shadow"
            echo -e "    ${RED}[!]${NC} /etc/shadow permissions: ${shadow_perms}"
        else
            echo -e "    ${GREEN}[✓]${NC} /etc/shadow permissions: ${shadow_perms}"
            ((PASSED_CHECKS++))
        fi
        
        if [[ "$shadow_owner" != "root:shadow" ]]; then
            add_finding "HIGH" "File Permissions" "/etc/shadow owner: ${shadow_owner} (recommended: root:shadow)" "Run: chown root:shadow /etc/shadow"
            echo -e "    ${RED}[!]${NC} /etc/shadow owner: ${shadow_owner}"
        else
            echo -e "    ${GREEN}[✓]${NC} /etc/shadow owner: ${shadow_owner}"
            ((PASSED_CHECKS++))
        fi
    fi
}

check_group_file() {
    echo ""
    echo -e "${YELLOW}  [*] Auditing /etc/group file...${NC}"
    
    if [[ -f /etc/group ]]; then
        # Check permissions
        group_perms=$(stat -c "%a" /etc/group 2>/dev/null)
        
        if [[ "$group_perms" != "644" ]]; then
            add_finding "MEDIUM" "File Permissions" "/etc/group permissions: ${group_perms} (recommended: 644)" "Run: chmod 644 /etc/group"
            echo -e "    ${YELLOW}[!]${NC} /etc/group permissions: ${group_perms}"
        else
            echo -e "    ${GREEN}[✓]${NC} /etc/group permissions: ${group_perms}"
            ((PASSED_CHECKS++))
        fi
    fi
    
    # Check gshadow
    if [[ -f /etc/gshadow ]]; then
        # Check permissions
        gshadow_perms=$(stat -c "%a" /etc/gshadow 2>/dev/null)
        
        if [[ "$gshadow_perms" != "640" && "$gshadow_perms" != "400" ]]; then
            add_finding "HIGH" "File Permissions" "/etc/gshadow permissions: ${gshadow_perms} (recommended: 640)" "Run: chmod 640 /etc/gshadow"
            echo -e "    ${RED}[!]${NC} /etc/gshadow permissions: ${gshadow_perms}"
        else
            echo -e "    ${GREEN}[✓]${NC} /etc/gshadow permissions: ${gshadow_perms}"
            ((PASSED_CHECKS++))
        fi
        
        # Check ownership
        gshadow_owner=$(stat -c "%U:%G" /etc/gshadow 2>/dev/null)
        if [[ "$gshadow_owner" != "root:shadow" ]]; then
            add_finding "HIGH" "File Permissions" "/etc/gshadow owner: ${gshadow_owner} (recommended: root:shadow)" "Run: chown root:shadow /etc/gshadow"
            echo -e "    ${RED}[!]${NC} /etc/gshadow owner: ${gshadow_owner}"
        else
            echo -e "    ${GREEN}[✓]${NC} /etc/gshadow owner: ${gshadow_owner}"
            ((PASSED_CHECKS++))
        fi
    else
        add_finding "MEDIUM" "File Permissions" "/etc/gshadow not found" "Ensure shadow group is properly configured"
        echo -e "    ${YELLOW}[!]${NC} /etc/gshadow not found"
    fi
}

check_sysctl_config() {
    echo ""
    echo -e "${YELLOW}  [*] Checking kernel hardening parameters...${NC}"
    
    # Check IP forwarding
    ip_forward=$(cat /proc/sys/net/ipv4/ip_forward 2>/dev/null)
    if [[ "$ip_forward" == "1" ]]; then
        add_finding "MEDIUM" "Kernel" "IP forwarding enabled" "Disable if not needed: sysctl -w net.ipv4.ip_forward=0"
        echo -e "    ${YELLOW}[!]${NC} IP forwarding: enabled (should be disabled)"
    else
        echo -e "    ${GREEN}[✓]${NC} IP forwarding: disabled"
        ((PASSED_CHECKS++))
    fi
    
    # Check ICMP redirects
    accept_redirects=$(cat /proc/sys/net/ipv4/conf/all/accept_redirects 2>/dev/null)
    if [[ "$accept_redirects" == "1" ]]; then
        add_finding "MEDIUM" "Kernel" "ICMP redirects accepted" "Disable: sysctl -w net.ipv4.conf.all.accept_redirects=0"
        echo -e "    ${YELLOW}[!]${NC} ICMP redirects: accepted (should be disabled)"
    else
        echo -e "    ${GREEN}[✓]${NC} ICMP redirects: disabled"
        ((PASSED_CHECKS++))
    fi
    
    # Check source packet routing
    rp_filter=$(cat /proc/sys/net/ipv4/conf/all/rp_filter 2>/dev/null)
    if [[ "$rp_filter" != "1" ]]; then
        add_finding "MEDIUM" "Kernel" "Reverse path filtering disabled" "Enable: sysctl -w net.ipv4.conf.all.rp_filter=1"
        echo -e "    ${YELLOW}[!]${NC} Reverse path filtering: disabled"
    else
        echo -e "    ${GREEN}[✓]${NC} Reverse path filtering: enabled"
        ((PASSED_CHECKS++))
    fi
    
    # Check SYN cookies (DoS protection)
    syn_cookies=$(cat /proc/sys/net/ipv4/tcp_syncookies 2>/dev/null)
    if [[ "$syn_cookies" != "1" ]]; then
        add_finding "HIGH" "Kernel" "SYN cookies disabled (DoS vulnerability)" "Enable: sysctl -w net.ipv4.tcp_syncookies=1"
        echo -e "    ${RED}[!]${NC} SYN cookies: disabled (should be enabled)"
    else
        echo -e "    ${GREEN}[✓]${NC} SYN cookies: enabled"
        ((PASSED_CHECKS++))
    fi
    
    # Check IP source route
    accept_source_route=$(cat /proc/sys/net/ipv4/conf/all/accept_source_route 2>/dev/null)
    if [[ "$accept_source_route" != "0" ]]; then
        add_finding "HIGH" "Kernel" "IP source routing enabled" "Disable: sysctl -w net.ipv4.conf.all.accept_source_route=0"
        echo -e "    ${RED}[!]${NC} IP source routing: enabled (should be disabled)"
    else
        echo -e "    ${GREEN}[✓]${NC} IP source routing: disabled"
        ((PASSED_CHECKS++))
    fi
    
    # Check ICMP echo ignore broadcast
    icmp_broadcast=$(cat /proc/sys/net/ipv4/icmp_echo_ignore_broadcasts 2>/dev/null)
    if [[ "$icmp_broadcast" != "1" ]]; then
        add_finding "LOW" "Kernel" "ICMP broadcast ping not ignored" "Enable: sysctl -w net.ipv4.icmp_echo_ignore_broadcasts=1"
        echo -e "    ${YELLOW}[!]${NC} ICMP broadcast ping: not ignored"
    else
        echo -e "    ${GREEN}[✓]${NC} ICMP broadcast ping: ignored"
        ((PASSED_CHECKS++))
    fi
    
    # Additional Kernel Hardening Checks
    # TCP timestamps
    tcp_timestamps=$(cat /proc/sys/net/ipv4/tcp_timestamps 2>/dev/null)
    if [[ "$tcp_timestamps" != "1" ]]; then
        add_finding "LOW" "Kernel" "TCP timestamps disabled" "Enable: sysctl -w net.ipv4.tcp_timestamps=1"
        echo -e "    ${CYAN}[i]${NC} TCP timestamps: disabled (recommend enable)"
    else
        echo -e "    ${GREEN}[✓]${NC} TCP timestamps: enabled"
        ((PASSED_CHECKS++))
    fi
    
    # Send redirects - all interfaces
    send_redirects_all=$(cat /proc/sys/net/ipv4/conf/all/send_redirects 2>/dev/null)
    if [[ "$send_redirects_all" == "1" ]]; then
        add_finding "MEDIUM" "Kernel" "Send redirects enabled on all interfaces" "Disable: sysctl -w net.ipv4.conf.all.send_redirects=0"
        echo -e "    ${YELLOW}[!]${NC} Send redirects (all): enabled"
    else
        echo -e "    ${GREEN}[✓]${NC} Send redirects (all): disabled"
        ((PASSED_CHECKS++))
    fi
    
    # Send redirects - default
    send_redirects_def=$(cat /proc/sys/net/ipv4/conf/default/send_redirects 2>/dev/null)
    if [[ "$send_redirects_def" == "1" ]]; then
        add_finding "MEDIUM" "Kernel" "Send redirects enabled by default" "Disable: sysctl -w net.ipv4.conf.default.send_redirects=0"
        echo -e "    ${YELLOW}[!]${NC} Send redirects (default): enabled"
    else
        echo -e "    ${GREEN}[✓]${NC} Send redirects (default): disabled"
        ((PASSED_CHECKS++))
    fi
    
    # ICMP redirect accept - all
    icmp_redirects_all=$(cat /proc/sys/net/ipv4/conf/all/accept_redirects 2>/dev/null)
    if [[ "$icmp_redirects_all" == "1" ]]; then
        add_finding "MEDIUM" "Kernel" "ICMP redirects accepted on all interfaces" "Disable: sysctl -w net.ipv4.conf.all.accept_redirects=0"
        echo -e "    ${YELLOW}[!]${NC} ICMP redirects (all): accepted"
    else
        echo -e "    ${GREEN}[✓]${NC} ICMP redirects (all): disabled"
        ((PASSED_CHECKS++))
    fi
    
    # Log martians
    log_martians=$(cat /proc/sys/net/ipv4/conf/all/log_martians 2>/dev/null)
    if [[ "$log_martians" != "1" ]]; then
        add_finding "LOW" "Kernel" "IP spoofing not logged" "Enable: sysctl -w net.ipv4.conf.all.log_martians=1"
        echo -e "    ${CYAN}[i]${NC} Log martians: disabled"
    else
        echo -e "    ${GREEN}[✓]${NC} Log martians: enabled"
        ((PASSED_CHECKS++))
    fi
    
    # Ignore bogus ICMP errors
    icmp_bogus=$(cat /proc/sys/net/ipv4/icmp_ignore_bogus_error_responses 2>/dev/null)
    if [[ "$icmp_bogus" != "1" ]]; then
        add_finding "LOW" "Kernel" "Bogus ICMP errors not ignored" "Enable: sysctl -w net.ipv4.icmp_ignore_bogus_error_responses=1"
        echo -e "    ${CYAN}[i]${NC} Ignore bogus ICMP: disabled"
    else
        echo -e "    ${GREEN}[✓]${NC} Ignore bogus ICMP: enabled"
        ((PASSED_CHECKS++))
    fi
    
    # IPv6 checks
    ipv6_enabled=$(cat /proc/sys/net/ipv6/conf/all/disable_ipv6 2>/dev/null)
    if [[ "$ipv6_enabled" == "0" ]]; then
        echo -e "    ${CYAN}[i]${NC} IPv6 is enabled"
    else
        echo -e "    ${GREEN}[✓]${NC} IPv6 is disabled"
    fi
    
    # IPv6 accept redirects
    ipv6_redirects=$(cat /proc/sys/net/ipv6/conf/all/accept_redirects 2>/dev/null)
    if [[ "$ipv6_redirects" == "1" ]]; then
        add_finding "MEDIUM" "Kernel" "IPv6 redirects accepted" "Disable: sysctl -w net.ipv6.conf.all.accept_redirects=0"
        echo -e "    ${YELLOW}[!]${NC} IPv6 redirects: accepted"
    else
        echo -e "    ${GREEN}[✓]${NC} IPv6 redirects: disabled"
        ((PASSED_CHECKS++))
    fi
    
    # IPv6 source route
    ipv6_source_route=$(cat /proc/sys/net/ipv6/conf/all/accept_source_route 2>/dev/null)
    if [[ "$ipv6_source_route" != "0" ]]; then
        add_finding "HIGH" "Kernel" "IPv6 source routing enabled" "Disable: sysctl -w net.ipv6.conf.all.accept_source_route=0"
        echo -e "    ${RED}[!]${NC} IPv6 source routing: enabled"
    else
        echo -e "    ${GREEN}[✓]${NC} IPv6 source routing: disabled"
        ((PASSED_CHECKS++))
    fi
    
    # Additional Enterprise Hardening Checks
    # Kernel dump feature
    kdump=$(systemctl is-active kdump 2>/dev/null)
    if [[ "$kdump" == "active" ]]; then
        add_finding "LOW" "Kernel" "Kdump is active (may contain sensitive data)" "Disable if not needed for debugging"
        echo -e "    ${CYAN}[i]${NC} Kdump is active"
    fi
    
    # Check if sysctl.conf exists
    if [[ -f /etc/sysctl.conf ]]; then
        sysctl_perms=$(stat -c "%a" /etc/sysctl.conf 2>/dev/null)
        if [[ "$sysctl_perms" != "644" ]]; then
            add_finding "LOW" "File Permissions" "/etc/sysctl.conf permissions: ${sysctl_perms}" "Run: chmod 644 /etc/sysctl.conf"
        fi
    fi
}

check_cron_jobs() {
    echo ""
    echo -e "${YELLOW}  [*] Checking cron jobs...${NC}"
    
    # Check cron permissions
    if [[ -e /etc/cron.d ]]; then
        cron_perms=$(stat -c "%a" /etc/cron.d 2>/dev/null)
        if [[ "$cron_perms" != "755" && "$cron_perms" != "755" ]]; then
            add_finding "LOW" "Cron" "/etc/cron.d permissions: ${cron_perms}" "Run: chmod 755 /etc/cron.d"
            echo -e "    ${YELLOW}[!]${NC} /etc/cron.d permissions: ${cron_perms}"
        else
            echo -e "    ${GREEN}[✓]${NC} /etc/cron.d permissions: ${cron_perms}"
            ((PASSED_CHECKS++))
        fi
    fi
    
    # Check for world-writable cron files
    ww_cron=$(find /etc/cron* -type f -perm -002 2>/dev/null)
    if [[ -n "$ww_cron" ]]; then
        add_finding "HIGH" "Cron" "World-writable cron files found: $(echo $ww_cron | tr '\n' ', ')" "Run: chmod o-w <filename>"
        echo -e "    ${RED}[!]${NC} World-writable cron files found"
    else
        echo -e "    ${GREEN}[✓]${NC} No world-writable cron files"
        ((PASSED_CHECKS++))
    fi
    
    # Check cron allow/deny
    if [[ -f /etc/cron.deny ]]; then
        add_finding "MEDIUM" "Cron" "/etc/cron.deny exists" "Use /etc/cron.allow instead of cron.deny"
        echo -e "    ${YELLOW}[!]${NC} /etc/cron.deny exists (consider using cron.allow)"
    fi
}

check_etc_hosts() {
    echo ""
    echo -e "${YELLOW}  [*] Checking /etc/hosts configuration...${NC}"
    
    if [[ -f /etc/hosts ]]; then
        hosts_perms=$(stat -c "%a" /etc/hosts 2>/dev/null)
        if [[ "$hosts_perms" != "644" ]]; then
            add_finding "LOW" "File Permissions" "/etc/hosts permissions: ${hosts_perms}" "Run: chmod 644 /etc/hosts"
            echo -e "    ${YELLOW}[!]${NC} /etc/hosts permissions: ${hosts_perms}"
        else
            echo -e "    ${GREEN}[✓]${NC} /etc/hosts permissions: ${hosts_perms}"
            ((PASSED_CHECKS++))
        fi
    fi
    
    # Check for localhost entries
    localhost_entry=$(grep "^127\.0\.0\.1" /etc/hosts 2>/dev/null)
    if [[ -n "$localhost_entry" ]]; then
        echo -e "    ${GREEN}[✓]${NC} Localhost entry found: $localhost_entry"
        ((PASSED_CHECKS++))
    else
        add_finding "HIGH" "Network" "No localhost entry in /etc/hosts" "Add 127.0.0.1 to /etc/hosts"
        echo -e "    ${RED}[!]${NC} No localhost entry"
    fi
}

check_log_permissions() {
    echo ""
    echo -e "${YELLOW}  [*] Checking log file permissions...${NC}"
    
    # Check auth.log or secure
    log_file=""
    if [[ -f /var/log/auth.log ]]; then
        log_file="/var/log/auth.log"
    elif [[ -f /var/log/secure ]]; then
        log_file="/var/log/secure"
    fi
    
    if [[ -n "$log_file" ]]; then
        log_perms=$(stat -c "%a" "$log_file" 2>/dev/null)
        if [[ "$log_perms" != "640" && "$log_perms" != "600" ]]; then
            add_finding "LOW" "Logging" "${log_file} permissions: ${log_perms}" "Run: chmod 640 ${log_file}"
            echo -e "    ${YELLOW}[!]${NC} ${log_file} permissions: ${log_perms}"
        else
            echo -e "    ${GREEN}[✓]${NC} ${log_file} permissions: ${log_perms}"
            ((PASSED_CHECKS++))
        fi
    fi
}

check_system_banners() {
    echo ""
    echo -e "${YELLOW}  [*] Checking system banners...${NC}"
    
    # Check /etc/issue
    if [[ -f /etc/issue ]]; then
        issue_content=$(cat /etc/issue 2>/dev/null)
        # Check for sensitive information in issue file
        if echo "$issue_content" | grep -qiE "(kernel|os|version|release|\d+\.\d+\.\d+)"; then
            add_finding "LOW" "System" "/etc/issue contains system information" "Remove OS/version info from /etc/issue"
            echo -e "    ${YELLOW}[!]${NC} /etc/issue contains system information"
        else
            echo -e "    ${GREEN}[✓]${NC} /etc/issue looks clean"
            ((PASSED_CHECKS++))
        fi
    fi
    
    # Check /etc/issue.net
    if [[ -f /etc/issue.net ]]; then
        issue_net_content=$(cat /etc/issue.net 2>/dev/null)
        if echo "$issue_net_content" | grep -qiE "(kernel|os|version|release|\d+\.\d+\.\d+)"; then
            add_finding "LOW" "System" "/etc/issue.net contains system information" "Remove OS/version info from /etc/issue.net"
            echo -e "    ${YELLOW}[!]${NC} /etc/issue.net contains system information"
        else
            echo -e "    ${GREEN}[✓]${NC} /etc/issue.net looks clean"
            ((PASSED_CHECKS++))
        fi
    fi
    
    # Check MOTD
    if [[ -f /etc/motd ]]; then
        motd_content=$(cat /etc/motd 2>/dev/null)
        if echo "$motd_content" | grep -qiE "(kernel|os|version|release|\d+\.\d+\.\d+)"; then
            add_finding "LOW" "System" "/etc/motd may contain system information" "Review /etc/motd for sensitive info"
            echo -e "    ${YELLOW}[!]${NC} /etc/motd may contain system info"
        fi
    fi
}

check_audit_config() {
    echo ""
    echo -e "${YELLOW}  [*] Checking audit daemon configuration...${NC}"
    
    # Check if auditd is installed
    if ! command_exists auditd; then
        add_finding "MEDIUM" "Audit" "auditd not installed" "Install auditd for security auditing: apt-get install audit"
        echo -e "    ${YELLOW}[!]${NC} auditd not installed"
    else
        echo -e "    ${GREEN}[✓]${NC} auditd is installed"
        ((PASSED_CHECKS++))
        
        # Check if auditd is running
        if pgrep -x auditd >/dev/null 2>&1; then
            echo -e "    ${GREEN}[✓]${NC} auditd is running"
            ((PASSED_CHECKS++))
        else
            add_finding "MEDIUM" "Audit" "auditd is not running" "Start auditd service"
            echo -e "    ${YELLOW}[!]${NC} auditd is not running"
        fi
        
        # Check audit rules
        if [[ -f /etc/audit/audit.rules ]] || [[ -d /etc/audit/rules.d ]]; then
            echo -e "    ${GREEN}[✓]${NC} audit rules configured"
            ((PASSED_CHECKS++))
        else
            add_finding "MEDIUM" "Audit" "No audit rules configured" "Configure audit rules in /etc/audit/audit.rules"
            echo -e "    ${YELLOW}[!]${NC} No audit rules configured"
        fi
    fi
}

check_selinux_apparmor() {
    echo ""
    echo -e "${YELLOW}  [*] Checking SELinux/AppArmor configuration...${NC}"
    
    # Check SELinux status (RHEL/CentOS)
    if command_exists getenforce; then
        selinux_status=$(getenforce 2>/dev/null)
        if [[ "$selinux_status" == "Enforcing" ]]; then
            echo -e "    ${GREEN}[✓]${NC} SELinux is Enforcing"
            ((PASSED_CHECKS++))
        elif [[ "$selinux_status" == "Permissive" ]]; then
            add_finding "MEDIUM" "SELinux" "SELinux is Permissive (should be Enforcing)" "Set SELINUX=enforcing in /etc/selinux/config"
            echo -e "    ${YELLOW}[!]${NC} SELinux is Permissive"
        else
            add_finding "HIGH" "SELinux" "SELinux is Disabled" "Enable SELinux: Set SELINUX=enforcing in /etc/selinux/config"
            echo -e "    ${RED}[!]${NC} SELinux is Disabled"
        fi
        
        # Check SELinux configuration file
        if [[ -f /etc/selinux/config ]]; then
            selinux_config=$(grep "^SELINUX=" /etc/selinux/config 2>/dev/null | cut -d= -f2)
            echo -e "    ${CYAN}[i]${NC} SELinux config: ${selinux_config}"
        fi
    fi
    
    # Check AppArmor status (Debian/Ubuntu)
    if command_exists apparmor_status; then
        apparmor_status_output=$(apparmor_status 2>/dev/null)
        if echo "$apparmor_status_output" | grep -q "enforce"; then
            echo -e "    ${GREEN}[✓]${NC} AppArmor is enforcing"
            ((PASSED_CHECKS++))
        elif echo "$apparmor_status_output" | grep -q "complain"; then
            add_finding "MEDIUM" "AppArmor" "AppArmor is in complain mode" "Set to enforce mode"
            echo -e "    ${YELLOW}[!]${NC} AppArmor is in complain mode"
        else
            add_finding "HIGH" "AppArmor" "AppArmor is not enabled" "Enable AppArmor"
            echo -e "    ${RED}[!]${NC} AppArmor is not enabled"
        fi
    elif command_exists aa-status; then
        aa_status=$(aa-status --enabled 2>/dev/null)
        if [[ "$aa_status" == "Yes" ]]; then
            echo -e "    ${GREEN}[✓]${NC} AppArmor is enabled"
            ((PASSED_CHECKS++))
        else
            add_finding "HIGH" "AppArmor" "AppArmor is not enabled" "Enable AppArmor"
            echo -e "    ${RED}[!]${NC} AppArmor is not enabled"
        fi
    fi
    
    # If neither SELinux nor AppArmor is available
    if ! command_exists getenforce && ! command_exists apparmor_status && ! command_exists aa-status; then
        add_finding "MEDIUM" "Access Control" "No SELinux or AppArmor found" "Consider enabling mandatory access control"
        echo -e "    ${YELLOW}[!]${NC} No mandatory access control system found"
    fi
}

###############################################################################
# VULNERABILITY DETECTION MODULE
###############################################################################

scan_vulnerabilities() {
    print_section "5. VULNERABILITY DETECTION"
    
    log_message "Starting vulnerability detection scan"
    
    scan_suid_files
    scan_world_writable
    scan_orphaned_files
    scan_sensitive_files
    scan_umask
    scan_aide_config
    
    log_message "Vulnerability detection scan completed"
}

scan_suid_files() {
    echo ""
    echo -e "${YELLOW}  [*] Scanning SUID/SGID files...${NC}"
    
    # Find SUID files
    suid_files=$(find / -perm -4000 -type f 2>/dev/null | head -30)
    suid_count=$(echo "$suid_files" | wc -l)
    
    echo -e "    ${CYAN}[i]${NC} SUID files found: ${suid_count}"
    
    # Check for unusual SUID files
    dangerous_suid=("/bin/sh" "/bin/bash" "/bin/false" "/usr/bin/chfn" "/usr/bin/chsh" "/usr/bin/passwd" "/usr/bin/newgrp")
    
    for dangerous in "${dangerous_suid[@]}"; do
        if echo "$suid_files" | grep -q "$dangerous"; then
            add_finding "HIGH" "Vulnerability" "Dangerous SUID file: ${dangerous}" "Review and remove if not necessary"
            echo -e "    ${RED}[!]${NC} Dangerous SUID: ${dangerous}"
        fi
    done
    
    # Find SGID files
    sgid_files=$(find / -perm -2000 -type f 2>/dev/null | head -20)
    sgid_count=$(echo "$sgid_files" | wc -l)
    echo -e "    ${CYAN}[i]${NC} SGID files found: ${sgid_count}"
    
    if [[ $suid_count -gt 20 ]]; then
        add_finding "MEDIUM" "Vulnerability" "Many SUID files: ${suid_count} (review for necessity)" "Review and remove unnecessary SUID bits"
    fi
}

scan_world_writable() {
    echo ""
    echo -e "${YELLOW}  [*] Scanning world-writable files...${NC}"
    
    # Find world-writable files (excluding some system directories)
    ww_files=$(find / -type f -perm -002 ! -path "/proc/*" ! -path "/sys/*" ! -path "/dev/*" 2>/dev/null | head -50)
    ww_count=$(echo "$ww_files" | wc -l)
    
    echo -e "    ${CYAN}[i]${NC} World-writable files found: ${ww_count}"
    
    if [[ $ww_count -gt 0 ]]; then
        # Check critical directories
        critical_ww=$(echo "$ww_files" | grep -E "^/(etc|var|usr|boot)/" | head -10)
        if [[ -n "$critical_ww" ]]; then
            add_finding "HIGH" "Vulnerability" "World-writable files in critical directories" "Review and fix permissions"
            echo -e "    ${RED}[!]${NC} World-writable in critical dirs:"
            echo "$critical_ww" | head -5 | while read f; do
                echo "      - $f"
            done
        else
            echo -e "    ${GREEN}[✓]${NC} No world-writable files in critical directories"
            ((PASSED_CHECKS++))
        fi
    else
        echo -e "    ${GREEN}[✓]${NC} No world-writable files found"
        ((PASSED_CHECKS++))
    fi
}

scan_orphaned_files() {
    echo ""
    echo -e "${YELLOW}  [*] Scanning for orphaned files...${NC}"
    
    # Find files with no owner
    orphaned=$(find / -nouser -o -nogroup 2>/dev/null | head -20)
    orphaned_count=$(echo "$orphaned" | wc -l)
    
    if [[ $orphaned_count -gt 0 ]]; then
        add_finding "MEDIUM" "Vulnerability" "Orphaned files (no owner): ${orphaned_count}" "Assign ownership or remove"
        echo -e "    ${YELLOW}[!]${NC} Orphaned files found: ${orphaned_count}"
        echo "$orphaned" | head -5 | while read f; do
            echo "      - $f"
        done
    else
        echo -e "    ${GREEN}[✓]${NC} No orphaned files found"
        ((PASSED_CHECKS++))
    fi
}

scan_sensitive_files() {
    echo ""
    echo -e "${YELLOW}  [*] Checking for exposed sensitive files...${NC}"
    
    # Check for exposed .env files
    env_exposed=$(find / -name ".env" -type f 2>/dev/null | head -10)
    if [[ -n "$env_exposed" ]]; then
        add_finding "HIGH" "Vulnerability" ".env files exposed: $(echo $env_exposed | tr '\n' ', ')" "Move .env files outside web root and restrict permissions"
        echo -e "    ${RED}[!]${NC} Exposed .env files found"
    else
        echo -e "    ${GREEN}[✓]${NC} No exposed .env files"
        ((PASSED_CHECKS++))
    fi
    
    # Check for exposed .git directories
    git_exposed=$(find / -name ".git" -type d 2>/dev/null | head -10)
    if [[ -n "$git_exposed" ]]; then
        add_finding "HIGH" "Vulnerability" ".git directories exposed: $(echo $git_exposed | tr '\n' ', ')" "Block .git directory access in web server"
        echo -e "    ${RED}[!]${NC} Exposed .git directories found"
    else
        echo -e "    ${GREEN}[✓]${NC} No exposed .git directories"
        ((PASSED_CHECKS++))
    fi
    
    # Check for private keys without proper permissions
    private_keys=$(find / -name "*.pem" -o -name "*.key" 2>/dev/null | head -10)
    for key in $private_keys; do
        if [[ -f "$key" ]]; then
            key_perms=$(stat -c "%a" "$key" 2>/dev/null)
            if [[ "$key_perms" != "600" ]]; then
                add_finding "HIGH" "File Permissions" "Private key has insecure permissions: ${key}" "Run: chmod 600 ${key}"
                echo -e "    ${RED}[!]${NC} Insecure key permissions: $key (${key_perms})"
            fi
        fi
    done
}

scan_umask() {
    echo ""
    echo -e "${YELLOW}  [*] Checking system umask...${NC}"
    
    # Check default umask
    default_umask=$(umask)
    
    # Parse to get first two digits
    umask_val=${default_umask:0:1}
    
    if [[ "$umask_val" == "0" || "$umask_val" == "1" ]]; then
        add_finding "LOW" "System" "Default umask: ${default_umask} (recommended: 027)" "Set umask 027 in /etc/profile"
        echo -e "    ${YELLOW}[!]${NC} Default umask: ${default_umask} (should be 027)"
    else
        echo -e "    ${GREEN}[✓]${NC} Default umask: ${default_umask}"
        ((PASSED_CHECKS++))
    fi
}

scan_aide_config() {
    echo ""
    echo -e "${YELLOW}  [*] Checking AIDE file integrity configuration...${NC}"
    
    # Check if AIDE is installed
    if ! command_exists aide; then
        add_finding "MEDIUM" "File Integrity" "AIDE not installed" "Install AIDE: apt-get install aide or yum install aide"
        echo -e "    ${YELLOW}[!]${NC} AIDE not installed"
    else
        echo -e "    ${GREEN}[✓]${NC} AIDE is installed"
        ((PASSED_CHECKS++))
        
        # Check if AIDE database exists
        if [[ -f /var/lib/aide/aide.db.gz ]]; then
            echo -e "    ${GREEN}[✓]${NC} AIDE database exists"
            ((PASSED_CHECKS++))
            
            # Check database age
            db_date=$(stat -c "%Y" /var/lib/aide/aide.db.gz 2>/dev/null)
            current_date=$(date +%s)
            days_since=$(( (current_date - db_date) / 86400 ))
            if [[ $days_since -gt 7 ]]; then
                add_finding "MEDIUM" "File Integrity" "AIDE database not updated in ${days_since} days" "Update AIDE database: aide --update"
                echo -e "    ${YELLOW}[!]${NC} AIDE database is ${days_since} days old"
            else
                echo -e "    ${GREEN}[✓]${NC} AIDE database recently updated"
                ((PASSED_CHECKS++))
            fi
        else
            add_finding "MEDIUM" "File Integrity" "AIDE database not found" "Initialize AIDE: aide --init"
            echo -e "    ${YELLOW}[!]${NC} AIDE database not found"
        fi
        
        # Check for cron job
        if crontab -l 2>/dev/null | grep -q aide || [[ -f /etc/cron.daily/aide ]]; then
            echo -e "    ${GREEN}[✓]${NC} AIDE cron job configured"
            ((PASSED_CHECKS++))
        else
            add_finding "LOW" "File Integrity" "AIDE cron job not found" "Add AIDE to cron for regular checks"
            echo -e "    ${YELLOW}[!]${NC} No AIDE cron job found"
        fi
    fi
}

###############################################################################
# COMPLIANCE CHECKING MODULE
###############################################################################

scan_compliance() {
    print_section "6. COMPLIANCE CHECKING"
    
    log_message "Starting compliance checking"
    
    check_cis_benchmark
    check_pci_dss
    check_nist
    check_iso27001
    
    log_message "Compliance checking completed"
}

check_cis_benchmark() {
    echo ""
    echo -e "${YELLOW}  [*] CIS Linux Benchmark Checks...${NC}"
    
    cis_passed=0
    cis_total=0
    
    # 1.1 - Filesystem configuration
    ((cis_total++))
    if [[ -f /boot/grub/grub.cfg ]]; then
        grub_perms=$(stat -c "%a" /boot/grub/grub.cfg 2>/dev/null)
        if [[ "$grub_perms" == "600" ]]; then
            ((cis_passed++))
        else
            add_finding "MEDIUM" "CIS" "1.1 - GRUB bootloader not protected" "Set permissions: chmod 600 /boot/grub/grub.cfg"
        fi
    fi
    
    # 1.2 - OS version
    ((cis_total++))
    echo -e "    ${CYAN}[i]${NC} CIS 1.2 - OS version check"
    
    # 1.3 - Software updates
    ((cis_total++))
    if command_exists apt-get; then
        updates=$(apt-get -s upgrade 2>/dev/null | grep -i security | wc -l)
        if [[ $updates -eq 0 ]]; then
            ((cis_passed++))
        else
            add_finding "MEDIUM" "CIS" "1.3 - Security updates available" "Apply security updates"
        fi
    fi
    
    # 1.4 - Services
    ((cis_total++))
    if command_exists systemctl; then
        xinetd_count=$(systemctl list-units --type=service --all 2>/dev/null | grep xinetd | wc -l)
        if [[ $xinetd_count -eq 0 ]]; then
            ((cis_passed++))
        else
            add_finding "MEDIUM" "CIS" "1.4 - xinetd should be disabled" "Disable xinetd"
        fi
    fi
    
    echo -e "    ${CYAN}[i]${NC} CIS Benchmark: ${cis_passed}/${cis_total} checks passed"
    
    if [[ $cis_passed -eq $cis_total ]]; then
        COMPLIANCE_ISSUES+=("CIS: All checks passed")
        ((PASSED_CHECKS++))
    else
        COMPLIANCE_ISSUES+=("CIS: ${cis_passed}/${cis_total} checks passed")
    fi
}

check_pci_dss() {
    echo ""
    echo -e "${YELLOW}  [*] PCI-DSS Requirements Checks...${NC}"
    
    pci_passed=0
    pci_total=0
    
    # Req 2.1 - Default passwords
    ((pci_total++))
    default_pass_check=$(grep -r "password.*=" /etc/shadow 2>/dev/null | grep -E "(root|admin|default)" | wc -l)
    if [[ $default_pass_check -eq 0 ]]; then
        ((pci_passed++))
    else
        add_finding "HIGH" "PCI-DSS" "2.1 - Default passwords may exist" "Change all default passwords"
    fi
    
    # Req 8.2 - Password requirements
    ((pci_total++))
    if [[ -f /etc/login.defs ]]; then
        max_days=$(grep "^MAX_DAYS" /etc/login.defs 2>/dev/null | awk '{print $2}')
        if [[ -n "$max_days" && "$max_days" -le 90 ]]; then
            ((pci_passed++))
        else
            add_finding "MEDIUM" "PCI-DSS" "8.2 - Password expiration not configured (90 days max)"
        fi
    fi
    
    # Req 10 - Logging
    ((pci_total++))
    if [[ -f /var/log/auth.log ]] || [[ -f /var/log/secure ]]; then
        ((pci_passed++))
    else
        add_finding "MEDIUM" "PCI-DSS" "10 - Authentication logging not found"
    fi
    
    echo -e "    ${CYAN}[i]${NC} PCI-DSS: ${pci_passed}/${pci_total} checks passed"
    
    if [[ $pci_passed -eq $pci_total ]]; then
        COMPLIANCE_ISSUES+=("PCI-DSS: All checks passed")
        ((PASSED_CHECKS++))
    else
        COMPLIANCE_ISSUES+=("PCI-DSS: ${pci_passed}/${pci_total} checks passed")
    fi
}

check_nist() {
    echo ""
    echo -e "${YELLOW}  [*] NIST Guidelines Checks...${NC}"
    
    nist_passed=0
    nist_total=0
    
    # AC-2 - Account management
    ((nist_total++))
    empty_pass=$(awk -F: '($2 == "") {print $1}' /etc/passwd 2>/dev/null)
    if [[ -z "$empty_pass" ]]; then
        ((nist_passed++))
    else
        add_finding "HIGH" "NIST" "AC-2 - Accounts with empty passwords"
    fi
    
    # AU-2 - Event logging
    ((nist_total++))
    if [[ -f /var/log/auth.log ]] || [[ -f /var/log/secure ]]; then
        ((nist_passed++))
    else
        add_finding "MEDIUM" "NIST" "AU-2 - Authentication logging not configured"
    fi
    
    # SC-8 - Transmission confidentiality
    ((nist_total++))
    if grep -q "Protocol 2" /etc/ssh/sshd_config 2>/dev/null; then
        ((nist_passed++))
    else
        add_finding "HIGH" "NIST" "SC-8 - SSH configuration not using Protocol 2"
    fi
    
    echo -e "    ${CYAN}[i]${NC} NIST: ${nist_passed}/${nist_total} checks passed"
    
    if [[ $nist_passed -eq $nist_total ]]; then
        COMPLIANCE_ISSUES+=("NIST: All checks passed")
        ((PASSED_CHECKS++))
    else
        COMPLIANCE_ISSUES+=("NIST: ${nist_passed}/${nist_total} checks passed")
    fi
}

check_iso27001() {
    echo ""
    echo -e "${YELLOW}  [*] ISO 27001 Controls Checks...${NC}"
    
    iso_passed=0
    iso_total=0
    
    # A.9 - Access Control
    ((iso_total++))
    root_count=$(awk -F: '($3 == 0) {print $1}' /etc/passwd 2>/dev/null | wc -l)
    if [[ $root_count -eq 1 ]]; then
        ((iso_passed++))
    else
        add_finding "MEDIUM" "ISO27001" "A.9 - Multiple root accounts found"
    fi
    
    # A.10 - Cryptography
    ((iso_total++))
    if [[ -f /etc/ssh/sshd_config ]] && grep -q "PermitRootLogin" /etc/ssh/sshd_config; then
        ((iso_passed++))
    else
        add_finding "LOW" "ISO27001" "A.10 - SSH configuration not found"
    fi
    
    # A.12 - Operations Security
    ((iso_total++))
    if [[ -f /var/log/auth.log ]] || [[ -f /var/log/secure ]]; then
        ((iso_passed++))
    else
        add_finding "MEDIUM" "ISO27001" "A.12 - System logs not found"
    fi
    
    echo -e "    ${CYAN}[i]${NC} ISO 27001: ${iso_passed}/${iso_total} checks passed"
    
    if [[ $iso_passed -eq $iso_total ]]; then
        COMPLIANCE_ISSUES+=("ISO27001: All checks passed")
        ((PASSED_CHECKS++))
    else
        COMPLIANCE_ISSUES+=("ISO27001: ${iso_passed}/${iso_total} checks passed")
    fi
}

###############################################################################
# THREAT DETECTION MODULE
###############################################################################

scan_threats() {
    print_section "7. THREAT & ANOMALY DETECTION"
    
    log_message "Starting threat detection scan"
    
    detect_suspicious_processes
    detect_rootkits
    analyze_logs
    check_file_integrity
    
    log_message "Threat detection scan completed"
}

detect_suspicious_processes() {
    echo ""
    echo -e "${YELLOW}  [*] Detecting suspicious processes...${NC}"
    
    # Check for hidden processes
    hidden_procs=$(ps -eo pid,comm | grep -E "^\s*[0-9]+\s*$" 2>/dev/null | wc -l)
    if [[ $hidden_procs -gt 0 ]]; then
        add_finding "HIGH" "Threat" "Possible hidden processes detected: ${hidden_procs}" "Investigate system for rootkits"
        echo -e "    ${RED}[!]${NC} Suspicious hidden processes: ${hidden_procs}"
    else
        echo -e "    ${GREEN}[✓]${NC} No hidden processes detected"
        ((PASSED_CHECKS++))
    fi
    
    # Check for suspicious process names
    suspicious_names=("nc" "netcat" "ncat" "socat" "cryptominer" "xmrig" "stratum")
    for name in "${suspicious_names[@]}"; do
        if pgrep -f "$name" >/dev/null 2>&1; then
            add_finding "HIGH" "Threat" "Suspicious process running: ${name}" "Investigate immediately"
            echo -e "    ${RED}[!]${NC} Suspicious process: ${name}"
        fi
    done
    
    # Check for processes running from /tmp
    tmp_procs=$(lsof +D /tmp 2>/dev/null | grep -v "COMMAND" | wc -l)
    if [[ $tmp_procs -gt 10 ]]; then
        add_finding "MEDIUM" "Threat" "Many processes running from /tmp: ${tmp_procs}" "Review processes in /tmp"
        echo -e "    ${YELLOW}[!]${NC} Processes from /tmp: ${tmp_procs}"
    fi
}

detect_rootkits() {
    echo ""
    echo -e "${YELLOW}  [*] Checking for rootkit indicators...${NC}"
    
    # Check for common rootkit files
    rootkit_files=(
        "/usr/lib/lid" "/usr/lib/ld.so" "/usr/bin/ login" "/usr/bin/passwd"
        "/usr/bin/who" "/usr/bin/groups" "/sbin/init" "/bin/tty"
        "/usr/local/bin" "/usr/bin/sshd2" "/usr/lib/ssh"
    )
    
    found_rootkit=0
    for file in "${rootkit_files[@]}"; do
        if [[ -f "$file" ]]; then
            # Check for spaces in filenames (common rootkit technique)
            if echo "$file" | grep -q " "; then
                add_finding "CRITICAL" "Rootkit" "Possible rootkit file detected: ${file}" "Investigate immediately"
                echo -e "    ${RED}[!]${NC} Rootkit indicator: $file"
                ((found_rootkit++))
            fi
        fi
    done
    
    if [[ $found_rootkit -eq 0 ]]; then
        echo -e "    ${GREEN}[✓]${NC} No obvious rootkit files detected"
        ((PASSED_CHECKS++))
    fi
    
    # Check if chkrootkit is available
    if command_exists chkrootkit; then
        echo -e "    ${CYAN}[i]${NC} chkrootkit available - run manually for thorough check"
    fi
    
    # Check if rkhunter is available
    if command_exists rkhunter; then
        echo -e "    ${CYAN}[i]${NC} rkhunter available - run manually for thorough check"
    fi
}

analyze_logs() {
    echo ""
    echo -e "${YELLOW}  [*] Analyzing system logs for threats...${NC}"
    
    # Check auth.log/secure for suspicious activity
    log_file=""
    if [[ -f /var/log/auth.log ]]; then
        log_file="/var/log/auth.log"
    elif [[ -f /var/log/secure ]]; then
        log_file="/var/log/secure"
    fi
    
    if [[ -n "$log_file" ]]; then
        # Check for failed SSH attempts
        failed_ssh=$(grep "Failed password" "$log_file" 2>/dev/null | tail -100 | wc -l)
        if [[ $failed_ssh -gt 50 ]]; then
            add_finding "HIGH" "Threat" "Brute force SSH attempts: ${failed_ssh} failed logins" "Implement fail2ban or rate limiting"
            echo -e "    ${RED}[!]${NC} Failed SSH attempts: ${failed_ssh}"
        elif [[ $failed_ssh -gt 10 ]]; then
            add_finding "MEDIUM" "Threat" "Multiple failed SSH attempts: ${failed_ssh}" "Monitor for brute force"
            echo -e "    ${YELLOW}[!]${NC} Failed SSH attempts: ${failed_ssh}"
        else
            echo -e "    ${GREEN}[✓]${NC} Normal SSH login failures"
            ((PASSED_CHECKS++))
        fi
        
        # Check for successful root logins
        root_logins=$(grep "session opened for root" "$log_file" 2>/dev/null | tail -10 | wc -l)
        if [[ $root_logins -gt 0 ]]; then
            echo -e "    ${CYAN}[i]${NC} Root login sessions: ${root_logins}"
        fi
        
        # Check for sudo attempts
        sudo_attempts=$(grep "COMMAND=" "$log_file" 2>/dev/null | grep sudo | tail -20 | wc -l)
        if [[ $sudo_attempts -gt 0 ]]; then
            echo -e "    ${CYAN}[i]${NC} Sudo commands executed: ${sudo_attempts}"
        fi
    fi
    
    # Check syslog for errors
    if [[ -f /var/log/syslog ]]; then
        syslog_errors=$(grep -i "error\|fail\|critical" /var/log/syslog 2>/dev/null | tail -20 | wc -l)
        echo -e "    ${CYAN}[i]${NC} System errors in syslog: ${syslog_errors}"
    fi
}

check_file_integrity() {
    echo ""
    echo -e "${YELLOW}  [*] Checking critical file integrity...${NC}"
    
    # Critical files to monitor
    critical_files=(
        "/etc/passwd" "/etc/shadow" "/etc/group"
        "/etc/sudoers" "/etc/ssh/sshd_config"
        "/etc/hosts" "/etc/sysctl.conf"
        "/bin/bash" "/bin/sh" "/bin/ls"
    )
    
    integrity_issues=0
    for file in "${critical_files[@]}"; do
        if [[ -f "$file" ]]; then
            # Check if file was modified recently (last hour)
            recent=$(find "$file" -mmin -60 2>/dev/null | wc -l)
            if [[ $recent -gt 0 ]]; then
                echo -e "    ${CYAN}[i]${NC} Recently modified: $file"
            fi
        fi
    done
    
    # Check if AIDE is installed
    if command_exists aide; then
        echo -e "    ${CYAN}[i]${NC} AIDE available - run for file integrity checking"
    fi
    
    # Check for tripwire
    if command_exists tripwire; then
        echo -e "    ${CYAN}[i]${NC} Tripwire available - run for file integrity checking"
    fi
    
    echo -e "    ${GREEN}[✓]${NC} Critical file integrity check completed"
    ((PASSED_CHECKS++))
}

###############################################################################
# MULTI-FORMAT REPORT GENERATION
###############################################################################

# Generate CSV Report
generate_csv_report() {
    local csv_file="${REPORT_DIR}/security_audit_$(hostname)_$(date +%Y%m%d_%H%M%S).csv"
    
    {
        # Header
        echo "Severity,Category,Finding,Remediation"
        
        # Critical findings
        for finding in "${CRITICAL_FINDINGS[@]}"; do
            echo "CRITICAL,Security,\"$(echo "$finding" | sed 's/"/""/g')\",\"See remediation guide\""
        done
        
        # High findings
        for finding in "${HIGH_FINDINGS[@]}"; do
            echo "HIGH,Security,\"$(echo "$finding" | sed 's/"/""/g')\",\"See remediation guide\""
        done
        
        # Medium findings
        for finding in "${MEDIUM_FINDINGS[@]}"; do
            echo "MEDIUM,Security,\"$(echo "$finding" | sed 's/"/""/g')\",\"See remediation guide\""
        done
        
        # Low findings
        for finding in "${LOW_FINDINGS[@]}"; do
            echo "LOW,Security,\"$(echo "$finding" | sed 's/"/""/g')\",\"See remediation guide\""
        done
        
        # Info findings
        for finding in "${INFO_FINDINGS[@]}"; do
            echo "INFO,Information,\"$(echo "$finding" | sed 's/"/""/g')\",\"N/A\""
        done
        
    } > "$csv_file"
    
    echo "$csv_file"
}

# Generate JSON Report
generate_json_report() {
    local json_file="${REPORT_DIR}/security_audit_$(hostname)_$(date +%Y%m%d_%H%M%S).json"
    
    {
        echo "{"
        echo "  \"report\": {"
        echo "    \"generated\": \"$(date '+%Y-%m-%d %H:%M:%S')\","
        echo "    \"system\": \"${SYSTEM_HOSTNAME}\","
        echo "    \"os\": \"${SYSTEM_OS}\","
        echo "    \"kernel\": \"${SYSTEM_KERNEL}\","
        echo "    \"duration_seconds\": ${DURATION}"
        echo "  },"
        echo "  \"summary\": {"
        echo "    \"critical\": ${#CRITICAL_FINDINGS[@]},"
        echo "    \"high\": ${#HIGH_FINDINGS[@]},"
        echo "    \"medium\": ${#MEDIUM_FINDINGS[@]},"
        echo "    \"low\": ${#LOW_FINDINGS[@]},"
        echo "    \"info\": ${#INFO_FINDINGS[@]},"
        echo "    \"total_checks\": $((PASSED_CHECKS + ${#CRITICAL_FINDINGS[@]} + ${#HIGH_FINDINGS[@]} + ${#MEDIUM_FINDINGS[@]} + ${#LOW_FINDINGS[@]}))"
        echo "  },"
        echo "  \"findings\": {"
        
        # Critical
        if [[ ${#CRITICAL_FINDINGS[@]} -gt 0 ]]; then
            echo "    \"critical\": ["
            for i in "${!CRITICAL_FINDINGS[@]}"; do
                if [[ $i -lt $((${#CRITICAL_FINDINGS[@]} - 1)) ]]; then
                    echo "      \"$(echo "${CRITICAL_FINDINGS[$i]}" | sed 's/"/\\"/g')\","
                else
                    echo "      \"$(echo "${CRITICAL_FINDINGS[$i]}" | sed 's/"/\\"/g')\""
                fi
            done
            echo "    ],"
        else
            echo "    \"critical\": [],"
        fi
        
        # High
        if [[ ${#HIGH_FINDINGS[@]} -gt 0 ]]; then
            echo "    \"high\": ["
            for i in "${!HIGH_FINDINGS[@]}"; do
                if [[ $i -lt $((${#HIGH_FINDINGS[@]} - 1)) ]]; then
                    echo "      \"$(echo "${HIGH_FINDINGS[$i]}" | sed 's/"/\\"/g')\","
                else
                    echo "      \"$(echo "${HIGH_FINDINGS[$i]}" | sed 's/"/\\"/g')\""
                fi
            done
            echo "    ],"
        else
            echo "    \"high\": [],"
        fi
        
        # Medium
        if [[ ${#MEDIUM_FINDINGS[@]} -gt 0 ]]; then
            echo "    \"medium\": ["
            for i in "${!MEDIUM_FINDINGS[@]}"; do
                if [[ $i -lt $((${#MEDIUM_FINDINGS[@]} - 1)) ]]; then
                    echo "      \"$(echo "${MEDIUM_FINDINGS[$i]}" | sed 's/"/\\"/g')\","
                else
                    echo "      \"$(echo "${MEDIUM_FINDINGS[$i]}" | sed 's/"/\\"/g')\""
                fi
            done
            echo "    ],"
        else
            echo "    \"medium\": [],"
        fi
        
        # Low
        if [[ ${#LOW_FINDINGS[@]} -gt 0 ]]; then
            echo "    \"low\": ["
            for i in "${!LOW_FINDINGS[@]}"; do
                if [[ $i -lt $((${#LOW_FINDINGS[@]} - 1)) ]]; then
                    echo "      \"$(echo "${LOW_FINDINGS[$i]}" | sed 's/"/\\"/g')\","
                else
                    echo "      \"$(echo "${LOW_FINDINGS[$i]}" | sed 's/"/\\"/g')\""
                fi
            done
            echo "    ],"
        else
            echo "    \"low\": [],"
        fi
        
        # Info
        if [[ ${#INFO_FINDINGS[@]} -gt 0 ]]; then
            echo "    \"info\": ["
            for i in "${!INFO_FINDINGS[@]}"; do
                if [[ $i -lt $((${#INFO_FINDINGS[@]} - 1)) ]]; then
                    echo "      \"$(echo "${INFO_FINDINGS[$i]}" | sed 's/"/\\"/g')\","
                else
                    echo "      \"$(echo "${INFO_FINDINGS[$i]}" | sed 's/"/\\"/g')\""
                fi
            done
            echo "    ]"
        else
            echo "    \"info\": []"
        fi
        
        echo "  }"
        echo "}"
    } > "$json_file"
    
    echo "$json_file"
}

# Generate XML Report
generate_xml_report() {
    local xml_file="${REPORT_DIR}/security_audit_$(hostname)_$(date +%Y%m%d_%H%M%S).xml"
    
    {
        echo '<?xml version="1.0" encoding="UTF-8"?>'
        echo '<security_audit>'
        echo '  <report>'
        echo "    <generated>$(date '+%Y-%m-%d %H:%M:%S')</generated>"
        echo "    <system>${SYSTEM_HOSTNAME}</system>"
        echo "    <os>${SYSTEM_OS}</os>"
        echo "    <kernel>${SYSTEM_KERNEL}</kernel>"
        echo "    <duration_seconds>${DURATION}</duration_seconds>"
        echo '  </report>'
        echo '  <summary>'
        echo "    <critical>${#CRITICAL_FINDINGS[@]}</critical>"
        echo "    <high>${#HIGH_FINDINGS[@]}</high>"
        echo "    <medium>${#MEDIUM_FINDINGS[@]}</medium>"
        echo "    <low>${#LOW_FINDINGS[@]}</low>"
        echo "    <info>${#INFO_FINDINGS[@]}</info>"
        echo "    <total_checks>$((PASSED_CHECKS + ${#CRITICAL_FINDINGS[@]} + ${#HIGH_FINDINGS[@]} + ${#MEDIUM_FINDINGS[@]} + ${#LOW_FINDINGS[@]}))</total_checks>"
        echo '  </summary>'
        echo '  <findings>'
        
        # Critical findings
        for finding in "${CRITICAL_FINDINGS[@]}"; do
            finding_escaped=$(echo "$finding" | sed 's/&/\&amp;/g; s/</\&lt;/g; s/>/\&gt;/g')
            echo "    <finding severity=\"critical\">${finding_escaped}</finding>"
        done
        
        # High findings
        for finding in "${HIGH_FINDINGS[@]}"; do
            finding_escaped=$(echo "$finding" | sed 's/&/\&amp;/g; s/</\&lt;/g; s/>/\&gt;/g')
            echo "    <finding severity=\"high\">${finding_escaped}</finding>"
        done
        
        # Medium findings
        for finding in "${MEDIUM_FINDINGS[@]}"; do
            finding_escaped=$(echo "$finding" | sed 's/&/\&amp;/g; s/</\&lt;/g; s/>/\&gt;/g')
            echo "    <finding severity=\"medium\">${finding_escaped}</finding>"
        done
        
        # Low findings
        for finding in "${LOW_FINDINGS[@]}"; do
            finding_escaped=$(echo "$finding" | sed 's/&/\&amp;/g; s/</\&lt;/g; s/>/\&gt;/g')
            echo "    <finding severity=\"low\">${finding_escaped}</finding>"
        done
        
        # Info findings
        for finding in "${INFO_FINDINGS[@]}"; do
            finding_escaped=$(echo "$finding" | sed 's/&/\&amp;/g; s/</\&lt;/g; s/>/\&gt;/g')
            echo "    <finding severity=\"info\">${finding_escaped}</finding>"
        done
        
        echo '  </findings>'
        echo '</security_audit>'
    } > "$xml_file"
    
    echo "$xml_file"
}

# Generate HTML Report
generate_html_report() {
    local html_file="${REPORT_DIR}/security_audit_$(hostname)_$(date +%Y%m%d_%H%M%S).html"
    
    {
        echo '<!DOCTYPE html>'
        echo '<html>'
        echo '<head>'
        echo '    <meta charset="UTF-8">'
        echo '    <title>Linux Security Audit Report</title>'
        echo '    <style>'
        echo '        body { font-family: Arial, sans-serif; margin: 20px; }'
        echo '        h1 { color: #333; }'
        echo '        table { border-collapse: collapse; width: 100%; margin: 20px 0; }'
        echo '        th, td { border: 1px solid #ddd; padding: 8px; text-align: left; }'
        echo '        th { background-color: #4CAF50; color: white; }'
        echo '        .critical { background-color: #ffcccc; }'
        echo '        .high { background-color: #ffebcc; }'
        echo '        .medium { background-color: #ffffcc; }'
        echo '        .low { background-color: #cce5ff; }'
        echo '        .info { background-color: #e5e5e5; }'
        echo '        .summary { background-color: #f9f9f9; padding: 15px; margin: 20px 0; }'
        echo '    </style>'
        echo '</head>'
        echo '<body>'
        echo '    <h1>Linux Security Audit Report</h1>'
        echo '    <div class="summary">'
        echo "        <p><strong>Generated:</strong> $(date '+%Y-%m-%d %H:%M:%S')</p>"
        echo "        <p><strong>System:</strong> ${SYSTEM_HOSTNAME}</p>"
        echo "        <p><strong>OS:</strong> ${SYSTEM_OS}</p>"
        echo "        <p><strong>Kernel:</strong> ${SYSTEM_KERNEL}</p>"
        echo "        <p><strong>Duration:</strong> ${DURATION} seconds</p>"
        echo '    </div>'
        echo '    <h2>Summary</h2>'
        echo '    <table>'
        echo '        <tr><th>Severity</th><th>Count</th></tr>'
        echo "        <tr class='critical'><td>Critical</td><td>${#CRITICAL_FINDINGS[@]}</td></tr>"
        echo "        <tr class='high'><td>High</td><td>${#HIGH_FINDINGS[@]}</td></tr>"
        echo "        <tr class='medium'><td>Medium</td><td>${#MEDIUM_FINDINGS[@]}</td></tr>"
        echo "        <tr class='low'><td>Low</td><td>${#LOW_FINDINGS[@]}</td></tr>"
        echo "        <tr class='info'><td>Info</td><td>${#INFO_FINDINGS[@]}</td></tr>"
        echo '    </table>'
        echo '    <h2>Findings</h2>'
        
        # Critical findings
        if [[ ${#CRITICAL_FINDINGS[@]} -gt 0 ]]; then
            echo '    <h3>Critical Findings</h3>'
            echo '    <table>'
            echo '        <tr><th>Finding</th></tr>'
            for finding in "${CRITICAL_FINDINGS[@]}"; do
                echo "        <tr class='critical'><td>$(echo "$finding" | sed 's/</\&lt;/g; s/>/\&gt;/g')</td></tr>"
            done
            echo '    </table>'
        fi
        
        # High findings
        if [[ ${#HIGH_FINDINGS[@]} -gt 0 ]]; then
            echo '    <h3>High Findings</h3>'
            echo '    <table>'
            echo '        <tr><th>Finding</th></tr>'
            for finding in "${HIGH_FINDINGS[@]}"; do
                echo "        <tr class='high'><td>$(echo "$finding" | sed 's/</\&lt;/g; s/>/\&gt;/g')</td></tr>"
            done
            echo '    </table>'
        fi
        
        # Medium findings
        if [[ ${#MEDIUM_FINDINGS[@]} -gt 0 ]]; then
            echo '    <h3>Medium Findings</h3>'
            echo '    <table>'
            echo '        <tr><th>Finding</th></tr>'
            for finding in "${MEDIUM_FINDINGS[@]}"; do
                echo "        <tr class='medium'><td>$(echo "$finding" | sed 's/</\&lt;/g; s/>/\&gt;/g')</td></tr>"
            done
            echo '    </table>'
        fi
        
        # Low findings
        if [[ ${#LOW_FINDINGS[@]} -gt 0 ]]; then
            echo '    <h3>Low Findings</h3>'
            echo '    <table>'
            echo '        <tr><th>Finding</th></tr>'
            for finding in "${LOW_FINDINGS[@]}"; do
                echo "        <tr class='low'><td>$(echo "$finding" | sed 's/</\&lt;/g; s/>/\&gt;/g')</td></tr>"
            done
            echo '    </table>'
        fi
        
        # Info findings
        if [[ ${#INFO_FINDINGS[@]} -gt 0 ]]; then
            echo '    <h3>Informational</h3>'
            echo '    <table>'
            echo '        <tr><th>Finding</th></tr>'
            for finding in "${INFO_FINDINGS[@]}"; do
                echo "        <tr class='info'><td>$(echo "$finding" | sed 's/</\&lt;/g; s/>/\&gt;/g')</td></tr>"
            done
            echo '    </table>'
        fi
        
        echo '</body>'
        echo '</html>'
    } > "$html_file"
    
    echo "$html_file"
}

# Generate HTML5 Report (enhanced with charts and better styling)
generate_html5_report() {
    local html5_file="${REPORT_DIR}/security_audit_$(hostname)_$(date +%Y%m%d_%H%M%S).html"
    
    # Calculate risk score
    local risk_score=0
    risk_score=$((risk_score + ${#CRITICAL_FINDINGS[@]} * 100))
    risk_score=$((risk_score + ${#HIGH_FINDINGS[@]} * 50))
    risk_score=$((risk_score + ${#MEDIUM_FINDINGS[@]} * 20))
    risk_score=$((risk_score + ${#LOW_FINDINGS[@]} * 5))
    
    local risk_level="LOW"
    if [[ $risk_score -ge 500 ]]; then
        risk_level="CRITICAL"
    elif [[ $risk_score -ge 200 ]]; then
        risk_level="HIGH"
    elif [[ $risk_score -ge 50 ]]; then
        risk_level="MEDIUM"
    fi
    
    {
        echo '<!DOCTYPE html>'
        echo '<html lang="en">'
        echo '<head>'
        echo '    <meta charset="UTF-8">'
        echo '    <meta name="viewport" content="width=device-width, initial-scale=1.0">'
        echo '    <title>Linux Security Audit Report - '${SYSTEM_HOSTNAME}'</title>'
        echo '    <style>'
        echo '        * { margin: 0; padding: 0; box-sizing: border-box; }'
        echo '        body { font-family: "Segoe UI", Tahoma, Geneva, Verdana, sans-serif; background: #f5f5f5; padding: 20px; }'
        echo '        .container { max-width: 1200px; margin: 0 auto; background: white; border-radius: 8px; box-shadow: 0 2px 10px rgba(0,0,0,0.1); }'
        echo '        .header { background: linear-gradient(135deg, #667eea 0%, #764ba2 100%); color: white; padding: 30px; border-radius: 8px 8px 0 0; }'
        echo '        .header h1 { font-size: 2em; margin-bottom: 10px; }'
        echo '        .header .meta { opacity: 0.9; font-size: 0.9em; }'
        echo '        .content { padding: 30px; }'
        echo '        .summary-cards { display: grid; grid-template-columns: repeat(auto-fit, minmax(200px, 1fr)); gap: 20px; margin: 20px 0; }'
        echo '        .card { padding: 20px; border-radius: 8px; text-align: center; }'
        echo '        .card.critical { background: linear-gradient(135deg, #ff6b6b 0%, #ee5a5a 100%); color: white; }'
        echo '        .card.high { background: linear-gradient(135deg, #ffa502 0%, #ff7f00 100%); color: white; }'
        echo '        .card.medium { background: linear-gradient(135deg, #ffd43b 0%, #fcc419 100%); color: #333; }'
        echo '        .card.low { background: linear-gradient(135deg, #74b9ff 0%, #0984e3 100%); color: white; }'
        echo '        .card.info { background: linear-gradient(135deg, #a29bfe 0%, #6c5ce7 100%); color: white; }'
        echo '        .card .count { font-size: 2.5em; font-weight: bold; }'
        echo '        .card .label { font-size: 0.9em; opacity: 0.9; }'
        echo '        .risk-banner { padding: 20px; border-radius: 8px; text-align: center; margin: 20px 0; font-size: 1.5em; font-weight: bold; }'
        echo '        .risk-banner.critical { background: linear-gradient(135deg, #ff6b6b 0%, #c0392b 100%); color: white; }'
        echo '        .risk-banner.high { background: linear-gradient(135deg, #ffa502 0%, #d35400 100%); color: white; }'
        echo '        .risk-banner.medium { background: linear-gradient(135deg, #ffd43b 0%, #f39c12 100%); color: #333; }'
        echo '        .risk-banner.low { background: linear-gradient(135deg, #26de81 0%, #20bf6b 100%); color: white; }'
        echo '        h2 { color: #333; margin: 30px 0 15px 0; border-bottom: 2px solid #667eea; padding-bottom: 10px; }'
        echo '        .finding-item { padding: 15px; margin: 10px 0; border-radius: 5px; border-left: 4px solid; }'
        echo '        .finding-item.critical { background: #ffe5e5; border-color: #c0392b; }'
        echo '        .finding-item.high { background: #fff3e0; border-color: #d35400; }'
        echo '        .finding-item.medium { background: #fff9e6; border-color: #f39c12; }'
        echo '        .finding-item.low { background: #e3f2fd; border-color: #0984e3; }'
        echo '        .finding-item.info { background: #f5f5f5; border-color: #6c5ce7; }'
        echo '        .chart-container { margin: 20px 0; }'
        echo '        .progress-bar { height: 30px; background: #e0e0e0; border-radius: 15px; overflow: hidden; margin: 10px 0; }'
        echo '        .progress-bar-fill { height: 100%; display: flex; align-items: center; justify-content: center; color: white; font-weight: bold; }'
        echo '        .footer { background: #f8f9fa; padding: 20px; text-align: center; color: #666; border-radius: 0 0 8px 8px; }'
        echo '    </style>'
        echo '</head>'
        echo '<body>'
        echo '    <div class="container">'
        echo '        <div class="header">'
        echo '            <h1>🛡️ Linux Security Audit Report</h1>'
        echo "            <div class='meta'>"
        echo "                <p>📅 Generated: $(date '+%Y-%m-%d %H:%M:%S')</p>"
        echo "                <p>🖥️ System: ${SYSTEM_HOSTNAME}</p>"
        echo "                <p>💿 OS: ${SYSTEM_OS}</p>"
        echo "                <p>⚙️ Kernel: ${SYSTEM_KERNEL}</p>"
        echo "                <p>⏱️ Duration: ${DURATION} seconds</p>"
        echo '            </div>'
        echo '        </div>'
        echo '        <div class="content">'
        
        # Risk Level Banner
        echo "        <div class='risk-banner ${risk_level,,}'>"
        echo "            Risk Level: ${risk_level} (Score: ${risk_score})"
        echo "        </div>"
        
        # Summary Cards
        echo '        <div class="summary-cards">'
        echo "            <div class='card critical'><div class='count'>${#CRITICAL_FINDINGS[@]}</div><div class='label'>🔴 Critical</div></div>"
        echo "            <div class='card high'><div class='count'>${#HIGH_FINDINGS[@]}</div><div class='label'>🟠 High</div></div>"
        echo "            <div class='card medium'><div class='count'>${#MEDIUM_FINDINGS[@]}</div><div class='label'>🟡 Medium</div></div>"
        echo "            <div class='card low'><div class='count'>${#LOW_FINDINGS[@]}</div><div class='label'>🔵 Low</div></div>"
        echo "            <div class='card info'><div class='count'>${#INFO_FINDINGS[@]}</div><div class='label'>⚪ Info</div></div>"
        echo '        </div>'
        
        # Findings section
        echo '        <h2>📋 Detailed Findings</h2>'
        
        # Critical findings
        if [[ ${#CRITICAL_FINDINGS[@]} -gt 0 ]]; then
            echo '        <h3>🔴 Critical Findings</h3>'
            for finding in "${CRITICAL_FINDINGS[@]}"; do
                echo "        <div class='finding-item critical'>$(echo "$finding" | sed 's/</\&lt;/g; s/>/\&gt;/g')</div>"
            done
        fi
        
        # High findings
        if [[ ${#HIGH_FINDINGS[@]} -gt 0 ]]; then
            echo '        <h3>🟠 High Findings</h3>'
            for finding in "${HIGH_FINDINGS[@]}"; do
                echo "        <div class='finding-item high'>$(echo "$finding" | sed 's/</\&lt;/g; s/>/\&gt;/g')</div>"
            done
        fi
        
        # Medium findings
        if [[ ${#MEDIUM_FINDINGS[@]} -gt 0 ]]; then
            echo '        <h3>🟡 Medium Findings</h3>'
            for finding in "${MEDIUM_FINDINGS[@]}"; do
                echo "        <div class='finding-item medium'>$(echo "$finding" | sed 's/</\&lt;/g; s/>/\&gt;/g')</div>"
            done
        fi
        
        # Low findings
        if [[ ${#LOW_FINDINGS[@]} -gt 0 ]]; then
            echo '        <h3>🔵 Low Findings</h3>'
            for finding in "${LOW_FINDINGS[@]}"; do
                echo "        <div class='finding-item low'>$(echo "$finding" | sed 's/</\&lt;/g; s/>/\&gt;/g')</div>"
            done
        fi
        
        # Info findings
        if [[ ${#INFO_FINDINGS[@]} -gt 0 ]]; then
            echo '        <h3>⚪ Informational</h3>'
            for finding in "${INFO_FINDINGS[@]}"; do
                echo "        <div class='finding-item info'>$(echo "$finding" | sed 's/</\&lt;/g; s/>/\&gt;/g')</div>"
            done
        fi
        
        echo '        </div>'
        echo '        <div class="footer">'
        echo '            <p>Generated by LinSec-Audit v1.0.0</p>'
        echo '        </div>'
        echo '    </div>'
        echo '</body>'
        echo '</html>'
    } > "$html5_file"
    
    echo "$html5_file"
}

###############################################################################
# REPORT GENERATION MODULE
###############################################################################

generate_report() {
    print_section "8. GENERATING SECURITY REPORT"
    
    log_message "Generating final security report in ${REPORT_FORMAT} format"
    
    # Calculate duration
    END_TIME=$(date +%s)
    DURATION=$((END_TIME - START_TIME))
    
    # Generate report based on selected format
    case "$REPORT_FORMAT" in
        csv)
            REPORT_FILE=$(generate_csv_report)
            ;;
        json)
            REPORT_FILE=$(generate_json_report)
            ;;
        xml)
            REPORT_FILE=$(generate_xml_report)
            ;;
        html)
            REPORT_FILE=$(generate_html_report)
            ;;
        html5)
            REPORT_FILE=$(generate_html5_report)
            ;;
        *)
            # Default: TXT format
            REPORT_FILE="${REPORT_DIR}/security_audit_$(hostname)_$(date +%Y%m%d_%H%M%S).txt"
            {
        echo ""
        total_findings=$((${#CRITICAL_FINDINGS[@]} + ${#HIGH_FINDINGS[@]} + ${#MEDIUM_FINDINGS[@]} + ${#LOW_FINDINGS[@]}))
        echo "OVERVIEW"
        echo "--------"
        echo "Total Security Findings: ${total_findings}"
        echo "  ${RED}Critical: ${#CRITICAL_FINDINGS[@]}${NC}"
        echo "  ${YELLOW}High: ${#HIGH_FINDINGS[@]}${NC}"
        echo "  ${BLUE}Medium: ${#MEDIUM_FINDINGS[@]}${NC}"
        echo "  ${CYAN}Low: ${#LOW_FINDINGS[@]}${NC}"
        echo "  ${NC}Info: ${#INFO_FINDINGS[@]}"
        echo ""
        echo "Checks Passed: ${PASSED_CHECKS}"
        echo "Total Checks Run: $((PASSED_CHECKS + total_findings))"
        echo ""
        
        # Risk Level Assessment
        echo "RISK LEVEL ASSESSMENT"
        echo "---------------------"
        if [[ ${#CRITICAL_FINDINGS[@]} -gt 0 ]]; then
            echo -e "${RED}OVERALL RISK: CRITICAL${NC}"
            echo ""
            echo "Immediate action required. The system has critical vulnerabilities"
            echo "that could lead to complete system compromise."
        elif [[ ${#HIGH_FINDINGS[@]} -gt 0 ]]; then
            echo -e "${YELLOW}OVERALL RISK: HIGH${NC}"
            echo ""
            echo "Significant security risks detected. Recommended to address these"
            echo "issues within 24-48 hours to prevent potential attacks."
        elif [[ ${#MEDIUM_FINDINGS[@]} -gt 0 ]]; then
            echo -e "${BLUE}OVERALL RISK: MEDIUM${NC}"
            echo ""
            echo "Moderate security concerns found. These should be addressed"
            echo "within the next week to improve overall security posture."
        elif [[ ${#LOW_FINDINGS[@]} -gt 0 ]]; then
            echo -e "${CYAN}OVERALL RISK: LOW${NC}"
            echo ""
            echo "Minor security improvements available. Best practice"
            echo "implementations that can enhance security over time."
        else
            echo -e "${GREEN}OVERALL RISK: MINIMAL${NC}"
            echo ""
            echo "System appears to be well configured from a security perspective."
        fi
        echo ""
        
        # Top Recommendations
        echo "TOP PRIORITY ACTIONS"
        echo "--------------------"
        if [[ ${#CRITICAL_FINDINGS[@]} -gt 0 ]]; then
            echo "Critical Issues Requiring Immediate Attention:"
            for i in "${!CRITICAL_FINDINGS[@]}"; do
                if [[ $i -lt 5 ]]; then
                    echo "  $((i+1)). ${CRITICAL_FINDINGS[$i]}"
                fi
            done
            echo ""
        fi
        if [[ ${#HIGH_FINDINGS[@]} -gt 0 ]]; then
            echo "High Priority Issues:"
            for i in "${!HIGH_FINDINGS[@]}"; do
                if [[ $i -lt 5 ]]; then
                    echo "  $((i+1)). ${HIGH_FINDINGS[$i]}"
                fi
            done
            echo ""
        fi
        
        # Compliance Summary
        echo "COMPLIANCE STATUS"
        echo "-----------------"
        if [[ ${#COMPLIANCE_ISSUES[@]} -gt 0 ]]; then
            for issue in "${COMPLIANCE_ISSUES[@]}"; do
                echo "  - $issue"
            done
        else
            echo "  No compliance checks performed"
        fi
        echo ""
        
        # Quick Stats
        echo "QUICK STATS"
        echo "-----------"
        echo "  System Uptime: ${SYSTEM_UPTIME}"
        echo "  Load Average: ${SYSTEM_LOAD}"
        echo "  Running Services: $(systemctl list-units --type=service --state=running 2>/dev/null | grep -c '\.service' || echo "N/A")"
        echo "  Open Ports: $(ss -tuln 2>/dev/null | grep LISTEN | wc -l || echo "N/A")"
        echo "  Users: $(awk -F: '$3 >= 1000 && $1 != "nobody" {count++} END {print count+0}' /etc/passwd)"
        echo "  SUID Files: $(find / -perm -4000 -type f 2>/dev/null | wc -l)"
        echo "  World-Writable: $(find / -type f -perm -002 ! -path "/proc/*" ! -path "/sys/*" 2>/dev/null | wc -l)"
        echo ""
        
        echo "================================================================================"
        echo "                      DETAILED FINDINGS"
        echo "================================================================================"
        echo ""
        
        # Critical Issues
        if [[ ${#CRITICAL_FINDINGS[@]} -gt 0 ]]; then
            echo "================================================================================"
            echo "CRITICAL FINDINGS (${#CRITICAL_FINDINGS[@]})"
            echo "================================================================================"
            echo ""
            for finding in "${CRITICAL_FINDINGS[@]}"; do
                echo -e "[${RED}CRITICAL${NC}] ${finding}"
                echo ""
            done
        fi
        
        # High Issues
        if [[ ${#HIGH_FINDINGS[@]} -gt 0 ]]; then
            echo "================================================================================"
            echo "HIGH PRIORITY FINDINGS (${#HIGH_FINDINGS[@]})"
            echo "================================================================================"
            echo ""
            for finding in "${HIGH_FINDINGS[@]}"; do
                echo -e "[\033[0;33mHIGH\033[0m] ${finding}"
                echo ""
            done
        fi
        
        # Medium Issues
        if [[ ${#MEDIUM_FINDINGS[@]} -gt 0 ]]; then
            echo "================================================================================"
            echo "MEDIUM PRIORITY FINDINGS (${#MEDIUM_FINDINGS[@]})"
            echo "================================================================================"
            echo ""
            for finding in "${MEDIUM_FINDINGS[@]}"; do
                echo -e "[\033[1;33mMEDIUM\033[0m] ${finding}"
                echo ""
            done
        fi
        
        # Low Issues
        if [[ ${#LOW_FINDINGS[@]} -gt 0 ]]; then
            echo "================================================================================"
            echo "LOW PRIORITY FINDINGS (${#LOW_FINDINGS[@]})"
            echo "================================================================================"
            echo ""
            for finding in "${LOW_FINDINGS[@]}"; do
                echo -e "[\033[0;34mLOW\033[0m] ${finding}"
                echo ""
            done
        fi
        
        # Informational
        if [[ ${#INFO_FINDINGS[@]} -gt 0 ]]; then
            echo "================================================================================"
            echo "INFORMATIONAL FINDINGS (${#INFO_FINDINGS[@]})"
            echo "================================================================================"
            echo ""
            for finding in "${INFO_FINDINGS[@]}"; do
                echo -e "[\033[0;37mINFO\033[0m] ${finding}"
                echo ""
            done
        fi
        
        # Compliance Status
        echo "================================================================================"
        echo "COMPLIANCE STATUS"
        echo "================================================================================"
        echo ""
        for compliance in "${COMPLIANCE_ISSUES[@]}"; do
            echo "  • ${compliance}"
        done
        echo ""
        
        # Recommendations
        echo "================================================================================"
        echo "RECOMMENDATIONS"
        echo "================================================================================"
        echo ""
        
        if [[ ${#CRITICAL_FINDINGS[@]} -gt 0 ]]; then
            echo "IMMEDIATE ACTIONS REQUIRED:"
            echo "  1. Address all critical findings immediately"
            echo "  2. Review user accounts and disable unnecessary access"
            echo "  3. Apply security patches and updates"
            echo "  4. Enable and configure firewall"
            echo ""
        fi
        
        if [[ ${#HIGH_FINDINGS[@]} -gt 0 ]]; then
            echo "HIGH PRIORITY ACTIONS:"
            echo "  1. Review and harden SSH configuration"
            echo "  2. Implement password policies"
            echo "  3. Review sudo access"
            echo "  4. Enable audit logging"
            echo ""
        fi
        
        if [[ ${#MEDIUM_FINDINGS[@]} -gt 0 ]]; then
            echo "MEDIUM PRIORITY ACTIONS:"
            echo "  1. Implement file permissions review"
            echo "  2. Configure kernel parameters"
            echo "  3. Review running services"
            echo "  4. Implement monitoring"
            echo ""
        fi
        
        echo "================================================================================"
        echo "                         END OF SECURITY AUDIT REPORT"
        echo "================================================================================"
        
    } > "$REPORT_FILE"
            ;;
    esac
    
    echo -e "${GREEN}[✓]${NC} Report generated: ${REPORT_FILE}"
    
    # Also print summary to console
    print_summary
}

print_summary() {
    print_section "AUDIT SUMMARY"
    
    total_findings=$((${#CRITICAL_FINDINGS[@]} + ${#HIGH_FINDINGS[@]} + ${#MEDIUM_FINDINGS[@]} + ${#LOW_FINDINGS[@]}))
    
    echo ""
    echo -e "  ${BOLD}Total Findings:${NC} ${total_findings}"
    echo ""
    echo -e "  ${RED}🔴 Critical:${NC}   ${#CRITICAL_FINDINGS[@]}"
    echo -e "  ${YELLOW}🟠 High:${NC}     ${#HIGH_FINDINGS[@]}"
    echo -e "  ${BLUE}🟡 Medium:${NC}   ${#MEDIUM_FINDINGS[@]}"
    echo -e "  ${CYAN}🔵 Low:${NC}      ${#LOW_FINDINGS[@]}"
    echo -e "  ${GRAY}⚪ Info:${NC}      ${#INFO_FINDINGS[@]}"
    echo ""
    
    if [[ ${#CRITICAL_FINDINGS[@]} -gt 0 ]]; then
        echo -e "  ${RED}OVERALL RISK: CRITICAL${NC}"
    elif [[ ${#HIGH_FINDINGS[@]} -gt 0 ]]; then
        echo -e "  ${YELLOW}OVERALL RISK: HIGH${NC}"
    elif [[ ${#MEDIUM_FINDINGS[@]} -gt 0 ]]; then
        echo -e "  ${BLUE}OVERALL RISK: MEDIUM${NC}"
    elif [[ ${#LOW_FINDINGS[@]} -gt 0 ]]; then
        echo -e "  ${CYAN}OVERALL RISK: LOW${NC}"
    else
        echo -e "  ${GREEN}OVERALL RISK: MINIMAL${NC}"
    fi
    
    echo ""
    echo -e "  ${GREEN}Checks Passed:${NC} ${PASSED_CHECKS}"
    echo ""
}

###############################################################################
# MAIN EXECUTION
###############################################################################

main() {
    # Parse command line arguments
    parse_arguments "$@"
    
    # Check if running as root
    check_root
    
    # Setup directories
    setup_directories
    
    # Print banner
    print_banner
    
    # Get system info
    get_system_info
    
    # Initialize scan start time
    SCAN_START_TIME=$(date +%s)
    
    if [[ "$QUIET_MODE" != "true" ]]; then
        echo -e "${CYAN}[*] Starting Linux Security Audit...${NC}"
        echo -e "${CYAN}[*] This may take several minutes...${NC}"
        echo ""
        
        # Print progress header
        echo -e "${CYAN}┌───────────────────────────────────────────────────────────────────────────┐${NC}"
        echo -e "${CYAN}│${NC}  ${GREEN}LinSec-Audit Security Scanner${NC} - Progress View                    ${CYAN}│${NC}"
        echo -e "${CYAN}└───────────────────────────────────────────────────────────────────────────┘${NC}"
        echo ""
    fi
    
    # Initialize log
    log_message "=== Linux Security Audit Started ==="
    
    # Progress tracking
    TOTAL_MODULES=15
    CURRENT_MODULE=0
    
    # Run all scan modules with progress
    if [[ "$QUIET_MODE" != "true" ]]; then
        echo -e "${CYAN}Scan Progress:${NC}"
    fi
    
    # Module 1: System Information
    if should_run_module 1 && ! should_skip_module 1; then
        CURRENT_MODULE=1; show_progress $CURRENT_MODULE $TOTAL_MODULES "System Information"; scan_system_info
    fi
    
    # Module 2: User & Authentication
    if should_run_module 2 && ! should_skip_module 2; then
        CURRENT_MODULE=2; show_progress $CURRENT_MODULE $TOTAL_MODULES "User & Authentication"; scan_user_auth
    fi
    
    # Module 3: Network Security
    if should_run_module 3 && ! should_skip_module 3; then
        CURRENT_MODULE=3; show_progress $CURRENT_MODULE $TOTAL_MODULES "Network Security"; scan_network_security
    fi
    
    # Module 4: Configuration Files
    if should_run_module 4 && ! should_skip_module 4; then
        CURRENT_MODULE=4; show_progress $CURRENT_MODULE $TOTAL_MODULES "Configuration Files"; scan_config_files
    fi
    
    # Module 5: Vulnerability Detection
    if should_run_module 5 && ! should_skip_module 5; then
        CURRENT_MODULE=5; show_progress $CURRENT_MODULE $TOTAL_MODULES "Vulnerability Detection"; scan_vulnerabilities
    fi
    
    # Module 6: Compliance Checking
    if should_run_module 6 && ! should_skip_module 6; then
        CURRENT_MODULE=6; show_progress $CURRENT_MODULE $TOTAL_MODULES "Compliance Checking"; scan_compliance
    fi
    
    # Module 7: Threat Detection
    if should_run_module 7 && ! should_skip_module 7; then
        CURRENT_MODULE=7; show_progress $CURRENT_MODULE $TOTAL_MODULES "Threat Detection"; scan_threats
    fi
    
    # Module 8: Web Server Security
    if should_run_module 8 && ! should_skip_module 8; then
        CURRENT_MODULE=8; show_progress $CURRENT_MODULE $TOTAL_MODULES "Web Server Security"; scan_web_servers
    fi
    
    # Module 9: Database Security
    if should_run_module 9 && ! should_skip_module 9; then
        CURRENT_MODULE=9; show_progress $CURRENT_MODULE $TOTAL_MODULES "Database Security"; scan_database_security
    fi
    
    # Module 10: Container Security
    if should_run_module 10 && ! should_skip_module 10; then
        CURRENT_MODULE=10; show_progress $CURRENT_MODULE $TOTAL_MODULES "Container Security"; scan_container_security
    fi
    
    # Module 11: SSL/TLS Security
    if should_run_module 11 && ! should_skip_module 11; then
        CURRENT_MODULE=11; show_progress $CURRENT_MODULE $TOTAL_MODULES "SSL/TLS Security"; scan_ssl_tls
    fi
    
    # Module 12: Malware Detection
    if should_run_module 12 && ! should_skip_module 12; then
        CURRENT_MODULE=12; show_progress $CURRENT_MODULE $TOTAL_MODULES "Malware Detection"; scan_malware
    fi
    
    # Module 13: Memory Security
    if should_run_module 13 && ! should_skip_module 13; then
        CURRENT_MODULE=13; show_progress $CURRENT_MODULE $TOTAL_MODULES "Memory Security"; scan_memory_security
    fi
    
    # Module 14: CIS Benchmark
    if should_run_module 14 && ! should_skip_module 14; then
        CURRENT_MODULE=14; show_progress $CURRENT_MODULE $TOTAL_MODULES "CIS Benchmark"; scan_cis_full_benchmark
    fi
    
    # Module 15: Report Generation
    CURRENT_MODULE=15; show_progress $CURRENT_MODULE $TOTAL_MODULES "Generating Report"; generate_report
    
    log_message "=== Linux Security Audit Completed ==="
    
    if [[ "$QUIET_MODE" != "true" ]]; then
        echo ""
        echo -e "${GREEN}╔═══════════════════════════════════════════════════════════════════════╗${NC}"
        echo -e "${GREEN}║           Security audit completed successfully!                      ║${NC}"
        echo -e "${GREEN}╚═══════════════════════════════════════════════════════════════════════╝${NC}"
        echo ""
    else
        echo ""
        echo "Security audit completed."
    fi
}

# Run main function
scan_web_servers() {
    print_section "9. WEB SERVER SECURITY"
    
    log_message "Starting web server security scan"
    
    scan_apache_config
    scan_nginx_config
    scan_web_sensitive_files
    
    log_message "Web server security scan completed"
}

scan_apache_config() {
    echo ""
    echo -e "${YELLOW}  [*] Analyzing Apache configuration...${NC}"
    
    if command_exists apache2; then
        apache_conf="/etc/apache2/apache2.conf"
    elif command_exists httpd; then
        apache_conf="/etc/httpd/conf/httpd.conf"
    fi
    
    if [[ -f "$apache_conf" ]]; then
        apache_version=$(apache2 -v 2>/dev/null | head -1 || httpd -v 2>/dev/null | head -1)
        echo -e "    ${CYAN}[i]${NC} Apache: $apache_version"
        
        if grep -q "ServerTokens Prod" "$apache_conf" 2>/dev/null; then
            echo -e "    ${GREEN}[✓]${NC} ServerTokens set to Prod (secure)"
            ((PASSED_CHECKS++))
        else
            add_finding "MEDIUM" "Apache" "ServerTokens not set to Prod" "Set ServerTokens Prod in Apache config"
            echo -e "    ${YELLOW}[!]${NC} ServerTokens not hardened"
        fi
        
        if grep -q "ServerSignature Off" "$apache_conf" 2>/dev/null; then
            echo -e "    ${GREEN}[✓]${NC} ServerSignature disabled"
            ((PASSED_CHECKS++))
        else
            add_finding "MEDIUM" "Apache" "ServerSignature enabled" "Set ServerSignature Off"
            echo -e "    ${YELLOW}[!]${NC} ServerSignature enabled"
        fi
        
        if grep -q "Options -Indexes" "$apache_conf" 2>/dev/null; then
            echo -e "    ${GREEN}[✓]${NC} Directory listing disabled"
            ((PASSED_CHECKS++))
        else
            add_finding "MEDIUM" "Apache" "Directory listing may be enabled" "Set Options -Indexes"
            echo -e "    ${YELLOW}[!]${NC} Directory listing may be enabled"
        fi
    else
        echo -e "    ${CYAN}[i]${NC} Apache not installed"
    fi
}

scan_nginx_config() {
    echo ""
    echo -e "${YELLOW}  [*] Analyzing Nginx configuration...${NC}"
    
    if command_exists nginx; then
        nginx_conf="/etc/nginx/nginx.conf"
        
        if [[ -f "$nginx_conf" ]]; then
            nginx_version=$(nginx -v 2>&1)
            echo -e "    ${CYAN}[i]${NC} Nginx: $nginx_version"
            
            if grep -q "server_tokens off" "$nginx_conf" 2>/dev/null; then
                echo -e "    ${GREEN}[✓]${NC} server_tokens disabled"
                ((PASSED_CHECKS++))
            else
                add_finding "MEDIUM" "Nginx" "server_tokens not disabled" "Add 'server_tokens off;' to nginx.conf"
                echo -e "    ${YELLOW}[!]${NC} server_tokens not disabled"
            fi
            
            if grep -q "ssl_protocols TLSv1.2 TLSv1.3" "$nginx_conf" 2>/dev/null; then
                echo -e "    ${GREEN}[✓]${NC} Strong SSL protocols configured"
                ((PASSED_CHECKS++))
            elif grep -q "ssl_protocols" "$nginx_conf" 2>/dev/null; then
                add_finding "MEDIUM" "Nginx" "SSL protocols may not be optimal" "Use TLSv1.2 and TLSv1.3 only"
                echo -e "    ${YELLOW}[!]${NC} SSL protocols should be updated"
            fi
            
            if grep -q "add_header X-Frame-Options" "$nginx_conf" 2>/dev/null; then
                echo -e "    ${GREEN}[✓]${NC} X-Frame-Options header configured"
                ((PASSED_CHECKS++))
            else
                add_finding "LOW" "Nginx" "X-Frame-Options header not set" "Add X-Frame-Options header"
                echo -e "    ${YELLOW}[!]${NC} X-Frame-Options not configured"
            fi
        fi
    else
        echo -e "    ${CYAN}[i]${NC} Nginx not installed"
    fi
}

scan_web_sensitive_files() {
    echo ""
    echo -e "${YELLOW}  [*] Checking for exposed web files...${NC}"
    
    backup_files=$(find /var/www -name "*.bak" -o -name "*.old" -o -name "*.tmp" 2>/dev/null | head -10)
    if [[ -n "$backup_files" ]]; then
        backup_count=$(echo "$backup_files" | wc -l)
        add_finding "HIGH" "Web" "Exposed backup files in web root: ${backup_count}" "Remove backup files from web directory"
        echo -e "    ${RED}[!]${NC} Exposed backup files: ${backup_count}"
    else
        echo -e "    ${GREEN}[✓]${NC} No exposed backup files"
        ((PASSED_CHECKS++))
    fi
    
    db_files=$(find /var/www -name "*.sql" -o -name "*.sqlite" -o -name "*.db" 2>/dev/null | head -10)
    if [[ -n "$db_files" ]]; then
        add_finding "CRITICAL" "Web" "Exposed database files found" "Remove database files from web directory immediately"
        echo -e "    ${RED}[!]${NC} Exposed database files found"
    else
        echo -e "    ${GREEN}[✓]${NC} No exposed database files"
        ((PASSED_CHECKS++))
    fi
}

###############################################################################
# DATABASE SECURITY MODULE
###############################################################################

scan_database_security() {
    print_section "10. DATABASE SECURITY"
    
    log_message "Starting database security scan"
    
    scan_mysql_security
    scan_postgresql_security
    scan_mongodb_security
    scan_redis_security
    
    log_message "Database security scan completed"
}

scan_mysql_security() {
    echo ""
    echo -e "${YELLOW}  [*] Analyzing MySQL/MariaDB security...${NC}"
    
    if command_exists mysql; then
        mysql_version=$(mysql --version 2>/dev/null)
        echo -e "    ${CYAN}[i]${NC} MySQL: $mysql_version"
        
        if [[ -f "/etc/mysql/my.cnf" ]]; then
            if grep -q "bind-address.*=.*127.0.0.1" "/etc/mysql/my.cnf" 2>/dev/null; then
                echo -e "    ${GREEN}[✓]${NC} MySQL bound to localhost"
                ((PASSED_CHECKS++))
            elif grep -q "bind-address.*=.*0.0.0.0" "/etc/mysql/my.cnf" 2>/dev/null; then
                add_finding "HIGH" "MySQL" "MySQL listening on all interfaces" "Bind to 127.0.0.1"
                echo -e "    ${RED}[!]${NC} MySQL listening on all interfaces"
            fi
            
            if grep -q "skip-grant-tables" "/etc/mysql/my.cnf" 2>/dev/null; then
                add_finding "CRITICAL" "MySQL" "skip-grant-tables enabled" "Disable skip-grant-tables immediately"
                echo -e "    ${RED}[!]${NC} skip-grant-tables is ENABLED"
            else
                echo -e "    ${GREEN}[✓]${NC} skip-grant-tables disabled"
                ((PASSED_CHECKS++))
            fi
        fi
        
        if [[ -d "/var/lib/mysql" ]]; then
            mysql_dir_perms=$(stat -c "%a" /var/lib/mysql 2>/dev/null)
            if [[ "$mysql_dir_perms" == "700" ]]; then
                echo -e "    ${GREEN}[✓]${NC} MySQL data directory permissions: $mysql_dir_perms"
                ((PASSED_CHECKS++))
            else
                add_finding "MEDIUM" "MySQL" "MySQL directory permissions: ${mysql_dir_perms}" "Run: chmod 700 /var/lib/mysql"
                echo -e "    ${YELLOW}[!]${NC} MySQL directory permissions: $mysql_dir_perms"
            fi
        fi
    else
        echo -e "    ${CYAN}[i]${NC} MySQL not installed"
    fi
}

scan_postgresql_security() {
    echo ""
    echo -e "${YELLOW}  [*] Analyzing PostgreSQL security...${NC}"
    
    if command_exists psql; then
        pg_version=$(psql --version 2>/dev/null)
        echo -e "    ${CYAN}[i]${NC} PostgreSQL: $pg_version"
        
        if [[ -f "/etc/postgresql/*/main/pg_hba.conf" ]]; then
            if grep -q "trust" /etc/postgresql/*/main/pg_hba.conf 2>/dev/null | grep -v "^#"; then
                add_finding "HIGH" "PostgreSQL" "Trust authentication configured" "Use md5 or scram-sha-256"
                echo -e "    ${RED}[!]${NC} Trust authentication found"
            else
                echo -e "    ${GREEN}[✓]${NC} No trust authentication"
                ((PASSED_CHECKS++))
            fi
        fi
    else
        echo -e "    ${CYAN}[i]${NC} PostgreSQL not installed"
    fi
}

scan_mongodb_security() {
    echo ""
    echo -e "${YELLOW}  [*] Analyzing MongoDB security...${NC}"
    
    if command_exists mongod; then
        echo -e "    ${CYAN}[i]${NC} MongoDB installed"
        
        if [[ -f "/etc/mongod.conf" ]]; then
            if grep -q "bindIp.*:.*127.0.0.1" "/etc/mongod.conf" 2>/dev/null; then
                echo -e "    ${GREEN}[✓]${NC} MongoDB bound to localhost"
                ((PASSED_CHECKS++))
            elif grep -q "bindIp.*:.*0.0.0.0" "/etc/mongod.conf" 2>/dev/null; then
                add_finding "HIGH" "MongoDB" "MongoDB listening on all interfaces" "Bind to 127.0.0.1"
                echo -e "    ${RED}[!]${NC} MongoDB listening on all interfaces"
            fi
            
            if grep -q "security.*authorization.*enabled" "/etc/mongod.conf" 2>/dev/null; then
                echo -e "    ${GREEN}[✓]${NC} MongoDB authentication enabled"
                ((PASSED_CHECKS++))
            else
                add_finding "CRITICAL" "MongoDB" "MongoDB authentication not enabled" "Enable authentication in mongod.conf"
                echo -e "    ${RED}[!]${NC} MongoDB authentication NOT enabled"
            fi
        fi
    else
        echo -e "    ${CYAN}[i]${NC} MongoDB not installed"
    fi
}

scan_redis_security() {
    echo ""
    echo -e "${YELLOW}  [*] Analyzing Redis security...${NC}"
    
    if command_exists redis-server; then
        echo -e "    ${CYAN}[i]${NC} Redis installed"
        
        redis_conf=""
        [[ -f "/etc/redis/redis.conf" ]] && redis_conf="/etc/redis/redis.conf"
        [[ -f "/etc/redis.conf" ]] && redis_conf="/etc/redis.conf"
        
        if [[ -n "$redis_conf" && -f "$redis_conf" ]]; then
            if grep -q "^bind.*127.0.0.1" "$redis_conf" 2>/dev/null; then
                echo -e "    ${GREEN}[✓]${NC} Redis bound to localhost"
                ((PASSED_CHECKS++))
            else
                add_finding "HIGH" "Redis" "Redis not bound to localhost" "Bind to 127.0.0.1"
                echo -e "    ${RED}[!]${NC} Redis not bound to localhost"
            fi
            
            if grep -q "protected-mode yes" "$redis_conf" 2>/dev/null; then
                echo -e "    ${GREEN}[✓]${NC} Redis protected mode enabled"
                ((PASSED_CHECKS++))
            else
                add_finding "MEDIUM" "Redis" "Redis protected mode disabled" "Enable protected-mode"
                echo -e "    ${YELLOW}[!]${NC} Redis protected mode disabled"
            fi
            
            if grep -q "^requirepass " "$redis_conf" 2>/dev/null; then
                echo -e "    ${GREEN}[✓]${NC} Redis password configured"
                ((PASSED_CHECKS++))
            else
                add_finding "HIGH" "Redis" "Redis password not set" "Set requirepass in redis.conf"
                echo -e "    ${RED}[!]${NC} Redis password NOT set"
            fi
        fi
    else
        echo -e "    ${CYAN}[i]${NC} Redis not installed"
    fi
}

###############################################################################
# CONTAINER SECURITY MODULE
###############################################################################

scan_container_security() {
    print_section "11. CONTAINER SECURITY"
    
    log_message "Starting container security scan"
    
    scan_docker_security
    scan_container_escape
    
    log_message "Container security scan completed"
}

scan_docker_security() {
    echo ""
    echo -e "${YELLOW}  [*] Analyzing Docker security...${NC}"
    
    if command_exists docker; then
        docker_version=$(docker --version 2>/dev/null)
        echo -e "    ${CYAN}[i]${NC} Docker: $docker_version"
        
        if [[ -f "/etc/docker/daemon.json" ]]; then
            echo -e "    ${GREEN}[✓]${NC} Docker daemon.json exists"
            ((PASSED_CHECKS++))
        else
            add_finding "LOW" "Docker" "Docker daemon.json not found" "Create /etc/docker/daemon.json"
            echo -e "    ${YELLOW}[!]${NC} Docker daemon.json not configured"
        fi
        
        if [[ -S /var/run/docker.sock ]]; then
            docker_sock_perms=$(stat -c "%a" /var/run/docker.sock 2>/dev/null)
            if [[ "$docker_sock_perms" == "660" ]]; then
                echo -e "    ${GREEN}[✓]${NC} Docker socket permissions: $docker_sock_perms"
                ((PASSED_CHECKS++))
            else
                add_finding "MEDIUM" "Docker" "Docker socket permissions: ${docker_sock_perms}" "Run: chmod 660 /var/run/docker.sock"
                echo -e "    ${YELLOW}[!]${NC} Docker socket permissions: $docker_sock_perms"
            fi
        fi
        
        running_containers=$(docker ps --format "{{.Names}}" 2>/dev/null | wc -l)
        echo -e "    ${CYAN}[i]${NC} Running containers: $running_containers"
        
        privileged=$(docker ps --format "{{.Names}} {{.Privileged}}" 2>/dev/null | grep "true" | wc -l)
        if [[ $privileged -gt 0 ]]; then
            add_finding "HIGH" "Docker" "Privileged containers running: ${privileged}" "Review and disable privileged mode"
            echo -e "    ${RED}[!]${NC} Privileged containers: $privileged"
        else
            echo -e "    ${GREEN}[✓]${NC} No privileged containers"
            ((PASSED_CHECKS++))
        fi
    else
        echo -e "    ${CYAN}[i]${NC} Docker not installed"
    fi
    
    if command_exists podman; then
        podman_version=$(podman --version 2>/dev/null)
        echo -e "    ${CYAN}[i]${NC} Podman: $podman_version"
    fi
}

scan_container_escape() {
    echo ""
    echo -e "${YELLOW}  [*] Checking for container escape indicators...${NC}"
    
    dangerous_caps=("CAP_SYS_ADMIN" "CAP_SYS_MODULE" "CAP_SYS_RAWIO" "CAP_NET_ADMIN")
    
    if command_exists docker; then
        for cap in "${dangerous_caps[@]}"; do
            containers_with_cap=$(docker ps -q 2>/dev/null | xargs -I {} docker inspect --format '{{.HostConfig.CapAdd}}' {} 2>/dev/null | grep "$cap" | wc -l)
            if [[ $containers_with_cap -gt 0 ]]; then
                add_finding "MEDIUM" "Container" "Containers with dangerous capability: ${cap}" "Review capabilities"
                echo -e "    ${YELLOW}[!]${NC} Containers with ${cap}: $containers_with_cap"
            fi
        done
    fi
    
    echo -e "    ${GREEN}[✓]${NC} Container escape check completed"
    ((PASSED_CHECKS++))
}

###############################################################################
# SSL/TLS CERTIFICATE MODULE
###############################################################################

scan_ssl_tls() {
    print_section "12. SSL/TLS CERTIFICATE SECURITY"
    
    log_message "Starting SSL/TLS certificate scan"
    
    scan_ssl_certificates
    scan_tls_configurations
    
    log_message "SSL/TLS certificate scan completed"
}

scan_ssl_certificates() {
    echo ""
    echo -e "${YELLOW}  [*] Checking SSL certificates...${NC}"
    
    certs=$(find /etc/ssl -name "*.crt" -o -name "*.pem" 2>/dev/null | head -20)
    cert_count=$(echo "$certs" | wc -l)
    
    echo -e "    ${CYAN}[i]${NC} SSL certificates found: $cert_count"
    
    expired_certs=0
    for cert in $certs; do
        if [[ -f "$cert" ]]; then
            expiry=$(openssl x509 -enddate -noout -in "$cert" 2>/dev/null | cut -d= -f2)
            if [[ -n "$expiry" ]]; then
                expiry_epoch=$(date -d "$expiry" +%s 2>/dev/null)
                now_epoch=$(date +%s)
                if [[ $expiry_epoch -lt $now_epoch ]]; then
                    ((expired_certs++))
                    echo -e "    ${RED}[!]${NC} Expired: $cert"
                fi
            fi
        fi
    done
    
    if [[ $expired_certs -gt 0 ]]; then
        add_finding "HIGH" "SSL" "Expired certificates: ${expired_certs}" "Renew expired certificates"
    else
        echo -e "    ${GREEN}[✓]${NC} No expired certificates"
        ((PASSED_CHECKS++))
    fi
}

scan_tls_configurations() {
    echo ""
    echo -e "${YELLOW}  [*] Checking TLS configurations...${NC}"
    
    ssh_keys=$(find /etc/ssh -name "ssh_host_*_key" 2>/dev/null)
    for key in $ssh_keys; do
        if [[ -f "$key" ]]; then
            key_perms=$(stat -c "%a" "$key" 2>/dev/null)
            if [[ "$key_perms" != "600" ]]; then
                add_finding "HIGH" "SSH" "SSH private key permissions: ${key} (${key_perms})" "Run: chmod 600 ${key}"
                echo -e "    ${RED}[!]${NC} Weak SSH key permissions: $key ($key_perms)"
            else
                echo -e "    ${GREEN}[✓]${NC} SSH key permissions: $key"
                ((PASSED_CHECKS++))
            fi
        fi
    done
    
    if [[ -f /etc/ssh/sshd_config ]]; then
        if grep -q "Ciphers.*3des\|des\|rc4" /etc/ssh/sshd_config 2>/dev/null; then
            add_finding "MEDIUM" "SSH" "Weak SSH ciphers configured" "Remove weak ciphers"
            echo -e "    ${YELLOW}[!]${NC} Weak SSH ciphers configured"
        else
            echo -e "    ${GREEN}[✓]${NC} SSH ciphers are secure"
            ((PASSED_CHECKS++))
        fi
    fi
}

###############################################################################
# MALWARE DETECTION MODULE
###############################################################################

scan_malware() {
    print_section "13. MALWARE & SUSPICIOUS FILES DETECTION"
    
    log_message "Starting malware detection scan"
    
    scan_suspicious_files
    scan_common_malware
    scan_network_connections
    
    log_message "Malware detection scan completed"
}

scan_suspicious_files() {
    echo ""
    echo -e "${YELLOW}  [*] Scanning for suspicious files...${NC}"
    
    susp_scripts=$(find /tmp /var/tmp -type f \( -name "*.sh" -o -name "*.pl" -o -name "*.py" \) 2>/dev/null | head -10)
    susp_count=$(echo "$susp_scripts" | wc -l)
    if [[ $susp_count -gt 5 ]]; then
        add_finding "MEDIUM" "Malware" "Many scripts in temp directories: ${susp_count}" "Review temp directories"
        echo -e "    ${YELLOW}[!]${NC} Scripts in temp dirs: $susp_count"
    else
        echo -e "    ${GREEN}[✓]${NC} No unusual scripts in temp"
        ((PASSED_CHECKS++))
    fi
}

scan_common_malware() {
    echo ""
    echo -e "${YELLOW}  [*] Checking for known malware signatures...${NC}"
    
    mining_patterns=("stratum+tcp" "xmrig" "cryptonight")
    for pattern in "${mining_patterns[@]}"; do
        if pgrep -f "$pattern" >/dev/null 2>&1; then
            add_finding "CRITICAL" "Malware" "Cryptomining software detected: ${pattern}" "Remove immediately"
            echo -e "    ${RED}[!]${NC} CRITICAL: Cryptomining detected: $pattern"
        fi
    done
    
    backdoor_patterns=("nc -l" "nc -e" "ncat -l" "/bin/sh -i")
    for pattern in "${backdoor_patterns[@]}"; do
        if pgrep -f "$pattern" >/dev/null 2>&1; then
            add_finding "CRITICAL" "Malware" "Possible backdoor detected: ${pattern}" "Investigate immediately"
            echo -e "    ${RED}[!]${NC} CRITICAL: Possible backdoor: $pattern"
        fi
    done
    
    crontab_wget=$(crontab -l 2>/dev/null | grep -E "wget|curl" | grep -v "^#")
    if [[ -n "$crontab_wget" ]]; then
        add_finding "HIGH" "Malware" "Crontab contains network fetch commands" "Review crontab entries"
        echo -e "    ${RED}[!]${NC} Suspicious crontab entries found"
    fi
    
    echo -e "    ${GREEN}[✓]${NC} Malware signature scan completed"
    ((PASSED_CHECKS++))
}

scan_network_connections() {
    echo ""
    echo -e "${YELLOW}  [*] Analyzing network connections...${NC}"
    
    if command_exists ss; then
        conn_count=$(ss -tn 2>/dev/null | grep ESTAB | wc -l)
        if [[ $conn_count -gt 500 ]]; then
            add_finding "MEDIUM" "Network" "High number of connections: ${conn_count}" "Investigate connection count"
            echo -e "    ${YELLOW}[!]${NC} Many connections: $conn_count"
        else
            echo -e "    ${GREEN}[✓]${NC} Connection count normal"
            ((PASSED_CHECKS++))
        fi
    fi
}

###############################################################################
# MEMORY & SYSTEM RESOURCES MODULE
###############################################################################

scan_memory_security() {
    print_section "14. MEMORY & SYSTEM RESOURCES SECURITY"
    
    log_message "Starting memory and system resources scan"
    
    scan_memory_usage
    scan_swap_security
    scan_kernel_modules
    
    log_message "Memory and system resources scan completed"
}

scan_memory_usage() {
    echo ""
    echo -e "${YELLOW}  [*] Analyzing memory usage...${NC}"
    
    mem_total=$(free -m 2>/dev/null | awk '/^Mem:/{print $2}')
    mem_used=$(free -m 2>/dev/null | awk '/^Mem:/{print $3}')
    mem_percent=$(( (mem_used * 100) / mem_total ))
    
    echo -e "    ${CYAN}[i]${NC} Memory usage: ${mem_used}MB / ${mem_total}MB (${mem_percent}%)"
    
    if [[ $mem_percent -gt 90 ]]; then
        add_finding "MEDIUM" "System" "High memory usage: ${mem_percent}%" "Investigate memory-consuming processes"
        echo -e "    ${YELLOW}[!]${NC} High memory usage: ${mem_percent}%"
    else
        echo -e "    ${GREEN}[✓]${NC} Memory usage normal"
        ((PASSED_CHECKS++))
    fi
    
    oom_kills=$(dmesg 2>/dev/null | grep -i "out of memory" | tail -5 | wc -l)
    if [[ $oom_kills -gt 0 ]]; then
        add_finding "HIGH" "System" "OOM killer activity detected: ${oom_kills}" "Add more memory or optimize"
        echo -e "    ${RED}[!]${NC} OOM kills: $oom_kills"
    fi
}

scan_swap_security() {
    echo ""
    echo -e "${YELLOW}  [*] Checking swap configuration...${NC}"
    
    swap_total=$(free -m 2>/dev/null | awk '/^Swap:/{print $2}')
    
    if [[ $swap_total -eq 0 ]]; then
        add_finding "LOW" "System" "No swap configured" "Configure swap for system stability"
        echo -e "    ${YELLOW}[!]${NC} No swap configured"
    else
        echo -e "    ${CYAN}[i]${NC} Swap configured: ${swap_total}MB"
        echo -e "    ${GREEN}[✓]${NC} Swap available"
        ((PASSED_CHECKS++))
    fi
}

scan_kernel_modules() {
    echo ""
    echo -e "${YELLOW}  [*] Checking kernel modules...${NC}"
    
    loaded_modules=$(lsmod 2>/dev/null | wc -l)
    echo -e "    ${CYAN}[i]${NC} Loaded kernel modules: $loaded_modules"
    
    suspicious_modules=("diamorphine" "reptile" "azazel" "suterusu" "adore-ng" "knark")
    for mod in "${suspicious_modules[@]}"; do
        if lsmod 2>/dev/null | grep -q "$mod"; then
            add_finding "CRITICAL" "Kernel" "Suspicious kernel module loaded: ${mod}" "Investigate immediately"
            echo -e "    ${RED}[!]${NC} CRITICAL: Rootkit module: $mod"
        fi
    done
    
    echo -e "    ${GREEN}[✓]${NC} Kernel module check completed"
    ((PASSED_CHECKS++))
}


###############################################################################
# CIS BENCHMARK COMPREHENSIVE MODULE
###############################################################################

scan_cis_full_benchmark() {
    print_section "15. CIS LINUX BENCHMARK COMPREHENSIVE CHECK"
    
    log_message "Starting comprehensive CIS Benchmark scan"
    
    cis_init_and_setup
    cis_services
    cis_network_configuration
    cis_logging_and_audit
    cis_access_control
    cis_system_maintenance
    
    log_message "CIS Benchmark scan completed"
}

cis_init_and_setup() {
    echo ""
    echo -e "${YELLOW}  [*] CIS Section 1: Initial Setup...${NC}"
    
    # 1.1 - Filesystem Configuration
    echo ""
    echo -e "${CYAN}    [-] 1.1 Filesystem Configuration${NC}"
    
    # 1.1.1 - Disable unused filesystems
    filesystem_check "cramfs" "1.1.1.1" "cramfs"
    filesystem_check "freevxfs" "1.1.1.2" "freevxfs"
    filesystem_check "jffs2" "1.1.1.3" "jffs2"  
    filesystem_check "hfs" "1.1.1.4" "hfs"
    filesystem_check "hfsplus" "1.1.1.5" "hfsplus"
    filesystem_check "udf" "1.1.1.6" "udf"
    filesystem_check "dax" "1.1.1.7" "dax"
    
    # 1.2 - Configure Software Updates
    echo ""
    echo -e "${CYAN}    [-] 1.2 Software Updates${NC}"
    
    if command_exists apt-get; then
        if [[ -f /etc/apt/apt.conf.d/90cloud-init ]]; then
            if grep -q 'APT::Get::AllowUnauthenticated "false"' /etc/apt/apt.conf.d/90cloud-init 2>/dev/null; then
                cis_pass "1.2.1" "APT authentication enabled"
            else
                cis_fail "1.2.1" "APT authentication not configured" "Configure APT to require authentication"
            fi
        else
            cis_fail "1.2.1" "APT configuration not found" "Configure APT authentication"
        fi
    fi
    
    # 1.3 - Filesystem Mounting Options
    echo ""
    echo -e "${CYAN}    [-] 1.3 Filesystem Mounting${NC}"
    
    check_tmp_nosuid "/tmp" "1.1.10" "/tmp"
    check_tmp_nosuid "/var/tmp" "1.1.11" "/var/tmp"
    check_tmp_noexec "/tmp" "1.1.14" "/tmp"
    check_tmp_noexec "/var/tmp" "1.1.15" "/var/tmp"
    
    # 1.4 - Secure Boot Settings
    echo ""
    echo -e "${CYAN}    [-] 1.4 Secure Boot Settings${NC}"
    
    if [[ -f /boot/grub/grub.cfg ]]; then
        grub_perms=$(stat -c "%a" /boot/grub/grub.cfg 2>/dev/null)
        if [[ "$grub_perms" == "600" ]]; then
            cis_pass "1.4.1" "GRUB bootloader protected"
        else
            cis_fail "1.4.1" "GRUB bootloader not protected (permissions: $grub_perms)" "Run: chmod 600 /boot/grub/grub.cfg"
        fi
    fi
    
    # 1.5 - Additional Process Hardening
    echo ""
    echo -e "${CYAN}    [-] 1.5 Process Hardening${NC}"
    
    # Core dumps
    if [[ -f /etc/security/limits.conf ]]; then
        if grep -q "\*.*hard.*core.*0" /etc/security/limits.conf 2>/dev/null; then
            cis_pass "1.5.1" "Core dumps disabled"
        else
            cis_fail "1.5.1" "Core dumps not disabled" "Add '* hard core 0' to /etc/security/limits.conf"
        fi
    fi
    
    # ASLR
    if [[ -f /etc/sysctl.conf ]]; then
        if grep -q "kernel.randomize_va_space = 2" /etc/sysctl.conf 2>/dev/null; then
            cis_pass "1.5.2" "ASLR enabled"
        else
            cis_fail "1.5.2" "ASLR not enabled" "Set kernel.randomize_va_space = 2 in /etc/sysctl.conf"
        fi
    fi
}

cis_services() {
    echo ""
    echo -e "${YELLOW}  [*] CIS Section 2: Services...${NC}"
    
    # 2.1 - inetd Services
    echo ""
    echo -e "${CYAN}    [-] 2.1 inetd Services${NC}"
    
    if command_exists xinetd; then
        xinetd_count=$(ls /etc/xinetd.d 2>/dev/null | wc -l)
        if [[ $xinetd_count -eq 0 ]]; then
            cis_pass "2.1.1" "No xinetd services configured"
        else
            cis_fail "2.1.1" "xinetd services configured: $xinetd_count" "Remove unnecessary xinetd services"
        fi
    else
        cis_pass "2.1.1" "xinetd not installed"
    fi
    
    # 2.2 - Special Purpose Services
    echo ""
    echo -e "${CYAN}    [-] 2.2 Special Purpose Services${NC}"
    
    # Chrony
    check_service_enabled "chronyd" "2.2.1.1" "Chrony"
    check_service_disabled "avahi-daemon" "2.2.3" "Avahi daemon"
    check_service_disabled "cups" "2.2.4" "CUPS"
    check_service_disabled "dhcpd" "2.2.5" "DHCP server"
    check_service_disabled "slapd" "2.2.6" "LDAP server"
    check_service_disabled "nfs" "2.2.7" "NFS"
    check_service_disabled "rpcbind" "2.2.8" "RPC"
    check_service_disabled "named" "2.2.9" "DNS server"
    check_service_disabled "vsftpd" "2.2.10" "vsftpd"
    check_service_disabled "httpd" "2.2.11" "Apache"
    check_service_disabled "nginx" "2.2.12" "Nginx"
    check_service_disabled "smb" "2.2.13" "SMB/CIFS"
    check_service_disabled "squid" "2.2.14" "Squid proxy"
    check_service_disabled "snmpd" "2.2.15" "SNMP daemon"
    check_service_disabled "rsync" "2.2.16" "rsync"
    check_service_disabled "ypserv" "2.2.17" "NIS server"
    
    # 2.3 - Service Clients
    echo ""
    echo -e "${CYAN}    [-] 2.3 Service Clients${NC}"
    
    check_rsh_client "2.3.1" "rsh client"
    check_rsh_client "2.3.2" "talk client"
    check_rsh_client "2.3.3" "telnet client"
    check_rsh_client "2.3.4" "ldap client"
}

cis_network_configuration() {
    echo ""
    echo -e "${YELLOW}  [*] CIS Section 3: Network Configuration...${NC}"
    
    # 3.1 - Network Parameters (Host Only)
    echo ""
    echo -e "${CYAN}    [-] 3.1 Network Parameters${NC}"
    
    check_sysctl "net.ipv4.ip_forward" "3.1.1" "IP forwarding" "0"
    check_sysctl "net.ipv4.conf.all.send_redirects" "3.1.2" "Send redirects" "0"
    check_sysctl "net.ipv4.conf.default.send_redirects" "3.1.3" "Default send redirects" "0"
    
    # 3.2 - Network Parameters (Host and Router)
    echo ""
    echo -e "${CYAN}    [-] 3.2 Network Parameters (Router)${NC}"
    
    check_sysctl "net.ipv4.conf.all.accept_source_route" "3.2.1" "Source routing" "0"
    check_sysctl "net.ipv4.conf.default.accept_source_route" "3.2.2" "Default source routing" "0"
    check_sysctl "net.ipv4.conf.all.accept_redirects" "3.2.3" "ICMP redirects" "0"
    check_sysctl "net.ipv4.conf.default.accept_redirects" "3.2.4" "Default ICMP redirects" "0"
    check_sysctl "net.ipv4.conf.all.secure_redirects" "3.2.5" "Secure redirects" "0"
    check_sysctl "net.ipv4.conf.default.secure_redirects" "3.2.6" "Default secure redirects" "0"
    
    # 3.3 - Network Parameters
    echo ""
    echo -e "${CYAN}    [-] 3.3 Network Protections${NC}"
    
    check_sysctl "net.ipv4.icmp_echo_ignore_broadcasts" "3.3.1" "ICMP broadcast" "1"
    check_sysctl "net.ipv4.icmp_ignore_bogus_error_responses" "3.3.2" "ICMP bogus" "1"
    check_sysctl "net.ipv4.tcp_syncookies" "3.3.3" "SYN cookies" "1"
    check_sysctl "net.ipv4.conf.all.rp_filter" "3.3.4" "Reverse path filter" "1"
    check_sysctl "net.ipv4.conf.default.rp_filter" "3.3.5" "Default rp_filter" "1"
    
    # 3.4 - Uncommon Network Protocols
    echo ""
    echo -e "${CYAN}    [-] 3.4 Uncommon Protocols${NC}"
    
    filesystem_check "dccp" "3.4.1" "DCCP"
    filesystem_check "sctp" "3.4.2" "SCTP"
    filesystem_check "rds" "3.4.3" "RDS"
    filesystem_check "tipc" "3.4.4" "TIPC"
    
    # 3.5 - Firewall Configuration
    echo ""
    echo -e "${CYAN}    [-] 3.5 Firewall Configuration${NC}"
    
    if command_exists iptables; then
        iptables_rules=$(iptables -L -n 2>/dev/null | grep -c "^Chain")
        if [[ $iptables_rules -gt 0 ]]; then
            cis_pass "3.5.1" "iptables configured"
            
            # Check default policy
            input_policy=$(iptables -L INPUT 2>/dev/null | head -3 | grep "Policy" | awk '{print $3}')
            if [[ "$input_policy" == "DROP" ]]; then
                cis_pass "3.5.1.1" "Default INPUT policy DROP"
            else
                cis_fail "3.5.1.1" "Default INPUT policy: $input_policy" "Set iptables -P INPUT DROP"
            fi
        else
            cis_fail "3.5.1" "iptables not configured" "Configure iptables rules"
        fi
    fi
    
    if command_exists ufw; then
        ufw_status=$(ufw status 2>/dev/null | head -1)
        if echo "$ufw_status" | grep -q "Status: active"; then
            cis_pass "3.5.2" "UFW firewall active"
        else
            cis_fail "3.5.2" "UFW not active" "Enable UFW: ufw enable"
        fi
    fi
}

cis_logging_and_audit() {
    echo ""
    echo -e "${YELLOW}  [*] CIS Section 4: Logging and Audit...${NC}"
    
    # 4.1 - Configure System Accounting (auditd)
    echo ""
    echo -e "${CYAN}    [-] 4.1 System Accounting${NC}"
    
    if command_exists auditd; then
        cis_pass "4.1.1" "auditd installed"
        
        if [[ -f /etc/audit/auditd.conf ]]; then
            if grep -q "disk_full_action = SYSLOG" /etc/audit/auditd.conf 2>/dev/null; then
                cis_pass "4.1.1.2" "auditd disk full action configured"
            else
                cis_fail "4.1.1.2" "auditd disk full action not set" "Set disk_full_action = SYSLOG"
            fi
            
            if grep -q "max_log_file_action = KEEP_LOGS" /etc/audit/auditd.conf 2>/dev/null; then
                cis_pass "4.1.1.3" "auditd max log action configured"
            else
                cis_fail "4.1.1.3" "auditd max log action not set" "Set max_log_file_action = KEEP_LOGS"
            fi
        fi
        
        if [[ -f /etc/audit/rules.d/audit.rules ]]; then
            cis_pass "4.1.2" "audit rules configured"
        else
            cis_fail "4.1.2" "audit rules not configured" "Create /etc/audit/rules.d/audit.rules"
        fi
    else
        cis_fail "4.1.1" "auditd not installed" "Install and configure auditd"
    fi
    
    # 4.2 - Configure Logging
    echo ""
    echo -e "${CYAN}    [-] 4.2 System Logging${NC}"
    
    if command_exists rsyslog; then
        cis_pass "4.2.1" "rsyslog installed"
        
        if [[ -f /etc/rsyslog.conf ]]; then
            if grep -q "^*.*[^#]" /etc/rsyslog.conf 2>/dev/null | grep -q "@"; then
                cis_pass "4.2.1.1" "rsyslog remote logging configured"
            else
                cis_fail "4.2.1.1" "rsyslog remote logging not configured" "Configure remote logging"
            fi
        fi
        
        if [[ -d /var/log ]]; then
            log_perms=$(stat -c "%a" /var/log 2>/dev/null)
            if [[ "$log_perms" == "755" || "$log_perms" == "750" ]]; then
                cis_pass "4.2.3" "/var/log permissions correct"
            else
                cis_fail "4.2.3" "/var/log permissions: $log_perms" "Set permissions to 755"
            fi
        fi
    else
        cis_fail "4.2.1" "rsyslog not installed" "Install rsyslog"
    fi
    
    # Check log files
    check_log_file "/var/log/messages" "4.2.4" "/var/log/messages"
    check_log_file "/var/log/secure" "4.2.5" "/var/log/secure"
    check_log_file "/var/log/maillog" "4.2.6" "/var/log/maillog"
    check_log_file "/var/log/cron" "4.2.7" "/var/log/cron"
}

cis_access_control() {
    echo ""
    echo -e "${YELLOW}  [*] CIS Section 5: Access Control...${NC}"
    
    # 5.1 - Configure cron
    echo ""
    echo -e "${CYAN}    [-] 5.1 Cron Configuration${NC}"
    
    check_cron_perms "/etc/crontab" "5.1.1" "crontab"
    check_cron_perms "/etc/cron.d" "5.1.2" "cron.d"
    check_cron_perms "/etc/cron.daily" "5.1.3" "cron.daily"
    check_cron_perms "/etc/cron.weekly" "5.1.4" "cron.weekly"
    check_cron_perms "/etc/cron.monthly" "5.1.5" "cron.monthly"
    
    if [[ -f /etc/cron.deny ]]; then
        cis_fail "5.1.6" "/etc/cron.deny exists" "Remove /etc/cron.deny, use /etc/cron.allow"
    else
        cis_pass "5.1.6" "No /etc/cron.deny"
    fi
    
    # 5.2 - SSH Configuration
    echo ""
    echo -e "${CYAN}    [-] 5.2 SSH Configuration${NC}"
    
    if [[ -f /etc/ssh/sshd_config ]]; then
        check_ssh_option "Protocol" "5.2.1" "Protocol 2"
        check_ssh_option "LogLevel" "5.2.2" "LogLevel INFO"
        check_ssh_option "PermitRootLogin" "5.2.7" "PermitRootLogin no"
        check_ssh_option "PubkeyAuthentication" "5.2.10" "PubkeyAuthentication yes"
        check_ssh_option "PasswordAuthentication" "5.2.11" "PasswordAuthentication no"
        check_ssh_option "PermitEmptyPasswords" "5.2.12" "PermitEmptyPasswords no"
        check_ssh_option "PermitUserEnvironment" "5.2.13" "PermitUserEnvironment no"
        check_ssh_option "ClientAliveInterval" "5.2.14" "ClientAliveInterval 300"
        check_ssh_option "ClientAliveCountMax" "5.2.15" "ClientAliveCountMax 0"
        check_ssh_option "Banner" "5.2.16" "Banner /etc/issue.net"
    fi
    
    # 5.3 - PAM Configuration
    echo ""
    echo -e "${CYAN}    [-] 5.3 PAM Configuration${NC}"
    
    if [[ -f /etc/pam.d/common-auth ]]; then
        if grep -q "pam_faillock.so" /etc/pam.d/common-auth 2>/dev/null; then
            cis_pass "5.3.1" "Account lockout configured"
        else
            cis_fail "5.3.1" "Account lockout not configured" "Configure pam_faillock"
        fi
        
        if grep -q "pam_pwquality.so\|pam_cracklib" /etc/pam.d/common-auth 2>/dev/null; then
            cis_pass "5.3.2" "Password quality configured"
        else
            cis_fail "5.3.2" "Password quality not configured" "Configure pam_pwquality"
        fi
    fi
    
    # 5.4 - User Accounts
    echo ""
    echo -e "${CYAN}    [-] 5.4 User Accounts${NC}"
    
    # Check for UID 0 besides root
    uid_zero=$(awk -F: '($3 == 0 && $1 != "root") {print $1}' /etc/passwd 2>/dev/null)
    if [[ -z "$uid_zero" ]]; then
        cis_pass "5.4.1" "No additional UID 0 accounts"
    else
        cis_fail "5.4.1" "Additional UID 0 accounts: $uid_zero" "Remove or lock UID 0 accounts"
    fi
    
    # Check for empty passwords
    empty_pwd=$(awk -F: '($2 == "") {print $1}' /etc/passwd 2>/dev/null)
    if [[ -z "$empty_pwd" ]]; then
        cis_pass "5.4.2" "No accounts with empty passwords"
    else
        cis_fail "5.4.2" "Accounts with empty passwords: $empty_pwd" "Set passwords immediately"
    fi
    
    # Check .rhosts files
    rhosts_count=$(find /home -name ".rhosts" 2>/dev/null | wc -l)
    if [[ $rhosts_count -eq 0 ]]; then
        cis_pass "5.5.1" "No .rhosts files found"
    else
        cis_fail "5.5.1" ".rhosts files found: $rhosts_count" "Remove .rhosts files"
    fi
    
    # Check groups.conf
    if [[ -f /etc/security/group.conf ]]; then
        cis_pass "5.6" "group.conf exists"
    fi
}

cis_system_maintenance() {
    echo ""
    echo -e "${YELLOW}  [*] CIS Section 6: System Maintenance...${NC}"
    
    # 6.1 - System File Permissions
    echo ""
    echo -e "${CYAN}    [-] 6.1 System File Permissions${NC}"
    
    check_file_perms "/etc/passwd" "6.1.1" "644"
    check_file_perms "/etc/shadow" "6.1.2" "640"
    check_file_perms "/etc/group" "6.1.3" "644"
    check_file_perms "/etc/gshadow" "6.1.4" "640"
    check_file_perms "/etc/passwd-" "6.1.5" "644"
    check_file_perms "/etc/shadow-" "6.1.6" "640"
    check_file_perms "/etc/group-" "6.1.7" "644"
    check_file_perms "/etc/gshadow-" "6.1.8" "640"
    
    # 6.2 - User and Group Settings
    echo ""
    echo -e "${CYAN}    [-] 6.2 User and Group Settings${NC}"
    
    # Password hashing
    if [[ -f /etc/login.defs ]]; then
        if grep -q "ENCRYPT_METHOD SHA512" /etc/login.defs 2>/dev/null; then
            cis_pass "6.2.1" "SHA512 password hashing"
        else
            cis_fail "6.2.1" "Password hashing not SHA512" "Set ENCRYPT_METHOD SHA512"
        fi
    fi
    
    # Default umask
    if [[ -f /etc/login.defs ]]; then
        if grep -q "UMASK.*027" /etc/login.defs 2>/dev/null; then
            cis_pass "6.2.2" "Default umask 027"
        else
            cis_fail "6.2.2" "Default umask not 027" "Set UMASK 027 in /etc/login.defs"
        fi
    fi
    
    # Default user shell timeout
    if [[ -f /etc/profile ]]; then
        if grep -q "TMOUT" /etc/profile 2>/dev/null; then
            cis_pass "6.2.3" "Shell timeout configured"
        else
            cis_fail "6.2.3" "Shell timeout not configured" "Set TMOUT=900 in /etc/profile"
        fi
    fi
}

# Helper functions for CIS checks
filesystem_check() {
    local fs=$1
    local cis_id=$2
    local cis_name=$3
    
    if grep -q "^install $fs /bin/true" /etc/modprobe.d/* 2>/dev/null || \
       grep -q "^install $fs /bin/true" /etc/modprobe.conf 2>/dev/null; then
        cis_pass "$cis_id" "$cis_name disabled"
    else
        cis_fail "$cis_id" "$cis_name not disabled" "Add 'install $fs /bin/true' to /etc/modprobe.d/"
    fi
}

check_tmp_nosuid() {
    local path=$1
    local cis_id=$2
    local name=$3
    
    if mount | grep -q "$path"; then
        if mount | grep "$path" | grep -q "nosuid"; then
            cis_pass "$cis_id" "$name has nosuid"
        else
            cis_fail "$cis_id" "$name missing nosuid option" "Add nosuid to $path mount options"
        fi
    else
        cis_info "$cis_id" "$name not mounted separately"
    fi
}

check_tmp_noexec() {
    local path=$1
    local cis_id=$2
    local name=$3
    
    if mount | grep -q "$path"; then
        if mount | grep "$path" | grep -q "noexec"; then
            cis_pass "$cis_id" "$name has noexec"
        else
            cis_fail "$cis_id" "$name missing noexec option" "Add noexec to $path mount options"
        fi
    fi
}

check_service_enabled() {
    local service=$1
    local cis_id=$2
    local cis_name=$3
    
    if systemctl is-enabled "$service" 2>/dev/null | grep -q "enabled"; then
        cis_fail "$cis_id" "$cis_name is enabled" "Disable: systemctl disable $service"
    else
        cis_pass "$cis_id" "$cis_name is disabled"
    fi
}

check_service_disabled() {
    local service=$1
    local cis_id=$2
    local cis_name=$3
    
    if systemctl is-enabled "$service" 2>/dev/null | grep -q "enabled"; then
        cis_fail "$cis_id" "$cis_name is enabled" "Disable: systemctl disable $service"
    else
        cis_pass "$cis_id" "$cis_name is disabled"
    fi
}

check_rsh_client() {
    local cis_id=$1
    local cis_name=$2
    
    if command -v "$cis_name" >/dev/null 2>&1; then
        cis_fail "$cis_id" "$cis_name is installed" "Remove $cis_name package"
    else
        cis_pass "$cis_id" "$cis_name is not installed"
    fi
}

check_sysctl() {
    local param=$1
    local cis_id=$2
    local cis_name=$3
    local expected=$4
    
    current=$(sysctl -n "$param" 2>/dev/null)
    if [[ "$current" == "$expected" ]]; then
        cis_pass "$cis_id" "$cis_name = $current"
    else
        cis_fail "$cis_id" "$cis_name = $current (expected: $expected)" "Set $param = $expected"
    fi
}

check_log_file() {
    local file=$1
    local cis_id=$2
    local cis_name=$3
    
    if [[ -f "$file" ]]; then
        perms=$(stat -c "%a" "$file" 2>/dev/null)
        if [[ "$perms" == "600" || "$perms" == "640" ]]; then
            cis_pass "$cis_id" "$cis_name permissions: $perms"
        else
            cis_fail "$cis_id" "$cis_name permissions: $perms (expected: 600 or 640)" "Run: chmod 600 $file"
        fi
    else
        cis_info "$cis_id" "$cis_name not found"
    fi
}

check_cron_perms() {
    local file=$1
    local cis_id=$2
    local cis_name=$3
    
    if [[ -e "$file" ]]; then
        perms=$(stat -c "%a" "$file" 2>/dev/null)
        if [[ "$file" == "/etc/crontab" ]]; then
            expected="600"
        else
            expected="700"
        fi
        
        if [[ "$perms" == "$expected" ]]; then
            cis_pass "$cis_id" "$cis_name: $perms"
        else
            cis_fail "$cis_id" "$cis_name: $perms (expected: $expected)" "Run: chmod $expected $file"
        fi
    fi
}

check_ssh_option() {
    local option=$1
    local cis_id=$2
    local cis_name=$3
    
    if [[ -f /etc/ssh/sshd_config ]]; then
        if grep -q "^$option" /etc/ssh/sshd_config 2>/dev/null; then
            value=$(grep "^$option" /etc/ssh/sshd_config | awk '{print $2}')
            if echo "$cis_name" | grep -q "$value"; then
                cis_pass "$cis_id" "$option = $value"
            else
                cis_fail "$cis_id" "$option = $value (expected: $value)" "Set $option $value in sshd_config"
            fi
        else
            cis_fail "$cis_id" "$option not configured" "Add $option $cis_name to sshd_config"
        fi
    fi
}

check_file_perms() {
    local file=$1
    local cis_id=$2
    local expected=$3
    
    if [[ -f "$file" ]]; then
        perms=$(stat -c "%a" "$file" 2>/dev/null)
        if [[ "$perms" == "$expected" ]]; then
            cis_pass "$cis_id" "$file: $perms"
        else
            cis_fail "$cis_id" "$file: $perms (expected: $expected)" "Run: chmod $expected $file"
        fi
    fi
}

cis_pass() {
    local cis_id=$1
    local message=$2
    echo -e "    ${GREEN}[✓]${NC} CIS $cis_id: $message"
    ((PASSED_CHECKS++))
}

cis_fail() {
    local cis_id=$1
    local message=$2
    local remediation=$3
    echo -e "    ${RED}[✗]${NC} CIS $cis_id: $message"
    add_finding "HIGH" "CIS-Benchmark" "CIS $cis_id: $message" "$remediation"
}

cis_info() {
    local cis_id=$1
    local message=$2
    echo -e "    ${CYAN}[i]${NC} CIS $cis_id: $message"
}

main "$@"
