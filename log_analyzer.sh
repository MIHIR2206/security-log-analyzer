 #!/bin/bash
# ======= CONFIGURATION =======
LOG_FILE="/var/log/auth.log"
ALERT_FILE="suspicious_ips.txt"
HASH_FILE="log_hash.txt"
THRESHOLD=5   # Failed login attempts to trigger alert
# ==============================

# ======= COLOR CODES =======
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[1;34m'
NC='\033[0m' # No Color
# ===========================

echo -e "${BLUE}===== SECURITY LOG ANALYZER v3.0 =====${NC}"
date
echo "Analyzing log file: $LOG_FILE"
echo

# 1️⃣ INTEGRITY CHECK – Detect log tampering
echo -e "${YELLOW}[STEP 1] Checking log file integrity...${NC}"

if [ -f "$HASH_FILE" ]; then
    OLD_HASH=$(cat "$HASH_FILE")
    NEW_HASH=$(sha256sum "$LOG_FILE" | awk '{print $1}')
    if [ "$OLD_HASH" != "$NEW_HASH" ]; then
        echo -e "${RED}[!] ALERT: Log integrity compromised! File hash mismatch detected.${NC}"
    else
        echo -e "${GREEN}[OK] Log file integrity verified.${NC}"
    fi
else
    echo -e "${YELLOW}[+] Creating baseline hash for future integrity checks.${NC}"
    sha256sum "$LOG_FILE" | awk '{print $1}' > "$HASH_FILE"
fi
echo
2️⃣ FAILED LOGIN ATTEMPTS
echo -e "${YELLOW}[STEP 2] Counting failed login attempts...${NC}"
TOTAL_FAILED=$(grep -c "Failed password" "$LOG_FILE")
echo -e "${GREEN}Total Failed Login Attempts: $TOTAL_FAILED${NC}"
echo

# 3️⃣ INTRUSION DETECTION – Detect brute-force IPs
echo -e "${YELLOW}[STEP 3] Detecting suspicious IPs (brute-force attempts)...${NC}"

# Extract IPs from failed login lines using regex
grep "Failed password" "$LOG_FILE" | grep -oE '([0-9]{1,3}\.){3}[0-9]{1,3}' | \
sort | uniq -c | awk -v t=$THRESHOLD '$1 > t {print $2 " - " $1 " attempts"}' > "$ALERT_FILE"

if [ -s "$ALERT_FILE" ]; then
    echo -e "${RED}Suspicious IPs (Potential Intrusion Sources):${NC}"
    cat "$ALERT_FILE"
    echo
    echo -e "${RED}[!] ALERT: Potential intrusion detected! $(wc -l < $ALERT_FILE) suspicious IPs logged.${NC}"
else
    echo -e "${GREEN}No suspicious IP activity detected.${NC}"
fi
echo

# 4️⃣ RECENT SUCCESSFUL LOGINS
echo -e "${YELLOW}[STEP 4] Showing recent successful logins...${NC}"
grep "Accepted password" "$LOG_FILE" | tail -5 | awk '{print $1, $2, $3, $9, $11}'
echo

# 5️⃣ SECURITY REPORT
echo -e "${YELLOW}[STEP 5] Generating final security report...${NC}"
COUNT=$(wc -l < "$ALERT_FILE")

echo "========================================"
echo "         SECURITY SUMMARY REPORT         "
echo "----------------------------------------"
date
echo "Failed login threshold : $THRESHOLD"
echo "Suspicious IP log       : $ALERT_FILE"
echo "Integrity hash file     : $HASH_FILE"
echo "Total failed attempts   : $TOTAL_FAILED"
echo "Suspicious IP count     : $COUNT"
echo "----------------------------------------"
echo "Cybersecurity Concepts  : Intrusion Detection | Threat Intelligence | Log Integrity | CIA Triad"
echo "========================================"

# 6️⃣ OPTIONAL SECURITY RECOMMENDATION
if [ "$COUNT" -gt 0 ]; then
    echo
    echo -e "${RED}[!] SECURITY RECOMMENDATION:${NC}"
    echo " -> Review the IPs in $ALERT_FILE"
    echo " -> Check for repeated login attempts or unauthorized access"
    echo " -> Consider blocking malicious IPs using a firewall:"
    echo "    sudo iptables -A INPUT -s <ip> -j DROP"
    echo
else
    echo -e "${GREEN}[OK] System appears secure at this time.${NC}"
fi

echo -e "${BLUE}===== ANALYSIS COMPLETE =====${NC}"
# also adding a crontab that helps me to run my scripts automatically so that i am able to check my log activities...

echo "✅ Script executed successfully at $(date)" >> /home/mihir/logs/cron_activity.log
