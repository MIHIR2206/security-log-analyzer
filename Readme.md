# Log Analyzer v3.0

A simple Bash script to analyze system authentication logs and detect failed login attempts.

---

## Overview

`log_analyzer.sh` is a beginner-friendly Bash project that checks for failed SSH login attempts, identifies suspicious IPs, and verifies log integrity. It helps understand basic cybersecurity and system monitoring concepts.

---

## Features

* Counts total failed login attempts
* Detects repeated login failures (possible brute-force)
* Verifies log file integrity using SHA256 hash
* Displays recent successful logins
* Generates a short security report

---

## Files

```
log_analyzer.sh        # Main script
suspicious_ips.txt     # Stores IPs with repeated login failures
log_hash.txt           # Stores baseline hash for integrity check
README.md              # Project info
```

---

## How to Run

```bash
chmod +x log_analyzer.sh
sudo ./log_analyzer.sh
```

If you want to test with your own demo log:

1. Create a fake log file `/tmp/demo_auth.log`
2. Edit `LOG_FILE` in the script to `/tmp/demo_auth.log`
3. Run again.

---

## Requirements

* Linux system
* `bash`, `grep`, `awk`, `sha256sum` installed

---

## Author

**Mihir Bhalla**
Cybersecurity Student | Bash Learner

---

## License

MIT License – free to use and modify.
