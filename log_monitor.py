"""
log_monitor.py

A simple, beginner-friendly security log monitor.

The script reads a plain-text log file, checks each line against a small set
of predefined security rules, and generates an alert when a rule matches.

Usage:
    python log_monitor.py                  Scan sample_log.txt, then watch for new lines
    python log_monitor.py --once           Scan the log once and exit
    python log_monitor.py --new-only       Watch only new lines (skip existing lines)
    python log_monitor.py path/to/log.txt  Monitor a different log file

Press Ctrl+C to stop watch mode.
"""

import argparse
import os
import re
import time
from datetime import datetime
from pathlib import Path

# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------

# Paths are based on the folder that contains this script, so the script works
# no matter which folder you run it from.
SCRIPT_DIR = Path(__file__).resolve().parent
DEFAULT_LOG_FILE = SCRIPT_DIR / "sample_log.txt"
ALERT_LOG_FILE = SCRIPT_DIR / "alerts.log"

# How long to wait before checking the file again (in seconds).
POLL_INTERVAL_SECONDS = 1.0

# Each rule is a dictionary with four keys:
#   name:        Short name shown in the alert.
#   severity:    How serious the event is (HIGH or MEDIUM in this project).
#   pattern:     A compiled regular expression used to match a log line.
#   description: Plain-English explanation of what the rule detects.
#
# Rules are checked from top to bottom. The first matching rule creates the
# alert, so more specific rules should be placed above broader ones.
SECURITY_RULES = [
    {
        "name": "Privilege escalation attempt",
        "severity": "HIGH",
        "pattern": re.compile(
            r"sudo:.*(incorrect password|authentication failure|not in sudoers)"
            r"|su:.*(incorrect password|authentication failure)",
            re.IGNORECASE,
        ),
        "description": "Someone failed an attempt to gain administrator/root privileges.",
    },
    {
        "name": "Account lockout",
        "severity": "MEDIUM",
        "pattern": re.compile(
            r"account locked|account is locked|too many failed login",
            re.IGNORECASE,
        ),
        "description": "An account was locked after repeated failed logins.",
    },
    {
        "name": "Failed login attempt",
        "severity": "HIGH",
        "pattern": re.compile(
            r"failed password|failed login|login failed|authentication failure"
            r"|an account failed to log on|invalid user",
            re.IGNORECASE,
        ),
        "description": "A user or service failed to log in.",
    },
    {
        "name": "Unauthorized access attempt",
        "severity": "HIGH",
        "pattern": re.compile(
            r"permission denied|access denied|unauthorized|not authorized"
            r"|access violation|without permission",
            re.IGNORECASE,
        ),
        "description": "A user or process tried to access something it is not allowed to use.",
    },
]


# ---------------------------------------------------------------------------
# Alert handling
# ---------------------------------------------------------------------------


def send_alert(rule, log_line):
    """Print one alert and append it to the alert log file.

    Args:
        rule: The matching rule dictionary from SECURITY_RULES.
        log_line: The log line that triggered the rule.
    """
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    alert_message = (
        f"[{timestamp}] [{rule['severity']}] {rule['name']} "
        f"| {log_line.strip()}"
    )

    # Show the alert in the terminal right away, even if output is redirected.
    print(alert_message, flush=True)

    # Save the same alert to a file so it can be reviewed later.
    try:
        with ALERT_LOG_FILE.open("a", encoding="utf-8") as alert_file:
            alert_file.write(alert_message + "\n")
    except OSError as error:
        print(f"Warning: could not write to {ALERT_LOG_FILE}: {error}")


def check_log_line(log_line):
    """Check one log line against the security rules.

    Returns True if an alert was generated, otherwise False.
    """
    for rule in SECURITY_RULES:
        if rule["pattern"].search(log_line):
            send_alert(rule, log_line)
            return True

    return False


# ---------------------------------------------------------------------------
# Log reading and monitoring
# ---------------------------------------------------------------------------


def monitor_log_file(log_path, follow, start_at_end):
    """Scan a log file and optionally keep watching it for new lines.

    Args:
        log_path: Path object pointing to the log file.
        follow: If True, keep checking the file for new lines after the
            initial scan. If False, scan once and return.
        start_at_end: If True (and follow is True), skip existing lines and
            begin at the end of the file.
    """
    if not log_path.exists():
        print(f"Error: log file not found: {log_path}")
        return 0

    print(f"Log file: {log_path}")
    print(f"Alerts file: {ALERT_LOG_FILE}")
    print(f"Loaded rules: {len(SECURITY_RULES)}")

    alert_count = 0

    # errors="replace" prevents a crash if the log contains unusual bytes.
    with log_path.open("r", encoding="utf-8", errors="replace") as log_file:
        if start_at_end and follow:
            # Move to the end of the file so old lines are ignored.
            log_file.seek(0, os.SEEK_END)
            print("Starting at the end of the file; only new lines will be checked.")
        else:
            print("Checking existing log lines...")

            # Read the file one line at a time until the current end is reached.
            while True:
                log_line = log_file.readline()
                if not log_line:
                    break
                if check_log_line(log_line):
                    alert_count += 1

        if not follow:
            print(f"Scan complete. Alerts generated: {alert_count}")
            return alert_count

        print("Watching for new lines. Press Ctrl+C to stop.")

        try:
            # Keep reading. readline() returns an empty string at the end of
            # the file, so sleep briefly before checking again.
            while True:
                log_line = log_file.readline()
                if log_line:
                    if check_log_line(log_line):
                        alert_count += 1
                else:
                    time.sleep(POLL_INTERVAL_SECONDS)
        except KeyboardInterrupt:
            print(f"\nMonitoring stopped. Alerts generated: {alert_count}")

    return alert_count


# ---------------------------------------------------------------------------
# Program entry point
# ---------------------------------------------------------------------------


def main():
    """Read command-line options and start the monitor."""
    parser = argparse.ArgumentParser(
        description="Monitor a log file for simple security events."
    )
    parser.add_argument(
        "log_file",
        nargs="?",
        default=str(DEFAULT_LOG_FILE),
        help="Path to the log file (default: sample_log.txt)",
    )
    parser.add_argument(
        "--once",
        action="store_true",
        help="Scan the existing log file once and exit.",
    )
    parser.add_argument(
        "--new-only",
        action="store_true",
        help="When watching, ignore existing lines and start at the end of the file.",
    )
    args = parser.parse_args()

    monitor_log_file(
        log_path=Path(args.log_file),
        follow=not args.once,
        start_at_end=args.new_only,
    )


if __name__ == "__main__":
    main()
