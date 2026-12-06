
import os
import re
from urllib.parse import unquote

import pandas as pd


LOGIN_COLUMNS = ["time", "username", "ip", "status"]
WEBSITE_COLUMNS = ["ip", "method", "path"]


def _read_csv_safely(file_path, required_columns):
    """Read a CSV and normalize required text fields without turning blanks into 'nan'."""
    if not os.path.exists(file_path):
        return None

    try:
        frame = pd.read_csv(file_path, dtype=str, keep_default_na=False)
    except pd.errors.EmptyDataError:
        # A zero-byte CSV is a valid empty dataset. Keep the expected
        # columns so the detection rules can safely return no alerts.
        return pd.DataFrame(columns=required_columns)

    missing = [
        column for column in required_columns
        if column not in frame.columns
    ]

    if missing:
        raise ValueError(
            f"{file_path} is missing required columns: {', '.join(missing)}"
        )

    for column in required_columns:
        frame[column] = frame[column].astype(str).str.strip()

    return frame


def detect_threats(logs_file="logs.csv", website_logs_file="website_logs.csv"):
    """Run the 14 SOC detection rules against login and website CSV logs."""

    data = _read_csv_safely(logs_file, LOGIN_COLUMNS)

    if data is None:
        raise FileNotFoundError(f"Login log file not found: {logs_file}")

    # Ignore incomplete login records.
    data = data[
        data["time"].ne("")
        & data["username"].ne("")
        & data["ip"].ne("")
        & data["status"].ne("")
    ].copy()

    data["status"] = data["status"].str.lower()

    data["login_time"] = pd.to_datetime(
        data["time"],
        format="%H:%M",
        errors="coerce"
    )

    data = data[data["login_time"].notna()].copy()

    threats = []

    # RULE 1: Brute Force Detection
    failed = data[data["status"] == "failed"]

    for ip, count in failed.groupby("ip").size().items():

        if count >= 5:
            severity = "HIGH"
        elif count >= 3:
            severity = "MEDIUM"
        else:
            continue

        threats.append({
            "IP Address": ip,
            "Failed Attempts": int(count),
            "Severity": severity,
            "Alert": "Possible Brute Force Attack"
        })

    # RULE 2: Successful Login After Failed Attempts
    ordered_data = data.sort_values("login_time")

    for ip, group in ordered_data.groupby("ip", sort=False):

        failed_count = 0

        for _, row in group.iterrows():

            if row["status"] == "failed":
                failed_count += 1

            elif row["status"] == "success":

                if failed_count >= 3:
                    threats.append({
                        "IP Address": ip,
                        "Failed Attempts": failed_count,
                        "Severity": "HIGH",
                        "Alert": "Successful Login After Multiple Failed Attempts"
                    })

                failed_count = 0

    # RULE 3: Suspicious IP Detection
    suspicious_ips = ["203.0.113.10"]

    for ip in suspicious_ips:

        if ip in data["ip"].values:
            threats.append({
                "IP Address": ip,
                "Failed Attempts": int(len(data[
                    (data["ip"] == ip)
                    & (data["status"] == "failed")
                ])),
                "Severity": "HIGH",
                "Alert": "Activity From Suspicious IP"
            })

    # RULE 4: Multiple Accounts From One IP
    for ip, group in data.groupby("ip"):

        users = group[
            group["status"] == "failed"
        ]["username"].nunique()

        if users >= 3:
            threats.append({
                "IP Address": ip,
                "Failed Attempts": int(users),
                "Severity": "HIGH",
                "Alert": "Multiple Accounts Attacked From One IP"
            })

    # RULE 5: Suspicious Login Time Detection
    data["hour"] = data["login_time"].dt.hour

    for _, row in data.iterrows():

        if row["status"] == "success" and row["hour"] < 5:
            threats.append({
                "IP Address": row["ip"],
                "Failed Attempts": 0,
                "Severity": "MEDIUM",
                "Alert": "Suspicious Login During Unusual Hours"
            })

    # RULE 6: Unusual Login Frequency Detection
    for username, group in data.groupby("username"):

        group = group.sort_values("login_time")

        for _, row in group.iterrows():

            start_time = row["login_time"] - pd.Timedelta(minutes=10)

            count = int((
                (group["login_time"] >= start_time)
                & (group["login_time"] <= row["login_time"])
            ).sum())

            if count >= 5:
                threats.append({
                    "IP Address": row["ip"],
                    "Failed Attempts": 0,
                    "Severity": "HIGH",
                    "Username": username,
                    "Login Count": count,
                    "Alert": "Unusual Login Frequency Detected"
                })

                break

    # RULE 7: Multiple IPs Used By One User
    for username, group in data.groupby("username"):

        ip_count = group["ip"].nunique()

        if ip_count >= 3:
            threats.append({
                "IP Address": "Multiple IPs",
                "Failed Attempts": 0,
                "Severity": "MEDIUM",
                "Username": username,
                "Login Count": len(group),
                "Alert": "Multiple IPs Used By One User"
            })

    # RULE 8: Successful Logins From Multiple IPs
    successful = data[data["status"] == "success"]

    for username, group in successful.groupby("username"):

        ip_count = group["ip"].nunique()

        if ip_count >= 2:
            threats.append({
                "IP Address": "Multiple IPs",
                "Failed Attempts": 0,
                "Severity": "MEDIUM",
                "Username": username,
                "Login Count": len(group),
                "Alert": "Successful Logins From Multiple IPs"
            })

    # RULE 9: Password Spraying Detection
    for ip, group in failed.groupby("ip"):

        users = group["username"].nunique()

        if users >= 3 and len(group) >= 5:
            threats.append({
                "IP Address": ip,
                "Failed Attempts": len(group),
                "Severity": "HIGH",
                "Username": "Multiple Users",
                "Alert": "Possible Password Spraying Attack"
            })

    # RULE 10: Repeated Failed Logins For One Account
    for username, group in failed.groupby("username"):

        group = group.sort_values("login_time")

        for _, row in group.iterrows():

            start_time = row["login_time"] - pd.Timedelta(minutes=10)

            count = int((
                (group["login_time"] >= start_time)
                & (group["login_time"] <= row["login_time"])
            ).sum())

            if count >= 5:
                threats.append({
                    "IP Address": row["ip"],
                    "Failed Attempts": count,
                    "Severity": "HIGH",
                    "Username": username,
                    "Alert": "Repeated Failed Logins For One Account"
                })

                break

    # ==========================================
    # WEBSITE SECURITY RULES (11-14)
    # ==========================================

    website_data = _read_csv_safely(
        website_logs_file,
        WEBSITE_COLUMNS
    )

    if website_data is not None:

        # Ignore incomplete website records.
        # Blank paths are allowed when the HTTP method is present.
        website_data = website_data[
            website_data["ip"].ne("")
            & (
                website_data["method"].ne("")
                | website_data["path"].ne("")
            )
        ].copy()

        # RULE 11: SQL Injection Detection
        sql_patterns = [
            r"union\s+select",
            r"select\s+.+\s+from",
            r"or\s+['\"]?\d+['\"]?\s*=\s*['\"]?\d+",
            r"sleep\s*\(",
            r"benchmark\s*\(",
            r"information_schema",
            r"xp_cmdshell",
            r"drop\s+table",
            r"insert\s+into",
            r"update\s+.+\s+set",
            r"delete\s+from",
            r"--",
            r"/\*"
        ]

        # RULE 12: Cross-Site Scripting (XSS) Detection
        xss_patterns = [
            r"<\s*script",
            r"javascript\s*:",
            r"onerror\s*=",
            r"onload\s*=",
            r"onclick\s*=",
            r"document\.cookie",
            r"alert\s*\(",
            r"<\s*iframe",
            r"<\s*svg"
        ]

        # RULE 13: Directory Traversal Detection
        traversal_patterns = [
            "../",
            "..\\",
            "/etc/passwd",
            "/etc/shadow",
            "windows/win.ini"
        ]

        # RULE 14: Suspicious HTTP Request Detection
        suspicious_methods = {
            "TRACE",
            "TRACK",
            "CONNECT",
            "DEBUG"
        }

        suspicious_paths = [
            "/.env",
            "/.git",
            "/wp-config.php",
            "/phpmyadmin",
            "/server-status",
            "/actuator/env",
            "/etc/passwd"
        ]

        for _, row in website_data.iterrows():

            original_path = row["path"]

            decoded_path = (
                unquote(original_path).lower()
                if original_path
                else ""
            )

            method = row["method"].upper()

            # RULE 11: SQL Injection Detection
            if any(
                re.search(pattern, decoded_path)
                for pattern in sql_patterns
            ):
                threats.append({
                    "IP Address": row["ip"],
                    "Failed Attempts": 0,
                    "Severity": "HIGH",
                    "Alert": "Possible SQL Injection Attack",
                    "Request": original_path
                })

            # RULE 12: Cross-Site Scripting (XSS) Detection
            if any(
                re.search(pattern, decoded_path)
                for pattern in xss_patterns
            ):
                threats.append({
                    "IP Address": row["ip"],
                    "Failed Attempts": 0,
                    "Severity": "HIGH",
                    "Alert": "Possible Cross-Site Scripting (XSS) Attack",
                    "Request": original_path
                })

            # RULE 13: Directory Traversal Detection
            traversal_path = original_path

            for _ in range(3):
                traversal_path = unquote(traversal_path)

            traversal_path = traversal_path.lower()

            if any(
                pattern in traversal_path
                for pattern in traversal_patterns
            ):
                threats.append({
                    "IP Address": row["ip"],
                    "Failed Attempts": 0,
                    "Severity": "HIGH",
                    "Alert": "Possible Directory Traversal Attack",
                    "Request": original_path
                })

            # RULE 14: Suspicious HTTP Request Detection
            if method in suspicious_methods:

                request = f"{row['method']} {original_path}".strip()

                threats.append({
                    "IP Address": row["ip"],
                    "Failed Attempts": 0,
                    "Severity": "HIGH",
                    "Alert": "Suspicious HTTP Method Detected",
                    "Request": request
                })

            elif any(
                item in decoded_path
                for item in suspicious_paths
            ):
                threats.append({
                    "IP Address": row["ip"],
                    "Failed Attempts": 0,
                    "Severity": "MEDIUM",
                    "Alert": "Suspicious Website Resource Access",
                    "Request": original_path
                })

    return pd.DataFrame(threats)
