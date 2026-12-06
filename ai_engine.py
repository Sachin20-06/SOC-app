
"""
SIN260 AI Explanation Engine

Generates evidence-based explanations from the existing detector output.
It does not modify detection rules or change alert severity.
"""

import pandas as pd


def _value(row, key, default="Not available"):
    value = row.get(key, default)
    if pd.isna(value) or str(value).strip() == "":
        return default
    return value


def _alert_text(row):
    return str(_value(row, "Alert", "Unknown alert"))


def explain_threat(row):
    """Explain one alert using its actual alert name and available evidence."""

    alert = _alert_text(row)
    ip = _value(row, "IP Address")
    attempts = _value(row, "Failed Attempts", 0)
    username = _value(row, "Username")
    login_count = _value(row, "Login Count")
    request = _value(row, "Request")

    explanations = {
        "Possible Brute Force Attack":
            "The detector found repeated failed login attempts from the same IP address. Repeated failures can indicate password guessing.",

        "Successful Login After Multiple Failed Attempts":
            "The detector observed multiple failed login attempts followed by a successful login from the same IP. This deserves urgent review because access succeeded after repeated failures.",

        "Activity From Suspicious IP":
            "The source IP matches an address configured in the detector's suspicious-IP watch list. This is a watch-list match, not proof by itself that the system was compromised.",

        "Multiple Accounts Attacked From One IP":
            "Failed login activity from this IP involved multiple different usernames. This pattern may indicate attempts to access several accounts.",

        "Suspicious Login During Unusual Hours":
            "The detector recorded a successful login before 05:00. An unusual time is a signal to review the account and context; it is not proof of malicious access.",

        "Unusual Login Frequency Detected":
            "The detector found at least five login events for one username within a 10-minute interval.",

        "Multiple IPs Used By One User":
            "The same username appeared with at least three different IP addresses in the available login records.",

        "Successful Logins From Multiple IPs":
            "Successful logins for the same username came from at least two different IP addresses in the available records.",

        "Possible Password Spraying Attack":
            "The detector found at least five failed attempts from one IP across at least three usernames. This pattern can indicate password spraying.",

        "Repeated Failed Logins For One Account":
            "The detector found at least five failed login attempts for one username within a 10-minute interval.",

        "Possible SQL Injection Attack":
            "The website request matched one of the detector's SQL-injection patterns. The request should be reviewed to determine whether input reached a vulnerable query.",

        "Possible Cross-Site Scripting (XSS) Attack":
            "The website request matched a pattern commonly associated with script injection. Review whether the input was stored or reflected and whether it was safely encoded.",

        "Possible Directory Traversal Attack":
            "The requested path contained a directory-traversal pattern or a sensitive system-file path.",

        "Suspicious HTTP Method Detected":
            "The request used an HTTP method on the detector's suspicious-method list.",

        "Suspicious Website Resource Access":
            "The requested path matched a sensitive or commonly probed website resource."
    }

    explanation = explanations.get(
        alert,
        "The detector generated this alert. Review the evidence fields below and the original source logs."
    )

    evidence = [f"Source IP: {ip}"]

    if str(attempts) not in ("0", "0.0", "Not available"):
        evidence.append(
            f"Failed-attempt value reported by detector: {attempts}"
        )

    if username != "Not available":
        evidence.append(f"Username: {username}")

    if login_count != "Not available":
        evidence.append(f"Login count reported by detector: {login_count}")

    if request != "Not available":
        evidence.append(f"Request: {request}")

    return {
        "title": alert,
        "explanation": explanation,
        "evidence": evidence
    }


def explain_severity(row):
    """Explain the detector's severity without recalculating it."""

    alert = _alert_text(row)
    severity = str(_value(row, "Severity", "UNASSIGNED")).upper()
    attempts = _value(row, "Failed Attempts", 0)
    login_count = _value(row, "Login Count")
    username = _value(row, "Username")
    request = _value(row, "Request")

    reasons = {
        "Possible Brute Force Attack":
            f"The detector assigns HIGH at 5 or more failed attempts and MEDIUM at 3–4. This alert reports {attempts} failed attempts.",

        "Successful Login After Multiple Failed Attempts":
            "The detector assigns HIGH when a successful login follows at least 3 failed attempts.",

        "Activity From Suspicious IP":
            "The detector assigns HIGH when activity is seen from an IP on its configured suspicious-IP list.",

        "Multiple Accounts Attacked From One IP":
            "The detector assigns HIGH when failed logins from one IP involve at least 3 usernames.",

        "Suspicious Login During Unusual Hours":
            "The detector assigns MEDIUM to successful logins recorded before 05:00.",

        "Unusual Login Frequency Detected":
            f"The detector assigns HIGH when a username has at least 5 login events in 10 minutes. Reported login count: {login_count}.",

        "Multiple IPs Used By One User":
            "The detector assigns MEDIUM when one username appears from at least 3 IP addresses.",

        "Successful Logins From Multiple IPs":
            "The detector assigns MEDIUM when successful logins for one username use at least 2 IP addresses.",

        "Possible Password Spraying Attack":
            "The detector assigns HIGH when one IP has at least 5 failed attempts across at least 3 usernames.",

        "Repeated Failed Logins For One Account":
            f"The detector assigns HIGH when one username has at least 5 failed attempts in 10 minutes. Reported failed-attempt value: {attempts}.",

        "Possible SQL Injection Attack":
            "The detector assigns HIGH when a request matches one of its SQL-injection patterns.",

        "Possible Cross-Site Scripting (XSS) Attack":
            "The detector assigns HIGH when a request matches one of its XSS patterns.",

        "Possible Directory Traversal Attack":
            "The detector assigns HIGH when a request matches a directory-traversal or sensitive-file pattern.",

        "Suspicious HTTP Method Detected":
            "The detector assigns HIGH when the request uses TRACE, TRACK, CONNECT, or DEBUG.",

        "Suspicious Website Resource Access":
            "The detector assigns MEDIUM when a request path matches one of its sensitive-resource patterns."
    }

    reason = reasons.get(
        alert,
        "The severity was assigned by the detection rule. The available detector output does not expose a more specific threshold for this alert."
    )

    details = []

    if username != "Not available":
        details.append(f"Username: {username}")

    if request != "Not available":
        details.append(f"Request: {request}")

    return {
        "severity": severity,
        "reason": reason,
        "details": details
    }


def recommend_investigation(row):
    """Provide investigation steps for the detected alert."""

    alert = _alert_text(row)
    ip = _value(row, "IP Address")
    username = _value(row, "Username")

    steps = {
        "Possible Brute Force Attack": [
            "Review the authentication logs for this IP and confirm the time range and targeted account(s).",
            "Check whether any successful login followed the failed attempts.",
            "If activity is unauthorized, apply your approved rate-limiting or IP-blocking procedure."
        ],

        "Successful Login After Multiple Failed Attempts": [
            "Verify the successful login with the account owner or an approved identity-verification process.",
            "Review the session, source IP, device and actions performed after login.",
            "If compromise is suspected, revoke active sessions and reset credentials using your incident procedure."
        ],

        "Activity From Suspicious IP": [
            "Check the IP against trusted threat-intelligence sources and your internal allow/deny lists.",
            "Review all events from this IP and identify affected accounts or services.",
            "Confirm whether the activity is expected before blocking the address."
        ],

        "Multiple Accounts Attacked From One IP": [
            "List the usernames targeted by this IP and check whether any login succeeded.",
            "Review authentication rate limits and related activity from nearby IPs.",
            "Escalate repeated or coordinated attempts under your incident-response process."
        ],

        "Suspicious Login During Unusual Hours": [
            "Confirm whether the login time is unusual for this user and business schedule.",
            "Verify the login with the account owner and inspect the device/session details.",
            "Review actions performed during the session for unexpected changes or data access."
        ],

        "Unusual Login Frequency Detected": [
            "Inspect the individual login events and determine whether they are legitimate retries or automation.",
            "Check the source IPs, user agent/device information if available, and any successful sessions.",
            "Tune authentication throttling if the activity is not expected."
        ],

        "Multiple IPs Used By One User": [
            "Check whether the IP addresses belong to the user's expected devices, VPN, or network locations.",
            "Compare login times for overlapping sessions that may indicate account sharing or compromise.",
            "Verify unusual sessions with the account owner."
        ],

        "Successful Logins From Multiple IPs": [
            "Review the successful-login timestamps and determine whether the sessions overlap.",
            "Validate the IP addresses against expected VPN, mobile, and office networks.",
            "Revoke suspicious sessions and secure the account if the activity is not recognized."
        ],

        "Possible Password Spraying Attack": [
            "Identify all targeted usernames and check whether any authentication succeeded.",
            "Search for the same source IP across other authentication systems.",
            "Review lockout, MFA and rate-limiting controls; block only after validating the source."
        ],

        "Repeated Failed Logins For One Account": [
            "Confirm whether the account owner caused the repeated failures or whether the activity is automated.",
            "Check for successful logins and password-reset events around the same time.",
            "Use approved account-protection steps if the attempts are unauthorized."
        ],

        "Possible SQL Injection Attack": [
            "Inspect the recorded request and correlate it with web-server and application logs.",
            "Check whether the request reached a database query and whether errors or data access followed.",
            "Validate parameterized queries and input handling; preserve relevant logs for investigation."
        ],

        "Possible Cross-Site Scripting (XSS) Attack": [
            "Inspect the request and determine whether the payload was reflected or stored.",
            "Check affected pages and browser/application logs for script execution.",
            "Verify output encoding and content-security controls on the affected input."
        ],

        "Possible Directory Traversal Attack": [
            "Inspect the exact requested path and the server response for the request.",
            "Check whether sensitive files were accessed and review file-access logs.",
            "Validate path normalization and ensure the application restricts file access to approved directories."
        ],

        "Suspicious HTTP Method Detected": [
            "Review the method, path, response code and related requests from this source.",
            "Confirm whether the method is required by your application or infrastructure.",
            "Disable unsupported methods at the web server or reverse proxy if appropriate."
        ],

        "Suspicious Website Resource Access": [
            "Review the requested resource and the HTTP response code.",
            "Check whether the resource exists and whether sensitive configuration data was exposed.",
            "Restrict access to administrative or configuration paths and review related requests."
        ]
    }

    selected_steps = steps.get(
        alert,
        [
            "Open the original security logs and review the events related to this alert.",
            "Validate the source IP and any username or request details shown.",
            "Correlate with other security events before taking containment action."
        ]
    )

    context = [f"Source IP: {ip}"]

    if username != "Not available":
        context.append(f"Username: {username}")

    return {
        "context": context,
        "steps": selected_steps
    }


def summarize_threats(threats):
    """Create a plain-language summary from the actual threat dataframe."""

    if threats is None or threats.empty:
        return "The detector did not report any threats in the current log snapshot."

    total = len(threats)

    severity = threats.get(
        "Severity", pd.Series(dtype=str)
    ).astype(str).str.upper()

    high = int((severity == "HIGH").sum())
    medium = int((severity == "MEDIUM").sum())
    low = int((severity == "LOW").sum())

    alert_counts = threats.get(
        "Alert",
        pd.Series(["Unspecified alert"] * total)
    ).fillna("Unspecified alert").value_counts()

    top_alerts = [
        f"{name} ({count})"
        for name, count in alert_counts.head(3).items()
    ]

    unique_ips = (
        threats.get("IP Address", pd.Series(dtype=str))
        .dropna()
        .astype(str)
        .nunique()
    )

    summary = (
        f"The detector reported {total} alert record(s): "
        f"{high} HIGH, {medium} MEDIUM and {low} LOW. "
        f"The alerts involve {unique_ips} distinct source-IP value(s)."
    )

    if top_alerts:
        summary += " Most frequent alert types: "
        summary += ", ".join(top_alerts) + "."

    return summary


def daily_security_summary(login_data, threats):
    """
    Use a real date column when available.
    If the file only has times such as HH:MM, report a log snapshot
    instead of pretending it is a complete calendar-day report.
    """

    date_columns = [
        "date",
        "datetime",
        "timestamp",
        "created_at",
        "event_time"
    ]

    date_column = next(
        (
            column for column in date_columns
            if column in login_data.columns
        ),
        None
    )

    if date_column:
        parsed = pd.to_datetime(
            login_data[date_column],
            errors="coerce"
        )

        valid = parsed.notna()

        if valid.any():
            latest_date = parsed[valid].dt.date.max()

            day_logs = login_data.loc[
                parsed.dt.date == latest_date
            ].copy()

            title = (
                "Daily Security Summary — "
                + latest_date.strftime("%d %b %Y")
            )

            scope = (
                "Records dated "
                + latest_date.strftime("%d %b %Y")
                + "."
            )

            threat_text = summarize_threats(threats)

        else:
            day_logs = login_data.copy()
            title = "Security Summary — Available Log Snapshot"
            scope = "A usable calendar date was not found in the log file."
            threat_text = summarize_threats(threats)

    else:
        day_logs = login_data.copy()
        title = "Security Summary — Available Log Snapshot"

        scope = (
            "The login file does not contain a calendar date column. "
            "This is a summary of the available records, not a verified full-day report."
        )

        threat_text = summarize_threats(threats)

    status = day_logs.get(
        "status", pd.Series(dtype=str)
    ).astype(str).str.lower()

    failed = int((status == "failed").sum())
    successful = int((status == "success").sum())

    lines = [
        scope,
        f"Login records in scope: {len(day_logs)}.",
        f"Failed logins: {failed}.",
        f"Successful logins: {successful}.",
        threat_text
    ]

    if "ip" in day_logs.columns:
        lines.append(
            "Distinct login source IPs: "
            + str(day_logs["ip"].dropna().astype(str).nunique())
            + "."
        )

    if "username" in day_logs.columns:
        lines.append(
            "Distinct usernames: "
            + str(day_logs["username"].dropna().astype(str).nunique())
            + "."
        )

    return {
        "title": title,
        "lines": lines
    }
