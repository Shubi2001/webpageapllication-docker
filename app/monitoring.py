"""
Login monitoring and anomaly detection helpers.

Features:
- Login history (success + failure events)
- New device alerts
- Unusual activity detection (new IP + burst failed attempts)
"""

from datetime import datetime, timedelta
import hashlib

from flask import request

from app import db
from app.models import LoginEvent, SecurityAlert

_last_cleanup_at = None

def _client_ip() -> str:
    forwarded = request.headers.get("X-Forwarded-For", "")
    if forwarded:
        return forwarded.split(",")[0].strip()
    return request.remote_addr or "unknown"


def _device_label(user_agent: str) -> str:
    ua = (user_agent or "").lower()
    browser = "Unknown browser"
    os_name = "Unknown OS"

    if "chrome" in ua and "edg" not in ua:
        browser = "Chrome"
    elif "firefox" in ua:
        browser = "Firefox"
    elif "safari" in ua and "chrome" not in ua:
        browser = "Safari"
    elif "edg" in ua:
        browser = "Edge"

    if "windows" in ua:
        os_name = "Windows"
    elif "mac os" in ua or "macintosh" in ua:
        os_name = "macOS"
    elif "linux" in ua:
        os_name = "Linux"
    elif "android" in ua:
        os_name = "Android"
    elif "iphone" in ua or "ios" in ua:
        os_name = "iOS"

    return f"{browser} on {os_name}"


def _device_hash(ip_address: str, user_agent: str) -> str:
    raw = f"{ip_address}|{user_agent or ''}".encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def create_security_alert(user_id: int, alert_type: str, severity: str, message: str, context: str = None) -> None:
    alert = SecurityAlert(
        user_id=user_id,
        alert_type=alert_type,
        severity=severity,
        message=message,
        context=context,
    )
    db.session.add(alert)


def record_login_event(
    user_id: int,
    attempted_username: str,
    success: bool,
    auth_method: str,
    failure_reason: str = None,
) -> None:
    """
    Record a login attempt and run anomaly checks.
    """
    ip_address = _client_ip()
    user_agent = request.headers.get("User-Agent", "")
    device_hash = _device_hash(ip_address, user_agent)
    device_label = _device_label(user_agent)

    # Look at prior events before adding current event for "new" checks.
    prior_success_same_device = False
    prior_success_same_ip = False
    prior_success_exists = False
    if success and user_id:
        prior_success_exists = (
            LoginEvent.query.filter_by(
                user_id=user_id,
                success=True,
            ).first()
            is not None
        )
        prior_success_same_device = (
            LoginEvent.query.filter_by(
                user_id=user_id,
                success=True,
                device_hash=device_hash,
            ).first()
            is not None
        )
        prior_success_same_ip = (
            LoginEvent.query.filter_by(
                user_id=user_id,
                success=True,
                ip_address=ip_address,
            ).first()
            is not None
        )

    event = LoginEvent(
        user_id=user_id,
        attempted_username=attempted_username,
        success=success,
        auth_method=auth_method,
        ip_address=ip_address,
        user_agent=user_agent,
        device_hash=device_hash,
        device_label=device_label,
        failure_reason=failure_reason,
    )
    db.session.add(event)

    if success and user_id:
        if prior_success_exists and not prior_success_same_device:
            create_security_alert(
                user_id=user_id,
                alert_type="new_device",
                severity="medium",
                message=f"New device login detected ({device_label}) from IP {ip_address}.",
            )

        if prior_success_exists and not prior_success_same_ip:
            create_security_alert(
                user_id=user_id,
                alert_type="unusual_ip",
                severity="medium",
                message=f"Login from a new IP address: {ip_address}.",
            )

    # Failed attempt burst detection (username targeted).
    if not success and attempted_username:
        window_start = datetime.utcnow() - timedelta(minutes=15)
        failures = (
            LoginEvent.query.filter(
                LoginEvent.attempted_username == attempted_username,
                LoginEvent.success == False,  # noqa: E712 - SQLAlchemy boolean comparison for MSSQL compatibility
                LoginEvent.created_at >= window_start,
            )
            .count()
        )

        # Generate alert only when crossing threshold.
        if failures >= 5 and user_id:
            existing_alert = (
                SecurityAlert.query.filter(
                    SecurityAlert.user_id == user_id,
                    SecurityAlert.alert_type == "brute_force",
                    SecurityAlert.created_at >= window_start,
                ).first()
            )
            if existing_alert is None:
                create_security_alert(
                    user_id=user_id,
                    alert_type="brute_force",
                    severity="high",
                    message=f"{failures} failed login attempts detected in the last 15 minutes.",
                )

    _maybe_cleanup_old_monitoring_rows()
    db.session.commit()


def _maybe_cleanup_old_monitoring_rows() -> None:
    """
    Periodically remove old monitoring data to avoid table bloat.
    Keeps runtime fast on large datasets.
    """
    global _last_cleanup_at
    now = datetime.utcnow()
    if _last_cleanup_at and (now - _last_cleanup_at) < timedelta(hours=6):
        return

    _last_cleanup_at = now
    cutoff = now - timedelta(days=60)
    db.session.query(LoginEvent).filter(LoginEvent.created_at < cutoff).delete(synchronize_session=False)
    db.session.query(SecurityAlert).filter(SecurityAlert.created_at < cutoff).delete(synchronize_session=False)
