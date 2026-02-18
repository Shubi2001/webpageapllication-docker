"""
Security features: 2FA, Password Health, Secure Notes, Breach Checker, Emergency Access.
"""

import base64
import hashlib
import io
from urllib.parse import quote
from datetime import datetime
import secrets

import pyotp
import qrcode
import requests
from flask import Blueprint, render_template, redirect, url_for, flash, request, abort, jsonify, session
from flask_login import login_required, current_user

from app import db
from app.models import Credential, SecureNote, EmergencyContact, EmergencyAccessRequest, LoginEvent, SecurityAlert, ApiToken
from app.forms import TOTPVerifyForm, SecureNoteForm, EmergencyContactForm, ApiTokenForm
from app.crypto import encrypt_credential, decrypt_credential

security_bp = Blueprint("security", __name__)

# HaveIBeenPwned API - k-anonymity (only first 5 chars of SHA1 hash sent)
HIBP_API = "https://api.pwnedpasswords.com/range/"


def get_master_password_from_session():
    from flask import session
    return session.get("master_password")


def store_master_password_in_session(password: str):
    from flask import session
    session["master_password"] = password


# ---------- Two-Factor Authentication ----------


@security_bp.route("/2fa/setup", methods=["GET", "POST"])
@login_required
def twofa_setup():
    """Setup TOTP 2FA. Generate secret and show QR code."""
    if current_user.totp_enabled:
        flash("Two-Factor Authentication is already enabled.", "info")
        return redirect(url_for("credentials.dashboard"))

    if request.method == "POST":
        # Secret stored in session during setup
        secret = session.get("totp_setup_secret")
        if not secret:
            flash("Session expired. Please try again.", "warning")
            return redirect(url_for("security.twofa_setup"))

        code = request.form.get("code", "").strip().replace(" ", "")
        if not code or len(code) != 6:
            flash("Please enter a valid 6-digit code.", "danger")
            return render_template("security/2fa_setup.html", secret=secret, qr_b64=session.get("totp_setup_qr"), verify_step=True)

        totp = pyotp.TOTP(secret)
        if not totp.verify(code, valid_window=1):
            flash("Invalid code. Please try again.", "danger")
            return render_template("security/2fa_setup.html", secret=secret, qr_b64=session.get("totp_setup_qr"), verify_step=True)

        current_user.totp_secret = secret
        current_user.totp_enabled = True
        db.session.commit()
        session.pop("totp_setup_secret", None)
        session.pop("totp_setup_qr", None)
        flash("Two-Factor Authentication has been enabled. Use your authenticator app when logging in.", "success")
        return redirect(url_for("credentials.dashboard"))

    # Generate secret for display (store in session for verification step)
    secret = pyotp.random_base32()
    session["totp_setup_secret"] = secret
    totp = pyotp.TOTP(secret)
    uri = totp.provisioning_uri(
        name=current_user.username,
        issuer_name="Secure Password Manager",
    )
    qr = qrcode.QRCode(version=1, box_size=8, border=4)
    qr.add_data(uri)
    qr.make(fit=True)
    img = qr.make_image(fill_color="#1e40af", back_color="white")
    buffer = io.BytesIO()
    img.save(buffer, format="PNG")
    qr_b64 = base64.b64encode(buffer.getvalue()).decode()
    session["totp_setup_qr"] = qr_b64

    return render_template("security/2fa_setup.html", secret=secret, qr_b64=qr_b64, verify_step=False)


@security_bp.route("/2fa/disable", methods=["POST"])
@login_required
def twofa_disable():
    """Disable 2FA (requires password)."""
    from app.crypto import verify_password
    password = request.form.get("password")
    if not password or not verify_password(password, current_user.password_hash):
        flash("Invalid password. 2FA was not disabled.", "danger")
        return redirect(url_for("security.twofa_setup"))
    current_user.totp_secret = None
    current_user.totp_enabled = False
    db.session.commit()
    flash("Two-Factor Authentication has been disabled.", "success")
    return redirect(url_for("credentials.dashboard"))


# ---------- Password Health Dashboard ----------


def _calculate_password_strength(password: str) -> dict:
    """Calculate password strength score."""
    score = 0
    issues = []
    if len(password) >= 8:
        score += 1
    else:
        issues.append("Too short (min 8 characters)")
    if len(password) >= 12:
        score += 1
    if any(c.isupper() for c in password):
        score += 1
    else:
        issues.append("Add uppercase letters")
    if any(c.islower() for c in password):
        score += 1
    else:
        issues.append("Add lowercase letters")
    if any(c.isdigit() for c in password):
        score += 1
    else:
        issues.append("Add numbers")
    if any(c in "!@#$%^&*()_+-=[]{}|;:,.<>?" for c in password):
        score += 1
    else:
        issues.append("Add special characters")

    if score <= 2:
        strength = "weak"
        color = "red"
    elif score <= 4:
        strength = "fair"
        color = "amber"
    elif score <= 5:
        strength = "good"
        color = "emerald"
    else:
        strength = "strong"
        color = "green"

    return {"score": score, "strength": strength, "color": color, "issues": issues}


@security_bp.route("/password-health")
@login_required
def password_health():
    """Password Health Dashboard - analyze stored credentials."""
    master_password = get_master_password_from_session()
    if not master_password:
        flash("Unlock your vault first to view password health.", "warning")
        return redirect(url_for("credentials.dashboard"))

    credentials = Credential.query.filter_by(user_id=current_user.id).all()
    health_data = []
    reused = {}
    breached = []

    for cred in credentials:
        try:
            pwd = decrypt_credential(cred.encrypted_password, master_password)
        except ValueError:
            continue
        strength = _calculate_password_strength(pwd)
        health_data.append({
            "id": cred.id,
            "site_name": cred.site_name,
            "strength": strength,
            "length": len(pwd),
        })
        # Track reuse
        pwd_hash = hashlib.sha256(pwd.encode()).hexdigest()
        if pwd_hash not in reused:
            reused[pwd_hash] = []
        reused[pwd_hash].append(cred.site_name)

    # Mark reused passwords
    reuse_issues = []
    for pwd_hash, sites in reused.items():
        if len(sites) > 1:
            for h in health_data:
                if h["site_name"] in sites:
                    h["reused"] = [s for s in sites if s != h["site_name"]]
                    break
            reuse_issues.append(sites)

    strong_count = sum(1 for h in health_data if h["strength"]["strength"] in ("strong", "good"))
    weak_count = sum(1 for h in health_data if h["strength"]["strength"] in ("weak", "fair"))
    total_score = 0
    if health_data:
        # Score out of 100 with penalties for weak/reused passwords.
        avg_strength = sum(h["strength"]["score"] for h in health_data) / (len(health_data) * 6)
        reuse_penalty = min(0.4, len(reuse_issues) * 0.08)
        total_score = int(max(0, min(100, (avg_strength - reuse_penalty) * 100)))

    return render_template(
        "security/password_health.html",
        health_data=health_data,
        reuse_issues=reuse_issues,
        total=len(health_data),
        strong_count=strong_count,
        weak_count=weak_count,
        total_score=total_score,
    )


# ---------- Secure Notes Vault ----------


@security_bp.route("/notes")
@login_required
def notes_list():
    """List secure notes."""
    master_password = get_master_password_from_session()
    if not master_password:
        flash("Unlock your vault first to view notes.", "warning")
        return redirect(url_for("credentials.dashboard"))

    notes = SecureNote.query.filter_by(user_id=current_user.id).order_by(SecureNote.updated_at.desc()).all()
    decrypted = []
    for n in notes:
        try:
            content = decrypt_credential(n.encrypted_content, master_password)
            decrypted.append({"id": n.id, "title": n.title, "content": content, "updated_at": n.updated_at})
        except ValueError:
            decrypted.append({"id": n.id, "title": n.title, "content": "[Decryption failed]", "updated_at": n.updated_at})

    return render_template("security/notes_list.html", notes=decrypted)


@security_bp.route("/notes/add", methods=["GET", "POST"])
@login_required
def notes_add():
    """Add secure note."""
    master_password = get_master_password_from_session()
    if not master_password:
        flash("Unlock your vault first to add notes.", "warning")
        return redirect(url_for("credentials.dashboard"))

    form = SecureNoteForm()
    if form.validate_on_submit():
        encrypted_content, _ = encrypt_credential(form.content.data or "", master_password)
        note = SecureNote(
            user_id=current_user.id,
            title=form.title.data.strip(),
            encrypted_content=encrypted_content,
        )
        db.session.add(note)
        db.session.commit()
        flash("Note saved securely.", "success")
        return redirect(url_for("security.notes_list"))

    return render_template("security/note_form.html", form=form, note=None)


@security_bp.route("/notes/edit/<int:id>", methods=["GET", "POST"])
@login_required
def notes_edit(id):
    """Edit secure note."""
    note = SecureNote.query.filter_by(id=id, user_id=current_user.id).first_or_404()
    master_password = get_master_password_from_session()
    if not master_password:
        flash("Unlock your vault first.", "warning")
        return redirect(url_for("credentials.dashboard"))

    form = SecureNoteForm()
    if form.validate_on_submit():
        encrypted_content, _ = encrypt_credential(form.content.data or "", master_password)
        note.title = form.title.data.strip()
        note.encrypted_content = encrypted_content
        db.session.commit()
        flash("Note updated.", "success")
        return redirect(url_for("security.notes_list"))

    if request.method == "GET":
        try:
            form.title.data = note.title
            form.content.data = decrypt_credential(note.encrypted_content, master_password)
        except ValueError:
            flash("Could not decrypt note.", "danger")
            return redirect(url_for("security.notes_list"))

    return render_template("security/note_form.html", form=form, note=note)


@security_bp.route("/notes/delete/<int:id>", methods=["POST"])
@login_required
def notes_delete(id):
    """Delete secure note."""
    note = SecureNote.query.filter_by(id=id, user_id=current_user.id).first_or_404()
    db.session.delete(note)
    db.session.commit()
    flash("Note deleted.", "success")
    return redirect(url_for("security.notes_list"))


# ---------- Data Breach Checker ----------


def _check_password_breached(password: str) -> int:
    """Check password against HaveIBeenPwned. Returns count of breaches (0 if safe)."""
    sha1 = hashlib.sha1(password.encode("utf-8")).hexdigest().upper()
    prefix, suffix = sha1[:5], sha1[5:]
    try:
        r = requests.get(HIBP_API + prefix, timeout=5)
        if r.status_code != 200:
            return 0
        for line in r.text.splitlines():
            hash_suffix, count = line.split(":")
            if hash_suffix == suffix:
                return int(count)
    except Exception:
        pass
    return 0


@security_bp.route("/breach-check")
@login_required
def breach_check():
    """Data Breach Checker - check credentials against HaveIBeenPwned."""
    master_password = get_master_password_from_session()
    if not master_password:
        flash("Unlock your vault first to run breach check.", "warning")
        return redirect(url_for("credentials.dashboard"))

    credentials = Credential.query.filter_by(user_id=current_user.id).all()
    results = []
    for cred in credentials:
        try:
            pwd = decrypt_credential(cred.encrypted_password, master_password)
        except ValueError:
            continue
        count = _check_password_breached(pwd)
        results.append({
            "site_name": cred.site_name,
            "breached": count > 0,
            "count": count,
        })

    return render_template("security/breach_check.html", results=results)


@security_bp.route("/breach-check/single", methods=["POST"])
@login_required
def breach_check_single():
    """Check a single password (e.g. before adding)."""
    password = request.form.get("password")
    if not password:
        return jsonify({"error": "No password provided"}), 400
    count = _check_password_breached(password)
    return jsonify({"breached": count > 0, "count": count})


# ---------- Emergency Access ----------


# ---------- Login Activity Monitoring ----------


@security_bp.route("/activity")
@login_required
def login_activity():
    """Show login history and generated security alerts."""
    events = (
        LoginEvent.query.filter_by(user_id=current_user.id)
        .order_by(LoginEvent.created_at.desc())
        .limit(100)
        .all()
    )
    alerts = (
        SecurityAlert.query.filter_by(user_id=current_user.id)
        .order_by(SecurityAlert.created_at.desc())
        .limit(50)
        .all()
    )
    unread_alerts = SecurityAlert.query.filter_by(user_id=current_user.id, is_read=False).count()
    return render_template(
        "security/login_activity.html",
        events=events,
        alerts=alerts,
        unread_alerts=unread_alerts,
    )


@security_bp.route("/activity/alerts/mark-all-read", methods=["POST"])
@login_required
def mark_all_alerts_read():
    """Mark all security alerts as read."""
    SecurityAlert.query.filter_by(user_id=current_user.id, is_read=False).update({"is_read": True})
    db.session.commit()
    flash("All alerts marked as read.", "success")
    return redirect(url_for("security.login_activity"))


@security_bp.route("/theme/toggle", methods=["POST"])
@login_required
def toggle_theme():
    """Toggle dark mode preference."""
    current_user.dark_mode = not bool(current_user.dark_mode)
    db.session.commit()
    return jsonify({"dark_mode": bool(current_user.dark_mode)})


@security_bp.route("/api-tokens", methods=["GET", "POST"])
@login_required
def api_tokens():
    """Manage API tokens for browser extension and sync clients."""
    form = ApiTokenForm()
    plain_token = None
    if form.validate_on_submit():
        token = secrets.token_urlsafe(32)
        token_hash = hashlib.sha256(token.encode("utf-8")).hexdigest()
        row = ApiToken(user_id=current_user.id, name=form.name.data.strip(), token_hash=token_hash)
        db.session.add(row)
        db.session.commit()
        plain_token = token
        flash("API token generated. Copy it now; it won't be shown again.", "success")

    tokens = (
        ApiToken.query.filter_by(user_id=current_user.id)
        .order_by(ApiToken.created_at.desc())
        .all()
    )
    return render_template("security/api_tokens.html", tokens=tokens, form=form, plain_token=plain_token)


@security_bp.route("/api-tokens/revoke/<int:id>", methods=["POST"])
@login_required
def revoke_api_token(id):
    row = ApiToken.query.filter_by(id=id, user_id=current_user.id).first_or_404()
    row.revoked = True
    row.last_used_at = datetime.utcnow()
    db.session.commit()
    flash("API token revoked.", "info")
    return redirect(url_for("security.api_tokens"))


# ---------- Emergency Access ----------


@security_bp.route("/emergency-access")
@login_required
def emergency_access():
    """Manage emergency contacts and pending requests."""
    contacts = EmergencyContact.query.filter_by(owner_id=current_user.id).all()
    requests_list = EmergencyAccessRequest.query.filter_by(owner_id=current_user.id).order_by(EmergencyAccessRequest.requested_at.desc()).limit(20).all()
    return render_template("security/emergency_access.html", contacts=contacts, requests_list=requests_list)


@security_bp.route("/emergency-access/add", methods=["POST"])
@login_required
def emergency_contact_add():
    """Add emergency contact."""
    form = EmergencyContactForm(request.form)
    if form.validate():
        existing = EmergencyContact.query.filter_by(owner_id=current_user.id, email=form.email.data.lower()).first()
        if existing:
            flash("This contact is already in your list.", "warning")
        else:
            contact = EmergencyContact(
                owner_id=current_user.id,
                email=form.email.data.lower().strip(),
                name=form.name.data.strip() or None,
            )
            db.session.add(contact)
            db.session.commit()
            flash("Emergency contact added.", "success")
    else:
        for field, errors in form.errors.items():
            for e in errors:
                flash(e, "danger")
    return redirect(url_for("security.emergency_access"))


@security_bp.route("/emergency-access/remove/<int:id>", methods=["POST"])
@login_required
def emergency_contact_remove(id):
    """Remove emergency contact."""
    contact = EmergencyContact.query.filter_by(id=id, owner_id=current_user.id).first_or_404()
    db.session.delete(contact)
    db.session.commit()
    flash("Contact removed.", "success")
    return redirect(url_for("security.emergency_access"))


@security_bp.route("/emergency-access/request/<int:id>/approve", methods=["POST"])
@login_required
def emergency_request_approve(id):
    """Approve emergency access request."""
    from datetime import datetime
    req = EmergencyAccessRequest.query.filter_by(id=id, owner_id=current_user.id).first_or_404()
    if req.status != "pending":
        flash("Request already processed.", "info")
        return redirect(url_for("security.emergency_access"))
    req.status = "approved"
    req.resolved_at = datetime.utcnow()
    db.session.commit()
    flash("Emergency access granted. The contact has been notified.", "success")
    return redirect(url_for("security.emergency_access"))


@security_bp.route("/emergency-access/request/<int:id>/deny", methods=["POST"])
@login_required
def emergency_request_deny(id):
    """Deny emergency access request."""
    from datetime import datetime
    req = EmergencyAccessRequest.query.filter_by(id=id, owner_id=current_user.id).first_or_404()
    if req.status != "pending":
        flash("Request already processed.", "info")
        return redirect(url_for("security.emergency_access"))
    req.status = "denied"
    req.resolved_at = datetime.utcnow()
    db.session.commit()
    flash("Emergency access request denied.", "info")
    return redirect(url_for("security.emergency_access"))


@security_bp.route("/emergency-access/request-access", methods=["GET", "POST"])
def emergency_request_access():
    """Trusted contact requests emergency access (public page with token)."""
    from app.models import User
    # Simplified: in production, you'd send a unique link per contact
    # For now, we need owner email + contact email to look up
    if request.method == "GET":
        return render_template("security/emergency_request_form.html")
    owner_email = request.form.get("owner_email", "").strip().lower()
    contact_email = request.form.get("contact_email", "").strip().lower()
    if not owner_email or not contact_email:
        flash("Both emails are required.", "danger")
        return redirect(url_for("security.emergency_request_access"))

    owner = User.query.filter_by(email=owner_email).first()
    if not owner:
        flash("Account not found. Please check the email.", "danger")
        return redirect(url_for("security.emergency_request_access"))

    contact = EmergencyContact.query.filter_by(owner_id=owner.id, email=contact_email).first()
    if not contact:
        flash("You are not listed as an emergency contact for this account.", "danger")
        return redirect(url_for("security.emergency_request_access"))

    # Check for existing pending request
    existing = EmergencyAccessRequest.query.filter_by(owner_id=owner.id, contact_id=contact.id, status="pending").first()
    if existing:
        flash("You already have a pending request. The account owner will review it.", "info")
        return redirect(url_for("security.emergency_request_access"))

    req = EmergencyAccessRequest(owner_id=owner.id, contact_id=contact.id, status="pending")
    db.session.add(req)
    db.session.commit()
    flash("Your emergency access request has been sent. The account owner will review it.", "success")
    return redirect(url_for("security.emergency_request_access"))
