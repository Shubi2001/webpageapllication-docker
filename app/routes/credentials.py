"""
Credential management routes: add, view, edit, delete.

Security:
- All routes require authentication
- Credentials decrypted only after user provides master password (in session)
- CSRF protection on all forms
- SQL injection prevented via SQLAlchemy ORM (parameterized queries)
"""

from datetime import datetime
import base64
import hashlib
import json
import secrets
import string

import requests
from cryptography.fernet import Fernet
from flask import Blueprint, render_template, redirect, url_for, flash, request, abort, jsonify, current_app
from flask_login import login_required, current_user

from app import db
from app.models import Credential, SecurityAlert, LoginEvent, User, SharedCredential, ApiToken
from app.forms import CredentialForm, ShareCredentialForm
from app.crypto import encrypt_credential, decrypt_credential, verify_password

credentials_bp = Blueprint("credentials", __name__)
HIBP_API = "https://api.pwnedpasswords.com/range/"


def get_master_password():
    """
    Retrieve master password from session.
    Stored temporarily during login for the session - consider using a more
    secure approach like re-prompting for sensitive operations in production.
    """
    from flask import session
    return session.get("master_password")


def store_master_password_in_session(password: str):
    """Store master password in session for decryption during this session."""
    from flask import session
    session["master_password"] = password


def _check_password_breached(password: str) -> int:
    """HaveIBeenPwned k-anonymity check. Returns breach count."""
    sha1 = hashlib.sha1(password.encode("utf-8")).hexdigest().upper()
    prefix, suffix = sha1[:5], sha1[5:]
    try:
        r = requests.get(HIBP_API + prefix, timeout=4)
        if r.status_code != 200:
            return 0
        for line in r.text.splitlines():
            hash_suffix, count = line.split(":")
            if hash_suffix == suffix:
                return int(count)
    except Exception:
        return 0
    return 0


def _touch_sync_timestamp() -> None:
    current_user.last_sync_at = datetime.utcnow()
    db.session.commit()


def _app_fernet() -> Fernet:
    # Derive a stable 32-byte key from SECRET_KEY for app-level payload encryption.
    secret = current_app.config.get("SECRET_KEY", "")
    digest = hashlib.sha256(secret.encode("utf-8")).digest()
    return Fernet(base64.urlsafe_b64encode(digest))


@credentials_bp.route("/")
@login_required
def dashboard():
    """Dashboard showing list of saved credentials."""
    credentials = Credential.query.filter_by(user_id=current_user.id).order_by(Credential.site_name).all()
    master_password = get_master_password()
    unread_alerts = SecurityAlert.query.filter_by(user_id=current_user.id, is_read=False).count()
    recent_logins = (
        LoginEvent.query.filter_by(user_id=current_user.id, success=True)
        .order_by(LoginEvent.created_at.desc())
        .limit(5)
        .all()
    )

    # Performance optimization:
    # Do not decrypt every credential on page load. Render masked values and
    # decrypt a single row only when user clicks "View".
    credential_rows = [
        {
            "id": c.id,
            "site_name": c.site_name,
            "username": "********",
            "password": "********",
        }
        for c in credentials
    ]

    return render_template(
        "dashboard.html",
        credentials=credential_rows,
        master_password_set=bool(master_password),
        unread_alerts=unread_alerts,
        recent_logins=recent_logins,
    )


@credentials_bp.route("/reveal/<int:id>", methods=["GET"])
@login_required
def reveal(id):
    """
    Reveal a single credential on demand.

    This avoids expensive bulk decryption on dashboard load.
    """
    master_password = get_master_password()
    if not master_password:
        return jsonify({"error": "Vault is locked"}), 403

    credential = Credential.query.filter_by(id=id, user_id=current_user.id).first_or_404()
    try:
        decrypted_username = decrypt_credential(credential.encrypted_username, master_password)
        decrypted_password = decrypt_credential(credential.encrypted_password, master_password)
    except ValueError:
        return jsonify({"error": "Could not decrypt credential"}), 400

    return jsonify(
        {
            "id": credential.id,
            "username": decrypted_username,
            "password": decrypted_password,
        }
    )


@credentials_bp.route("/unlock", methods=["POST"])
@login_required
def unlock():
    """Store master password in session for decryption (re-verify on each session)."""
    from flask import session
    password = request.form.get("master_password")
    if not password:
        flash("Please enter your master password.", "warning")
        return redirect(url_for("credentials.dashboard"))

    # Verify password is correct
    from app.crypto import verify_password
    if not verify_password(password, current_user.password_hash):
        flash("Invalid master password.", "danger")
        return redirect(url_for("credentials.dashboard"))

    store_master_password_in_session(password)
    flash("Vault unlocked.", "success")
    return redirect(url_for("credentials.dashboard"))


@credentials_bp.route("/lock", methods=["POST"])
@login_required
def lock():
    """Remove master password from session."""
    from flask import session
    session.pop("master_password", None)
    flash("Vault locked.", "info")
    return redirect(url_for("credentials.dashboard"))


@credentials_bp.route("/add", methods=["GET", "POST"])
@login_required
def add():
    """Add a new credential. Encrypts before storage."""
    master_password = get_master_password()
    if not master_password:
        flash("Please unlock your vault first.", "warning")
        return redirect(url_for("credentials.dashboard"))

    form = CredentialForm()
    if form.validate_on_submit():
        encrypted_username, _ = encrypt_credential(form.username.data, master_password)
        encrypted_password, _ = encrypt_credential(form.password.data, master_password)

        credential = Credential(
            user_id=current_user.id,
            site_name=form.site_name.data.strip(),
            encrypted_username=encrypted_username,
            encrypted_password=encrypted_password,
        )
        db.session.add(credential)
        db.session.commit()
        _touch_sync_timestamp()

        # Automatic breach alert generation
        breach_count = _check_password_breached(form.password.data)
        if breach_count > 0:
            alert = SecurityAlert(
                user_id=current_user.id,
                alert_type="breach_password",
                severity="high",
                message=f"Breach alert: password for {credential.site_name} appears in {breach_count} known breaches.",
                context=f"credential_id={credential.id}",
            )
            db.session.add(alert)
            db.session.commit()

        flash("Credential added successfully.", "success")
        return redirect(url_for("credentials.dashboard"))

    return render_template("credential_form.html", form=form, credential=None)


@credentials_bp.route("/edit/<int:id>", methods=["GET", "POST"])
@login_required
def edit(id):
    """Edit an existing credential."""
    credential = Credential.query.filter_by(id=id, user_id=current_user.id).first_or_404()

    master_password = get_master_password()
    if not master_password:
        flash("Please unlock your vault first.", "warning")
        return redirect(url_for("credentials.dashboard"))

    form = CredentialForm()
    if form.validate_on_submit():
        encrypted_username, _ = encrypt_credential(form.username.data, master_password)
        encrypted_password, _ = encrypt_credential(form.password.data, master_password)

        credential.site_name = form.site_name.data.strip()
        credential.encrypted_username = encrypted_username
        credential.encrypted_password = encrypted_password
        db.session.commit()
        _touch_sync_timestamp()

        breach_count = _check_password_breached(form.password.data)
        if breach_count > 0:
            alert = SecurityAlert(
                user_id=current_user.id,
                alert_type="breach_password",
                severity="high",
                message=f"Breach alert: updated password for {credential.site_name} appears in {breach_count} known breaches.",
                context=f"credential_id={credential.id}",
            )
            db.session.add(alert)
            db.session.commit()

        flash("Credential updated successfully.", "success")
        return redirect(url_for("credentials.dashboard"))

    if request.method == "GET":
        try:
            form.site_name.data = credential.site_name
            form.username.data = decrypt_credential(credential.encrypted_username, master_password)
            form.password.data = decrypt_credential(credential.encrypted_password, master_password)
        except ValueError:
            flash("Could not decrypt credential.", "danger")
            return redirect(url_for("credentials.dashboard"))

    return render_template("credential_form.html", form=form, credential=credential)


@credentials_bp.route("/delete/<int:id>", methods=["POST"])
@login_required
def delete(id):
    """Delete a credential."""
    credential = Credential.query.filter_by(id=id, user_id=current_user.id).first_or_404()
    db.session.delete(credential)
    db.session.commit()
    _touch_sync_timestamp()
    flash("Credential deleted.", "success")
    return redirect(url_for("credentials.dashboard"))


@credentials_bp.route("/generate-password", methods=["GET"])
@login_required
def generate_password():
    """Generate a strong random password."""
    length = max(12, min(int(request.args.get("length", 16)), 64))
    alphabet = string.ascii_letters + string.digits + "!@#$%^&*()-_=+[]{};:,.?"
    password = "".join(secrets.choice(alphabet) for _ in range(length))
    return jsonify({"password": password})


@credentials_bp.route("/share/<int:id>", methods=["GET", "POST"])
@login_required
def share_credential(id):
    """Share a credential securely with another registered user."""
    credential = Credential.query.filter_by(id=id, user_id=current_user.id).first_or_404()
    master_password = get_master_password()
    if not master_password:
        flash("Unlock your vault first to share credentials.", "warning")
        return redirect(url_for("credentials.dashboard"))

    form = ShareCredentialForm()
    if form.validate_on_submit():
        recipient = User.query.filter_by(username=form.recipient_username.data.strip()).first()
        if not recipient:
            flash("Recipient user not found.", "danger")
            return render_template("share_credential.html", form=form, credential=credential)
        if recipient.id == current_user.id:
            flash("You cannot share a credential with yourself.", "warning")
            return render_template("share_credential.html", form=form, credential=credential)

        try:
            decrypted_username = decrypt_credential(credential.encrypted_username, master_password)
            decrypted_password = decrypt_credential(credential.encrypted_password, master_password)
        except ValueError:
            flash("Could not decrypt credential for sharing.", "danger")
            return redirect(url_for("credentials.dashboard"))

        payload = json.dumps({"username": decrypted_username, "password": decrypted_password})
        encrypted_payload = _app_fernet().encrypt(payload.encode("utf-8")).decode("utf-8")

        share = SharedCredential(
            sender_id=current_user.id,
            recipient_id=recipient.id,
            site_name=credential.site_name,
            encrypted_payload=encrypted_payload,
            note=(form.note.data or "").strip() or None,
        )
        db.session.add(share)
        db.session.commit()
        flash(f"Credential shared with {recipient.username}.", "success")
        return redirect(url_for("credentials.shared_with_me"))

    return render_template("share_credential.html", form=form, credential=credential)


@credentials_bp.route("/shared-with-me")
@login_required
def shared_with_me():
    """List credentials shared with current user."""
    shares = (
        SharedCredential.query.filter_by(recipient_id=current_user.id, revoked=False)
        .order_by(SharedCredential.created_at.desc())
        .all()
    )
    rows = []
    fernet = _app_fernet()
    for s in shares:
        try:
            payload = json.loads(fernet.decrypt(s.encrypted_payload.encode("utf-8")).decode("utf-8"))
            rows.append(
                {
                    "id": s.id,
                    "site_name": s.site_name,
                    "username": payload.get("username", ""),
                    "password": payload.get("password", ""),
                    "sender": s.sender.username if s.sender else "Unknown",
                    "note": s.note,
                    "created_at": s.created_at,
                }
            )
        except Exception:
            rows.append(
                {
                    "id": s.id,
                    "site_name": s.site_name,
                    "username": "[Unavailable]",
                    "password": "[Unavailable]",
                    "sender": s.sender.username if s.sender else "Unknown",
                    "note": s.note,
                    "created_at": s.created_at,
                }
            )
    return render_template("shared_with_me.html", shares=rows)


@credentials_bp.route("/sync", methods=["GET"])
@login_required
def sync_state():
    """
    Lightweight cross-device sync state endpoint.
    """
    count = Credential.query.filter_by(user_id=current_user.id).count()
    latest = (
        Credential.query.filter_by(user_id=current_user.id)
        .order_by(Credential.updated_at.desc())
        .first()
    )
    return jsonify(
        {
            "credential_count": count,
            "last_sync_at": (current_user.last_sync_at.isoformat() if current_user.last_sync_at else None),
            "latest_update": (latest.updated_at.isoformat() if latest else None),
        }
    )


def _token_owner() -> User | None:
    """
    Resolve API token from Authorization: Bearer <token>.
    """
    auth_header = request.headers.get("Authorization", "")
    if not auth_header.startswith("Bearer "):
        return None
    token = auth_header.split(" ", 1)[1].strip()
    token_hash = hashlib.sha256(token.encode("utf-8")).hexdigest()
    row = ApiToken.query.filter_by(token_hash=token_hash, revoked=False).first()
    if not row:
        return None
    row.last_used_at = datetime.utcnow()
    db.session.commit()
    return row.user


@credentials_bp.route("/api/v1/credentials", methods=["GET"])
def api_credentials_list():
    """
    Browser extension endpoint: list site names and ids.
    """
    owner = _token_owner()
    if not owner:
        return jsonify({"error": "Unauthorized"}), 401
    creds = Credential.query.filter_by(user_id=owner.id).order_by(Credential.site_name).all()
    return jsonify({"items": [{"id": c.id, "site_name": c.site_name} for c in creds]})


@credentials_bp.route("/api/v1/reveal/<int:id>", methods=["POST"])
def api_reveal_credential(id):
    """
    Browser extension endpoint: reveal one credential with vault password.
    """
    owner = _token_owner()
    if not owner:
        return jsonify({"error": "Unauthorized"}), 401
    master_password = request.headers.get("X-Master-Password", "")
    if not master_password or not owner.password_hash or not verify_password(master_password, owner.password_hash):
        return jsonify({"error": "Invalid vault password"}), 403

    cred = Credential.query.filter_by(id=id, user_id=owner.id).first()
    if not cred:
        return jsonify({"error": "Credential not found"}), 404
    try:
        username = decrypt_credential(cred.encrypted_username, master_password)
        password = decrypt_credential(cred.encrypted_password, master_password)
    except ValueError:
        return jsonify({"error": "Decryption failed"}), 400
    return jsonify({"site_name": cred.site_name, "username": username, "password": password})
