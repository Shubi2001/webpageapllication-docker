"""
Authentication routes: register, login, logout.

Security measures:
- Passwords hashed with bcrypt before storage
- CSRF protection via Flask-WTF on all forms
- Session management via Flask-Login
- Redirect to next page after login
"""

from flask import Blueprint, render_template, redirect, url_for, flash, request
from flask_login import login_user, logout_user, login_required, current_user

from app import db
from app.models import User
from app.forms import RegistrationForm, LoginForm, TOTPVerifyForm
from app.crypto import hash_password, verify_password
from app.monitoring import record_login_event

auth_bp = Blueprint("auth", __name__)

# Placeholder for OAuth users until they set vault password (for DBs with NOT NULL password_hash)
OAUTH_PLACEHOLDER_HASH = hash_password("__oauth_pending_set_vault__")


@auth_bp.route("/register", methods=["GET", "POST"])
def register():
    """Register a new user. Password is hashed before storage."""
    if current_user.is_authenticated:
        return redirect(url_for("credentials.dashboard"))

    form = RegistrationForm()
    if form.validate_on_submit():
        # Hash password - never store plaintext
        password_hash = hash_password(form.password.data)

        user = User(
            username=form.username.data,
            email=(form.email.data or "").strip() or None,
            password_hash=password_hash,
        )
        db.session.add(user)
        db.session.commit()

        flash("Registration successful. Please log in.", "success")
        return redirect(url_for("auth.login"))

    return render_template("register.html", form=form)


@auth_bp.route("/login", methods=["GET", "POST"])
def login():
    """Log in user. Verifies password with constant-time comparison."""
    if current_user.is_authenticated:
        return redirect(url_for("credentials.dashboard"))

    form = LoginForm()
    if form.validate_on_submit():
        user = User.query.filter_by(username=form.username.data).first()

        if user and user.password_hash and verify_password(form.password.data, user.password_hash):
            # If 2FA enabled, require verification before completing login
            if user.totp_enabled:
                from flask import session
                session["pending_2fa_user_id"] = user.id
                session["pending_2fa_password"] = form.password.data
                session["pending_2fa_remember"] = form.remember_me.data
                return redirect(url_for("auth.verify_2fa"))

            login_user(user, remember=form.remember_me.data)

            # Store master password in session for credential decryption
            # (same as login password - user's master password)
            from flask import session
            session["master_password"] = form.password.data
            record_login_event(
                user_id=user.id,
                attempted_username=user.username,
                success=True,
                auth_method="password",
            )

            # Redirect to next page or dashboard (prevents open redirect)
            next_page = request.args.get("next")
            if next_page and next_page.startswith("/"):
                return redirect(next_page)
            return redirect(url_for("credentials.dashboard"))
        else:
            record_login_event(
                user_id=user.id if user else None,
                attempted_username=form.username.data,
                success=False,
                auth_method="password",
                failure_reason="invalid_credentials",
            )
            # Generic message to prevent user enumeration
            flash("Invalid username or password.", "danger")

    return render_template("login.html", form=form)


def _oauth_callback(provider: str, get_user_info):
    """Handle OAuth callback: fetch user info, create/find user, login."""
    user_info = get_user_info()
    if not user_info:
        flash(f"Failed to get {provider} user info.", "danger")
        return redirect(url_for("auth.login"))

    oauth_id = str(user_info.get("id", ""))
    email = user_info.get("email") or user_info.get("mail") or ""
    name = user_info.get("name") or user_info.get("login") or user_info.get("username") or email or f"{provider}_{oauth_id}"
    
    # Create username from email or name
    username = email.split("@")[0] if email else name
    if not username:
        username = f"{provider}_{oauth_id}"
    
    # Ensure unique username
    existing = User.query.filter_by(oauth_provider=provider, oauth_id=oauth_id).first()
    if existing:
        user = existing
    else:
        # Check if username exists (from different provider)
        base_username = username
        counter = 1
        while User.query.filter_by(username=username).first():
            username = f"{base_username}_{counter}"
            counter += 1
        
        user = User(
            username=username,
            email=email or None,
            oauth_provider=provider,
            oauth_id=oauth_id,
            password_hash=OAUTH_PLACEHOLDER_HASH,  # Placeholder until they set vault password
        )
        db.session.add(user)
        db.session.commit()

    login_user(user, remember=True)
    record_login_event(
        user_id=user.id,
        attempted_username=user.username,
        success=True,
        auth_method=provider,
    )
    
    # OAuth users need to set vault password on first login
    if not user.password_hash or verify_password("__oauth_pending_set_vault__", user.password_hash):
        return redirect(url_for("auth.set_vault_password"))
    
    # Existing OAuth user - redirect to dashboard (they'll need to unlock vault)
    return redirect(url_for("credentials.dashboard"))


@auth_bp.route("/google/callback")
def google_callback():
    """Handle Google OAuth callback."""
    from flask_dance.contrib.google import google
    
    def get_info():
        if not google.authorized:
            return None
        resp = google.get("/oauth2/v2/userinfo")
        return resp.json() if resp.ok else None
    
    return _oauth_callback("google", get_info)


@auth_bp.route("/github/callback")
def github_callback():
    """Handle GitHub OAuth callback."""
    from flask_dance.contrib.github import github
    
    def get_info():
        if not github.authorized:
            return None
        resp = github.get("/user")
        if not resp.ok:
            return None
        data = resp.json()
        if not data.get("email"):
            emails = github.get("/user/emails")
            if emails.ok and emails.json():
                data["email"] = next((e["email"] for e in emails.json() if e.get("primary")), emails.json()[0].get("email"))
        return data
    
    return _oauth_callback("github", get_info)


@auth_bp.route("/facebook/callback")
def facebook_callback():
    """Handle Facebook OAuth callback."""
    from flask_dance.contrib.facebook import facebook
    
    def get_info():
        if not facebook.authorized:
            return None
        resp = facebook.get("/me?fields=id,name,email")
        return resp.json() if resp.ok else None
    
    return _oauth_callback("facebook", get_info)


@auth_bp.route("/set-vault-password", methods=["GET", "POST"])
@login_required
def set_vault_password():
    """OAuth users set their vault password on first login."""
    from flask import session
    from app.forms import SetVaultPasswordForm
    
    # Already has real vault password (not placeholder)
    if current_user.password_hash and not verify_password("__oauth_pending_set_vault__", current_user.password_hash):
        return redirect(url_for("credentials.dashboard"))

    form = SetVaultPasswordForm()
    if form.validate_on_submit():
        current_user.password_hash = hash_password(form.password.data)
        db.session.commit()
        session["master_password"] = form.password.data
        flash("Vault password set. You can now add credentials.", "success")
        return redirect(url_for("credentials.dashboard"))

    return render_template("set_vault_password.html", form=form)


@auth_bp.route("/verify-2fa", methods=["GET", "POST"])
def verify_2fa():
    """Verify 2FA code to complete login."""
    from flask import session
    from app.models import User
    import pyotp

    user_id = session.get("pending_2fa_user_id")
    if not user_id:
        flash("Please log in first.", "info")
        return redirect(url_for("auth.login"))

    user = User.query.get(user_id)
    if not user or not user.totp_enabled:
        session.pop("pending_2fa_user_id", None)
        session.pop("pending_2fa_password", None)
        session.pop("pending_2fa_remember", None)
        return redirect(url_for("auth.login"))

    form = TOTPVerifyForm()
    if form.validate_on_submit():
        code = form.code.data.strip().replace(" ", "")
        totp = pyotp.TOTP(user.totp_secret)
        if totp.verify(code, valid_window=1):
            session.pop("pending_2fa_user_id", None)
            password = session.pop("pending_2fa_password", None)
            remember = session.pop("pending_2fa_remember", False)
            login_user(user, remember=remember)
            session["master_password"] = password
            record_login_event(
                user_id=user.id,
                attempted_username=user.username,
                success=True,
                auth_method="password",
            )
            flash("Login successful.", "success")
            next_page = request.args.get("next")
            if next_page and next_page.startswith("/"):
                return redirect(next_page)
            return redirect(url_for("credentials.dashboard"))
        else:
            record_login_event(
                user_id=user.id,
                attempted_username=user.username,
                success=False,
                auth_method="password",
                failure_reason="invalid_2fa_code",
            )
            flash("Invalid verification code. Please try again.", "danger")

    return render_template("auth/verify_2fa.html", form=form)


@auth_bp.route("/logout")
@login_required
def logout():
    """Log out the current user and clear session."""
    from flask import session
    session.pop("master_password", None)  # Clear master password from session
    logout_user()
    flash("You have been logged out.", "info")
    return redirect(url_for("auth.login"))
