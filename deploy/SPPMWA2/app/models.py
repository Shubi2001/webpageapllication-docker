"""
Database models for the password manager.

Uses SQLAlchemy ORM - all queries are parameterized, preventing SQL injection.
"""

from datetime import datetime

from flask_login import UserMixin
from app import db


class User(UserMixin, db.Model):
    """
    User model for authentication.

    Stores:
    - username: Unique identifier for login
    - password_hash: Bcrypt hash of master password (nullable for OAuth-only users)
    - oauth_provider, oauth_id: For social login (Google, GitHub, Facebook)
    """

    __tablename__ = "users"

    id = db.Column(db.Integer, primary_key=True, autoincrement=True)
    username = db.Column(db.String(80), unique=True, nullable=False, index=True)
    email = db.Column(db.String(255), nullable=True)
    password_hash = db.Column(db.String(255), nullable=True)  # Nullable for OAuth users
    oauth_provider = db.Column(db.String(50), nullable=True)  # 'google', 'github', 'facebook'
    oauth_id = db.Column(db.String(255), nullable=True, index=True)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)

    # Two-Factor Authentication (TOTP)
    totp_secret = db.Column(db.String(32), nullable=True)  # Base32 secret for TOTP
    totp_enabled = db.Column(db.Boolean, default=False, nullable=False)
    dark_mode = db.Column(db.Boolean, default=False, nullable=False)
    last_sync_at = db.Column(db.DateTime, nullable=True)

    # Relationship to credentials (one user has many credentials)
    credentials = db.relationship("Credential", backref="user", lazy="dynamic", cascade="all, delete-orphan")
    secure_notes = db.relationship("SecureNote", backref="user", lazy="dynamic", cascade="all, delete-orphan")
    emergency_contacts = db.relationship("EmergencyContact", backref="owner", lazy="dynamic", cascade="all, delete-orphan", foreign_keys="EmergencyContact.owner_id")
    emergency_requests = db.relationship("EmergencyAccessRequest", backref="owner", lazy="dynamic", cascade="all, delete-orphan", foreign_keys="EmergencyAccessRequest.owner_id")
    login_events = db.relationship("LoginEvent", backref="user", lazy="dynamic", cascade="all, delete-orphan")
    security_alerts = db.relationship("SecurityAlert", backref="user", lazy="dynamic", cascade="all, delete-orphan")
    api_tokens = db.relationship("ApiToken", backref="user", lazy="dynamic", cascade="all, delete-orphan")
    shared_sent = db.relationship("SharedCredential", backref="sender", lazy="dynamic", cascade="all, delete-orphan", foreign_keys="SharedCredential.sender_id")
    shared_received = db.relationship("SharedCredential", backref="recipient", lazy="dynamic", cascade="all, delete-orphan", foreign_keys="SharedCredential.recipient_id")

    def __repr__(self):
        return f"<User {self.username}>"


class Credential(db.Model):
    """
    Stored credential (website login) for a user.

    Encrypted fields (decrypt with user's master password):
    - encrypted_username: AES-256-GCM encrypted
    - encrypted_password: AES-256-GCM encrypted; never store plaintext

    Plaintext fields (not sensitive):
    - site_name: Website/service name (e.g., "GitHub") - stored as-is for display
    """

    __tablename__ = "credentials"

    id = db.Column(db.Integer, primary_key=True, autoincrement=True)
    user_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False)
    site_name = db.Column(db.String(255), nullable=False)
    encrypted_username = db.Column(db.Text, nullable=False)
    encrypted_password = db.Column(db.Text, nullable=False)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    updated_at = db.Column(db.DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)

    def __repr__(self):
        return f"<Credential {self.site_name} for user {self.user_id}>"


class SecureNote(db.Model):
    """
    Encrypted secure note for a user.
    Content is encrypted with AES-256-GCM using master password.
    """

    __tablename__ = "secure_notes"

    id = db.Column(db.Integer, primary_key=True, autoincrement=True)
    user_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False)
    title = db.Column(db.String(255), nullable=False)
    encrypted_content = db.Column(db.Text, nullable=False)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    updated_at = db.Column(db.DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)

    def __repr__(self):
        return f"<SecureNote {self.title} for user {self.user_id}>"


class EmergencyContact(db.Model):
    """
    Trusted contact for emergency access.
    """

    __tablename__ = "emergency_contacts"

    id = db.Column(db.Integer, primary_key=True, autoincrement=True)
    owner_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False)
    email = db.Column(db.String(255), nullable=False)
    name = db.Column(db.String(255), nullable=True)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)

    def __repr__(self):
        return f"<EmergencyContact {self.email} for owner {self.owner_id}>"


class EmergencyAccessRequest(db.Model):
    """
    Pending request for emergency access from a trusted contact.
    """

    __tablename__ = "emergency_access_requests"

    id = db.Column(db.Integer, primary_key=True, autoincrement=True)
    owner_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False)
    contact_id = db.Column(db.Integer, db.ForeignKey("emergency_contacts.id"), nullable=False)
    status = db.Column(db.String(20), default="pending")  # pending, approved, denied
    requested_at = db.Column(db.DateTime, default=datetime.utcnow)
    resolved_at = db.Column(db.DateTime, nullable=True)

    contact = db.relationship("EmergencyContact", backref="access_requests")


class LoginEvent(db.Model):
    """
    Authentication event log entry.

    Records successful and failed login attempts for monitoring.
    """

    __tablename__ = "login_events"

    id = db.Column(db.Integer, primary_key=True, autoincrement=True)
    user_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=True)
    attempted_username = db.Column(db.String(255), nullable=True)
    success = db.Column(db.Boolean, nullable=False, default=False, index=True)
    auth_method = db.Column(db.String(20), nullable=False, default="password")  # password/google/github/facebook
    ip_address = db.Column(db.String(64), nullable=True, index=True)
    user_agent = db.Column(db.Text, nullable=True)
    device_hash = db.Column(db.String(64), nullable=True, index=True)
    device_label = db.Column(db.String(255), nullable=True)
    failure_reason = db.Column(db.String(255), nullable=True)
    created_at = db.Column(db.DateTime, default=datetime.utcnow, index=True)

    def __repr__(self):
        return f"<LoginEvent user={self.user_id} method={self.auth_method} success={self.success}>"


class SecurityAlert(db.Model):
    """
    User-facing security alert generated from login monitoring rules.
    """

    __tablename__ = "security_alerts"

    id = db.Column(db.Integer, primary_key=True, autoincrement=True)
    user_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False, index=True)
    alert_type = db.Column(db.String(50), nullable=False, index=True)  # new_device, unusual_ip, brute_force
    severity = db.Column(db.String(20), nullable=False, default="medium")  # low, medium, high
    message = db.Column(db.String(500), nullable=False)
    context = db.Column(db.Text, nullable=True)
    is_read = db.Column(db.Boolean, default=False, nullable=False, index=True)
    created_at = db.Column(db.DateTime, default=datetime.utcnow, index=True)

    def __repr__(self):
        return f"<SecurityAlert user={self.user_id} type={self.alert_type} severity={self.severity}>"


class ApiToken(db.Model):
    """
    API token for browser extension and sync clients.
    """

    __tablename__ = "api_tokens"

    id = db.Column(db.Integer, primary_key=True, autoincrement=True)
    user_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False, index=True)
    name = db.Column(db.String(100), nullable=False, default="default")
    token_hash = db.Column(db.String(64), nullable=False, unique=True, index=True)
    created_at = db.Column(db.DateTime, default=datetime.utcnow, index=True)
    last_used_at = db.Column(db.DateTime, nullable=True)
    revoked = db.Column(db.Boolean, default=False, nullable=False, index=True)


class SharedCredential(db.Model):
    """
    In-app secure shared credential copy.

    Payload is encrypted with app-level key and scoped to recipient user.
    """

    __tablename__ = "shared_credentials"

    id = db.Column(db.Integer, primary_key=True, autoincrement=True)
    sender_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False, index=True)
    recipient_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False, index=True)
    site_name = db.Column(db.String(255), nullable=False)
    encrypted_payload = db.Column(db.Text, nullable=False)
    note = db.Column(db.String(255), nullable=True)
    created_at = db.Column(db.DateTime, default=datetime.utcnow, index=True)
    revoked = db.Column(db.Boolean, default=False, nullable=False, index=True)
