"""
WTForms for the password manager.

Flask-WTF provides:
- CSRF protection (token validation on all POST requests)
- Form validation and sanitization
- XSS mitigation through automatic escaping
"""

from flask_wtf import FlaskForm
from wtforms import StringField, PasswordField, BooleanField, SubmitField, TextAreaField, IntegerField
from wtforms.validators import DataRequired, Length, EqualTo, ValidationError, Email, Optional

from app.models import User


class RegistrationForm(FlaskForm):
    """User registration form."""

    username = StringField(
        "Username",
        validators=[
            DataRequired(message="Username is required"),
            Length(min=3, max=80, message="Username must be 3-80 characters"),
        ],
        render_kw={"autocomplete": "username"},
    )
    email = StringField(
        "Email (optional)",
        validators=[Optional(), Email(message="Invalid email"), Length(max=255)],
        render_kw={"autocomplete": "email", "placeholder": "For emergency access"},
    )
    password = PasswordField(
        "Password",
        validators=[
            DataRequired(message="Password is required"),
            Length(min=8, message="Password must be at least 8 characters"),
        ],
        render_kw={"autocomplete": "new-password"},
    )
    confirm_password = PasswordField(
        "Confirm Password",
        validators=[
            DataRequired(message="Please confirm your password"),
            EqualTo("password", message="Passwords must match"),
        ],
        render_kw={"autocomplete": "new-password"},
    )
    submit = SubmitField("Register")

    def validate_username(self, field):
        """Ensure username is unique."""
        if User.query.filter_by(username=field.data).first():
            raise ValidationError("Username already exists.")


class LoginForm(FlaskForm):
    """User login form."""

    username = StringField(
        "Username",
        validators=[DataRequired(message="Username is required")],
        render_kw={"autocomplete": "username"},
    )
    password = PasswordField(
        "Password",
        validators=[DataRequired(message="Password is required")],
        render_kw={"autocomplete": "current-password"},
    )
    remember_me = BooleanField("Remember Me", default=False)
    submit = SubmitField("Log In")


class TOTPVerifyForm(FlaskForm):
    """Form for verifying 2FA code."""

    code = StringField(
        "6-digit code",
        validators=[
            DataRequired(message="Code is required"),
            Length(min=6, max=6, message="Code must be 6 digits"),
        ],
        render_kw={"autocomplete": "one-time-code", "placeholder": "000000", "inputmode": "numeric", "pattern": "[0-9]*", "maxlength": 6},
    )
    submit = SubmitField("Verify")


class SetVaultPasswordForm(FlaskForm):
    """Form for OAuth users to set vault password on first login."""

    password = PasswordField(
        "Vault Password",
        validators=[
            DataRequired(message="Password is required"),
            Length(min=8, message="Password must be at least 8 characters"),
        ],
        render_kw={"autocomplete": "new-password", "placeholder": "Create a password for your vault"},
    )
    confirm_password = PasswordField(
        "Confirm Password",
        validators=[
            DataRequired(message="Please confirm your password"),
            EqualTo("password", message="Passwords must match"),
        ],
        render_kw={"autocomplete": "new-password", "placeholder": "Confirm password"},
    )
    submit = SubmitField("Set Vault Password")


class CredentialForm(FlaskForm):
    """Form for adding/editing credentials."""

    site_name = StringField(
        "Site/Service Name",
        validators=[
            DataRequired(message="Site name is required"),
            Length(max=255),
        ],
        render_kw={"autocomplete": "off", "placeholder": "e.g., GitHub, Gmail"},
    )
    username = StringField(
        "Username/Email",
        validators=[
            DataRequired(message="Username is required"),
            Length(max=255),
        ],
        render_kw={"autocomplete": "off", "placeholder": "your@email.com"},
    )
    password = PasswordField(
        "Password",
        validators=[
            DataRequired(message="Password is required"),
        ],
        render_kw={"autocomplete": "off", "placeholder": "••••••••"},
    )
    submit = SubmitField("Save")


class SecureNoteForm(FlaskForm):
    """Form for adding/editing secure notes."""

    title = StringField(
        "Title",
        validators=[
            DataRequired(message="Title is required"),
            Length(max=255),
        ],
        render_kw={"autocomplete": "off", "placeholder": "e.g., WiFi password, API key"},
    )
    content = TextAreaField(
        "Content",
        validators=[Length(max=10000)],
        render_kw={"autocomplete": "off", "placeholder": "Your secret note...", "rows": 6},
    )
    submit = SubmitField("Save")


class EmergencyContactForm(FlaskForm):
    """Form for adding emergency contact."""

    name = StringField(
        "Contact Name",
        validators=[Length(max=255)],
        render_kw={"placeholder": "John Doe"},
    )
    email = StringField(
        "Email",
        validators=[
            DataRequired(message="Email is required"),
            Email(message="Invalid email address"),
            Length(max=255),
        ],
        render_kw={"placeholder": "trusted@email.com"},
    )
    submit = SubmitField("Add Contact")


class ShareCredentialForm(FlaskForm):
    """Share credential with another registered user."""

    recipient_username = StringField(
        "Recipient Username",
        validators=[DataRequired(message="Recipient username is required"), Length(min=3, max=80)],
        render_kw={"placeholder": "username"},
    )
    note = StringField(
        "Note (optional)",
        validators=[Optional(), Length(max=255)],
        render_kw={"placeholder": "Optional message"},
    )
    submit = SubmitField("Share")


class ApiTokenForm(FlaskForm):
    """Create API token for extension/sync clients."""

    name = StringField(
        "Token Name",
        validators=[DataRequired(message="Token name is required"), Length(min=2, max=100)],
        render_kw={"placeholder": "e.g. Chrome Extension"},
    )
    submit = SubmitField("Generate Token")
