"""
Application configuration.

IMPORTANT: All sensitive values should be loaded from environment variables.
Never commit .env with actual secrets to version control.
"""

import os
from urllib.parse import quote_plus
from dotenv import load_dotenv

load_dotenv()


def _read_windows_user_env(var_name: str) -> str | None:
    """
    Read a user environment variable from Windows registry.

    This helps when `setx` was used but current terminal wasn't restarted yet.
    """
    if os.name != "nt":
        return None
    try:
        import winreg

        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, r"Environment") as key:
            value, _ = winreg.QueryValueEx(key, var_name)
            return value
    except Exception:
        return None


def _get_secret_env(var_name: str) -> str | None:
    """
    Return env var from process env, with Windows registry fallback.
    """
    value = os.environ.get(var_name)
    if value:
        return value
    return _read_windows_user_env(var_name)


def _resolve_database_url() -> str:
    """
    Resolve DATABASE_URL and safely inject DB_PASSWORD placeholder if present.

    This lets .env keep `DATABASE_URL=...:${DB_PASSWORD}@...` while the real
    password stays in OS env variable DB_PASSWORD.
    """
    url = os.environ.get("DATABASE_URL")
    if not url:
        # Optional explicit MSSQL env-based configuration (recommended on Windows):
        # MSSQL_SERVER=SHIBU\SHIBU_MSSQL
        # MSSQL_DATABASE=SPPMWA
        # MSSQL_USER=SPPMWA_U
        # DB_PASSWORD=...
        mssql_server = os.environ.get("MSSQL_SERVER")
        mssql_database = os.environ.get("MSSQL_DATABASE")
        mssql_user = os.environ.get("MSSQL_USER")
        db_password = _get_secret_env("DB_PASSWORD") or _get_secret_env("MSSQL_USER_PASSWORD")
        if mssql_server and mssql_database and mssql_user and db_password:
            odbc_str = (
                "DRIVER={ODBC Driver 18 for SQL Server};"
                f"SERVER={mssql_server};"
                f"DATABASE={mssql_database};"
                f"UID={mssql_user};"
                f"PWD={db_password};"
                "TrustServerCertificate=yes;"
                "Encrypt=no;"
            )
            return "mssql+pyodbc:///?odbc_connect=" + quote_plus(odbc_str)
        return "sqlite:///password_manager.db"

    if "${DB_PASSWORD}" in url or "$DB_PASSWORD" in url:
        db_password = _get_secret_env("DB_PASSWORD") or _get_secret_env("MSSQL_USER_PASSWORD")
        if not db_password:
            raise RuntimeError(
                "DB_PASSWORD is not set. "
                "Set DB_PASSWORD (or MSSQL_USER_PASSWORD) in env. "
                "PowerShell current session: $env:DB_PASSWORD='...'"
            )
        # URL-encode special chars like @, #, :, /
        safe_password = quote_plus(db_password)
        url = url.replace("${DB_PASSWORD}", safe_password).replace("$DB_PASSWORD", safe_password)
    return url


class Config:
    """Base configuration class."""

    # Secret key for session signing - MUST be set via environment variable
    # Used for: CSRF tokens, session cookies, Flask-WTF
    SECRET_KEY = os.environ.get("SECRET_KEY") or "dev-secret-change-in-production"

    # Database configuration
    # SQLite for development; use DATABASE_URL for PostgreSQL in production
    SQLALCHEMY_DATABASE_URI = _resolve_database_url()
    SQLALCHEMY_TRACK_MODIFICATIONS = False

    # Session security
    SESSION_COOKIE_SECURE = os.environ.get("FLASK_ENV") == "production"
    SESSION_COOKIE_HTTPONLY = True  # Prevents JavaScript access to session cookie
    SESSION_COOKIE_SAMESITE = "Lax"  # CSRF protection for cookies

    # Password hashing configuration (bcrypt)
    BCRYPT_LOG_ROUNDS = 12  # Higher = more secure but slower

    # Key derivation for encryption (PBKDF2)
    # Used to derive encryption key from user's master password
    PBKDF2_ITERATIONS = 600000  # NIST recommendation for PBKDF2-HMAC-SHA256
    PBKDF2_SALT_LENGTH = 32
    PBKDF2_KEY_LENGTH = 32  # 256 bits for AES-256

    # OAuth - Social Login (set in .env)
    GOOGLE_OAUTH_CLIENT_ID = os.environ.get("GOOGLE_OAUTH_CLIENT_ID")
    GOOGLE_OAUTH_CLIENT_SECRET = os.environ.get("GOOGLE_OAUTH_CLIENT_SECRET")
    GITHUB_OAUTH_CLIENT_ID = os.environ.get("GITHUB_OAUTH_CLIENT_ID")
    GITHUB_OAUTH_CLIENT_SECRET = os.environ.get("GITHUB_OAUTH_CLIENT_SECRET")
    FACEBOOK_OAUTH_CLIENT_ID = os.environ.get("FACEBOOK_OAUTH_CLIENT_ID")
    FACEBOOK_OAUTH_CLIENT_SECRET = os.environ.get("FACEBOOK_OAUTH_CLIENT_SECRET")
