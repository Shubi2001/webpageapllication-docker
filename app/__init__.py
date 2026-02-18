"""
Password Manager Web Application

A secure password manager built with Flask.
Uses bcrypt for user password hashing and AES-256-GCM for credential encryption.
"""

from flask import Flask
from flask_sqlalchemy import SQLAlchemy
from flask_login import LoginManager
from flask_wtf.csrf import CSRFProtect, generate_csrf

# Initialize extensions (db and login_manager configured in create_app)
db = SQLAlchemy()
login_manager = LoginManager()
csrf = CSRFProtect()


def create_app(config_class=None):
    """Application factory pattern for creating the Flask app."""
    app = Flask(__name__)

    # Load configuration
    if config_class:
        app.config.from_object(config_class)
    else:
        app.config.from_object("app.config.Config")

    # Initialize extensions
    db.init_app(app)
    csrf.init_app(app)

    @app.context_processor
    def inject_csrf_token():
        """Make csrf_token available in all templates."""
        return {"csrf_token": generate_csrf}

    login_manager.init_app(app)
    login_manager.login_view = "auth.login"
    login_manager.login_message = "Please log in to access this page."
    login_manager.login_message_category = "info"

    @login_manager.user_loader
    def load_user(user_id):
        from app.models import User
        return User.query.get(int(user_id))

    # Register blueprints
    from app.routes.auth import auth_bp
    from app.routes.credentials import credentials_bp
    from app.routes.security import security_bp

    app.register_blueprint(auth_bp, url_prefix="/auth")
    app.register_blueprint(credentials_bp, url_prefix="/credentials")
    app.register_blueprint(security_bp, url_prefix="/security")

    # OAuth (Google, GitHub, Facebook)
    from app.oauth import init_oauth
    init_oauth(app)

    # Create database tables and migrate if needed
    with app.app_context():
        db.create_all()
        _migrate_users_table(app)
        _migrate_security_tables(app)

    return app


def _migrate_users_table(app):
    """Add OAuth columns to existing users table if missing."""
    from sqlalchemy import text, inspect

    with app.app_context():
        inspector = inspect(db.engine)
        if "users" not in inspector.get_table_names():
            return
        columns = {c["name"] for c in inspector.get_columns("users")}
        is_mssql = db.engine.dialect.name.startswith("mssql")
        migrations = [
            ("email", "ALTER TABLE users ADD email VARCHAR(255)" if is_mssql else "ALTER TABLE users ADD COLUMN email VARCHAR(255)"),
            ("oauth_provider", "ALTER TABLE users ADD oauth_provider VARCHAR(50)" if is_mssql else "ALTER TABLE users ADD COLUMN oauth_provider VARCHAR(50)"),
            ("oauth_id", "ALTER TABLE users ADD oauth_id VARCHAR(255)" if is_mssql else "ALTER TABLE users ADD COLUMN oauth_id VARCHAR(255)"),
        ]
        for col_name, sql in migrations:
            if col_name not in columns:
                with db.engine.connect() as conn:
                    conn.execute(text(sql))
                    conn.commit()


def _migrate_security_tables(app):
    """Add 2FA and security columns to users table if missing."""
    from sqlalchemy import text, inspect

    with app.app_context():
        inspector = inspect(db.engine)
        if "users" not in inspector.get_table_names():
            return
        columns = {c["name"] for c in inspector.get_columns("users")}
        is_mssql = db.engine.dialect.name.startswith("mssql")
        migrations = [
            ("totp_secret", "ALTER TABLE users ADD totp_secret VARCHAR(32)" if is_mssql else "ALTER TABLE users ADD COLUMN totp_secret VARCHAR(32)"),
            ("totp_enabled", "ALTER TABLE users ADD totp_enabled BIT DEFAULT 0" if is_mssql else "ALTER TABLE users ADD COLUMN totp_enabled BOOLEAN DEFAULT 0"),
            ("dark_mode", "ALTER TABLE users ADD dark_mode BIT DEFAULT 0" if is_mssql else "ALTER TABLE users ADD COLUMN dark_mode BOOLEAN DEFAULT 0"),
            ("last_sync_at", "ALTER TABLE users ADD last_sync_at DATETIME" if is_mssql else "ALTER TABLE users ADD COLUMN last_sync_at DATETIME"),
        ]
        for col_name, sql in migrations:
            if col_name not in columns:
                try:
                    with db.engine.connect() as conn:
                        conn.execute(text(sql))
                        conn.commit()
                except Exception:
                    pass
