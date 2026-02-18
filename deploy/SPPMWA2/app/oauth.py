"""
OAuth setup for Google, GitHub, and Facebook login.

Flask-Dance handles the OAuth flow. After authorization, user info is
fetched and user is created/logged in via auth routes.
"""

from flask_dance.contrib.google import make_google_blueprint
from flask_dance.contrib.github import make_github_blueprint
from flask_dance.contrib.facebook import make_facebook_blueprint


def init_oauth(app):
    """Register OAuth blueprints."""
    if app.config.get("GOOGLE_OAUTH_CLIENT_ID") and app.config.get("GOOGLE_OAUTH_CLIENT_SECRET"):
        google_bp = make_google_blueprint(
            client_id=app.config["GOOGLE_OAUTH_CLIENT_ID"],
            client_secret=app.config["GOOGLE_OAUTH_CLIENT_SECRET"],
            scope=["email", "profile"],
            redirect_to="auth.google_callback",
        )
        app.register_blueprint(google_bp, url_prefix="/auth")

    if app.config.get("GITHUB_OAUTH_CLIENT_ID") and app.config.get("GITHUB_OAUTH_CLIENT_SECRET"):
        github_bp = make_github_blueprint(
            client_id=app.config["GITHUB_OAUTH_CLIENT_ID"],
            client_secret=app.config["GITHUB_OAUTH_CLIENT_SECRET"],
            scope="user:email",
            redirect_to="auth.github_callback",
        )
        app.register_blueprint(github_bp, url_prefix="/auth")

    if app.config.get("FACEBOOK_OAUTH_CLIENT_ID") and app.config.get("FACEBOOK_OAUTH_CLIENT_SECRET"):
        facebook_bp = make_facebook_blueprint(
            client_id=app.config["FACEBOOK_OAUTH_CLIENT_ID"],
            client_secret=app.config["FACEBOOK_OAUTH_CLIENT_SECRET"],
            scope="email,public_profile",
            redirect_to="auth.facebook_callback",
        )
        app.register_blueprint(facebook_bp, url_prefix="/auth")
