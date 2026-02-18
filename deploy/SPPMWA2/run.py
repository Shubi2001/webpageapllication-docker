"""
Application entry point.

Run with: python run.py

Or: flask run (after setting FLASK_APP=run.py)
"""

from flask import redirect, url_for
from flask_login import current_user

from app import create_app

app = create_app()


@app.route("/")
def index():
    """Redirect to login or dashboard."""
    if current_user.is_authenticated:
        return redirect(url_for("credentials.dashboard"))
    return redirect(url_for("auth.login"))


if __name__ == "__main__":
    app.run(debug=True, host="0.0.0.0", port=5000)
