"""
WSGI entry point for IIS and other production servers.

Usage with Waitress (production):
    waitress-serve --port=5000 wsgi:app

Usage with Gunicorn (Linux):
    gunicorn -w 4 -b 0.0.0.0:5000 wsgi:app
"""

from app import create_app

app = create_app()
