"""
IIS HttpPlatformHandler startup script.

Listens on the port provided by IIS via HTTP_PLATFORM_PORT environment variable.
Uses Waitress as the production WSGI server (works on Windows).
"""

import os
import sys

# Add app directory to path
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

def main():
    port = os.environ.get("HTTP_PLATFORM_PORT", "5000")
    try:
        port = int(port)
    except ValueError:
        port = 5000

    from waitress import serve
    from wsgi import app

    # Production: bind to localhost only - IIS forwards connections
    serve(app, host="127.0.0.1", port=port, threads=4)

if __name__ == "__main__":
    main()
