# Secure Password Manager

A secure password manager web application built with Python and Flask. Stores website credentials encrypted with AES-256-GCM; the encryption key is derived from your master password using PBKDF2.

## Security Features

- **User passwords**: Hashed with bcrypt (never stored in plaintext)
- **Website credentials**: Encrypted with AES-256-GCM
- **Key derivation**: PBKDF2-HMAC-SHA256 (600,000 iterations) to derive encryption key from master password
- **CSRF protection**: Flask-WTF tokens on all forms
- **SQL injection prevention**: SQLAlchemy ORM with parameterized queries
- **XSS protection**: Jinja2 auto-escaping and `|e` filter for user content
- **Session security**: HttpOnly, SameSite cookies

## Requirements

- Python 3.10+
- pip

## Installation

### 1. Clone or navigate to the project directory

```bash
cd c:\SPPMWA2
```

### 2. Create a virtual environment (recommended)

```bash
python -m venv venv
```

### 3. Activate the virtual environment

**Windows (PowerShell):**
```powershell
.\venv\Scripts\Activate.ps1
```

**Windows (Command Prompt):**
```cmd
venv\Scripts\activate.bat
```

**Linux/macOS:**
```bash
source venv/bin/activate
```

### 4. Install dependencies

```bash
pip install -r requirements.txt
```

### 5. Configure environment variables

Copy the example environment file and set your secret key:

```bash
copy .env.example .env
```

Edit `.env` and set a strong `SECRET_KEY`:

```bash
# Generate a secure key:
python -c "import secrets; print(secrets.token_hex(32))"
```

Add the output to `.env`:

```
SECRET_KEY=your-generated-64-char-hex-string
```

### 6. (Optional) Social Login - Google, GitHub, Facebook

To enable login with Google, GitHub, or Facebook:

1. **Google**: Create credentials at [Google Cloud Console](https://console.cloud.google.com/apis/credentials). Add `http://127.0.0.1:5000/auth/google/authorized` as authorized redirect URI.
2. **GitHub**: Create an OAuth App at [GitHub Developer Settings](https://github.com/settings/developers). Use `http://127.0.0.1:5000/auth/github/authorized` as callback URL.
3. **Facebook**: Create an app at [Facebook Developers](https://developers.facebook.com/). Add `http://127.0.0.1:5000/auth/facebook/authorized` as Valid OAuth Redirect URI.

Add to `.env`:

```
GOOGLE_OAUTH_CLIENT_ID=your-google-client-id
GOOGLE_OAUTH_CLIENT_SECRET=your-google-client-secret
GITHUB_OAUTH_CLIENT_ID=your-github-client-id
GITHUB_OAUTH_CLIENT_SECRET=your-github-client-secret
FACEBOOK_OAUTH_CLIENT_ID=your-facebook-app-id
FACEBOOK_OAUTH_CLIENT_SECRET=your-facebook-app-secret
```

**Note**: If upgrading from a previous version, delete `password_manager.db` so the database schema can be recreated with OAuth support.

## Running the Application

### Option 1: Run directly with Python

```bash
python run.py
```

### Option 2: Use Flask development server

```bash
set FLASK_APP=run.py
flask run
```

The application will be available at **http://127.0.0.1:5000**

## Usage

1. **Register** – Create an account with a username and master password
2. **Log in** – Your master password is used to decrypt stored credentials
3. **Add credentials** – Save website logins (site name, username, password); all sensitive data is encrypted
4. **View/Edit/Delete** – Manage your credentials from the dashboard
5. **Lock vault** – Lock the vault to require re-entering your master password (e.g., when using "Remember me")

## Project Structure

```
SPPMWA2/
├── app/
│   ├── __init__.py      # App factory
│   ├── config.py        # Configuration (env vars)
│   ├── crypto.py        # Encryption/hashing logic
│   ├── forms.py         # WTForms (CSRF, validation)
│   ├── models.py        # SQLAlchemy models
│   ├── routes/
│   │   ├── auth.py      # Register, login, logout
│   │   └── credentials.py  # CRUD for credentials
│   └── templates/       # Jinja2 HTML templates
├── run.py               # Entry point
├── requirements.txt
├── .env.example
└── README.md
```

## Database

- **Development**: SQLite (`password_manager.db` in project root)
- **Production**: Set `DATABASE_URL` in `.env` for PostgreSQL, e.g.:
  ```
  DATABASE_URL=postgresql://user:password@localhost:5432/password_manager
  ```

## Production Notes

1. Set `SECRET_KEY` via environment variable
2. Use `FLASK_ENV=production` for secure cookies
3. Run behind HTTPS (e.g., reverse proxy)
4. Consider re-prompting for master password for sensitive operations instead of storing in session
5. Use a production WSGI server (e.g., Gunicorn)

## License

MIT
