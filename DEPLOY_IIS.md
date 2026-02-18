# Deploy Password Manager on Windows IIS

This guide walks you through deploying the Flask Password Manager on Windows IIS.

## Prerequisites

- **Windows Server** or Windows 10/11 with IIS
- **Python 3.8+** (add to PATH during installation)
- **Administrator** access

## Step 1: Install IIS and Required Components

1. Open **Server Manager** → **Add Roles and Features**
2. Select **Web Server (IIS)** → **Application Development**
3. Enable:
   - **CGI** (required for FastCGI option)
   - **HTTP Platform Handler** (if using HttpPlatformHandler - recommended)
4. If using **HttpPlatformHandler**, download and install:
   - [HttpPlatformHandler for IIS](https://www.iis.net/downloads/microsoft/httpplatformhandler)

## Step 2: Create Application Directory

```powershell
# Create the app folder (adjust path as needed)
New-Item -ItemType Directory -Path "C:\inetpub\wwwroot\SPPMWA2" -Force
New-Item -ItemType Directory -Path "C:\inetpub\logs\SPPMWA2" -Force
```

## Step 3: Copy Application Files

Copy the entire project to `C:\inetpub\wwwroot\SPPMWA2\`:

```
SPPMWA2\
├── app\
├── wsgi.py
├── iis_handler.py
├── web.config
├── requirements.txt
├── .env          (create from .env.example)
└── (all other files)
```

**Do NOT copy:** `__pycache__`, `.git`, `*.pyc`, virtual environment folder.

## Step 4: Set Up Python Environment

```powershell
cd C:\inetpub\wwwroot\SPPMWA2

# Create virtual environment (recommended)
python -m venv venv
.\venv\Scripts\Activate.ps1

# Install dependencies
pip install -r requirements.txt
```

## Step 5: Configure web.config

Edit `web.config` and update these paths for your server:

| Setting | Update To |
|---------|-----------|
| `processPath` | Full path to `python.exe` (e.g. `C:\inetpub\wwwroot\SPPMWA2\venv\Scripts\python.exe` if using venv) |
| `arguments` | Full path to `iis_handler.py` (e.g. `C:\inetpub\wwwroot\SPPMWA2\iis_handler.py`) |
| `stdoutLogFile` | Path for logs (e.g. `C:\inetpub\logs\SPPMWA2\python.log`) |

**Example with virtual environment:**
```xml
<httpPlatform
  processPath="C:\inetpub\wwwroot\SPPMWA2\venv\Scripts\python.exe"
  arguments="C:\inetpub\wwwroot\SPPMWA2\iis_handler.py"
  ...
```

## Step 6: Create .env File

Create `.env` in the app root with production values:

```env
SECRET_KEY=your-very-long-random-secret-key-here
FLASK_ENV=production
DATABASE_URL=sqlite:///C:/inetpub/wwwroot/SPPMWA2/password_manager.db
```

**Important:** Use a strong, random `SECRET_KEY` (e.g. 32+ characters). Never use the default dev secret.

## Step 7: Set Folder Permissions

The IIS Application Pool identity needs write access for the database and logs:

```powershell
# Replace "DefaultAppPool" with your app pool name
icacls "C:\inetpub\wwwroot\SPPMWA2" /grant "IIS AppPool\DefaultAppPool:(OI)(CI)(RX)"
icacls "C:\inetpub\wwwroot\SPPMWA2" /grant "IIS AppPool\DefaultAppPool:(OI)(CI)(M)"
icacls "C:\inetpub\logs\SPPMWA2" /grant "IIS AppPool\DefaultAppPool:(OI)(CI)(M)"
```

## Step 8: Create IIS Website

1. Open **IIS Manager** → **Sites** → **Add Website**
2. **Site name:** SPPMWA2 (or your choice)
3. **Physical path:** `C:\inetpub\wwwroot\SPPMWA2`
4. **Binding:** Set port (e.g. 80) and host name
5. **Application Pool:** Create new or use existing
   - Set **.NET CLR Version** to **No Managed Code**
   - Ensure **32-bit** is **False** if using 64-bit Python

## Step 9: Initialize Database

Run once to create tables:

```powershell
cd C:\inetpub\wwwroot\SPPMWA2
.\venv\Scripts\Activate.ps1
python -c "from app import create_app, db; app = create_app(); app.app_context().push(); db.create_all(); print('Database initialized')"
```

## Step 10: Test

1. Start the website in IIS Manager
2. Browse to `http://yourserver/` or your configured URL
3. You should see the login page

---

## Alternative: wfastcgi (FastCGI)

If HttpPlatformHandler is not available:

1. `pip install wfastcgi`
2. Run **as Administrator:** `wfastcgi-enable`
3. Rename `web.config.wfastcgi` to `web.config` (overwrite)
4. Update paths in the new `web.config` to match your server
5. The `scriptProcessor` format is: `C:\Python311\python.exe|C:\Python311\Scripts\wfastcgi.py`

---

## Troubleshooting

| Issue | Solution |
|-------|----------|
| **500 Internal Server Error** | Check `C:\inetpub\logs\SPPMWA2\python.log` for Python errors |
| **503 Service Unavailable** | Verify Python path in web.config; ensure app pool has permission to run |
| **Database locked / permission denied** | Grant write permission to app folder for IIS AppPool identity |
| **Module not found** | Ensure virtual env is activated when installing; use full path to venv python in web.config |
| **Static files not loading** | Flask serves static files; no extra config needed unless you add a `static/` folder |

---

## HTTPS (Recommended for Production)

1. Obtain an SSL certificate (e.g. from Let's Encrypt or your CA)
2. In IIS, add HTTPS binding to the site
3. Ensure `.env` has `FLASK_ENV=production` (enables secure cookies)
4. Consider forcing HTTPS via IIS URL Rewrite rules
