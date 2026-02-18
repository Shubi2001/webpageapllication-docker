# How to Run This Project in Docker (Step-by-Step)

This guide explains how to run the PassGuard (SPPMWA) app inside a Docker container, in simple steps.

---

## What You Need First

1. **Docker Desktop** (or Docker Engine + Docker Compose) installed on your computer.
   - Windows/Mac: Install [Docker Desktop](https://www.docker.com/products/docker-desktop/).
   - After install, open Docker Desktop and make sure it is running (you should see the Docker icon in the system tray).

2. **This project** on your machine (the folder that contains `Dockerfile`, `run.py`, `app/`, etc.).

---

## Step 1: Open a Terminal in the Project Folder

- **Windows:** Open PowerShell or Command Prompt, then go to the project folder:
  ```powershell
  cd C:\SPPMWA
  ```
  (Use the real path where your project is.)

- **Mac/Linux:** Open Terminal and run:
  ```bash
  cd /path/to/SPPMWA
  ```

---

## Step 2: Build the Docker Image

An **image** is like a snapshot of your app and its dependencies. You build it once, then you can run it many times.

Run:

```bash
docker build -t sppmwa .
```

- `docker build` = build an image.
- `-t sppmwa` = give the image the name **sppmwa** (you can use another name if you like).
- `.` = use the current folder as the build context (where the Dockerfile and your code are).

**What happens:** Docker reads the `Dockerfile`, installs Python, copies your code, installs packages from `requirements.txt`, and saves the result as the image `sppmwa`.

Wait until it finishes (first time can take a few minutes).

---

## Step 3: Run the App in a Container

A **container** is a running instance of your image (like opening an app from an installer).

Run:

```bash
docker run -d -p 5000:5000 --name sppmwa-app sppmwa
```

- `docker run` = start a new container.
- `-d` = run in the **background** (detached), so your terminal is free.
- `-p 5000:5000` = **port mapping**: traffic to your computer’s port **5000** is sent to the app’s port **5000** inside the container.
- `--name sppmwa-app` = call this container **sppmwa-app** (so you can stop it by name later).
- `sppmwa` = use the image named **sppmwa** that you built in Step 2.

**Optional – set a secret key (recommended):**

```bash
docker run -d -p 5000:5000 -e SECRET_KEY=your-secret-key-here --name sppmwa-app sppmwa
```

- `-e SECRET_KEY=...` = set the environment variable `SECRET_KEY` inside the container (replace with a long random string in production).

---

## Step 4: Open the App in Your Browser

1. Open a browser (Chrome, Edge, Firefox, etc.).
2. Go to: **http://localhost:5000**

You should see the PassGuard login page. If you see it, the app is running correctly inside Docker.

---

## Useful Commands

| What you want to do              | Command |
|----------------------------------|--------|
| See if the container is running  | `docker ps` |
| Stop the app                     | `docker stop sppmwa-app` |
| Start it again                   | `docker start sppmwa-app` |
| Remove the container (after stop)| `docker rm sppmwa-app` |
| View app logs                    | `docker logs sppmwa-app` |
| Follow logs (live)               | `docker logs -f sppmwa-app` |

---

## Using Docker Compose (Alternative)

If you have **Docker Compose** (included with Docker Desktop), you can do everything with two commands.

**1. Build and start in one go:**

```bash
docker compose up -d --build
```

- `up` = create and start the services (your app).
- `-d` = run in the background.
- `--build` = build the image before starting.

**2. Open the app:**  
Go to **http://localhost:5000** in your browser.

**3. Stop the app:**

```bash
docker compose down
```

**Optional – set SECRET_KEY with Compose:**  
Create a file named `.env` in the same folder as `docker-compose.yml` and add:

```
SECRET_KEY=your-secret-key-here
```

Then run `docker compose up -d --build` again. Compose will read `.env` and pass `SECRET_KEY` into the container.

---

## Where Is the Data Stored?

- **With `docker run` (no volume):** The SQLite database is created inside the container. If you remove the container (`docker rm sppmwa-app`), the data is lost.
- **With Docker Compose:** The `docker-compose.yml` uses a volume `sppmwa-data` for the folder `/app/data`, so the database file is stored on your machine and survives container restarts and removal.

---

## Troubleshooting

**“port is already allocated” or “address already in use”**

- Something else is using port 5000 (e.g. another app or an old container).
- Either stop that app or use another port, for example:
  ```bash
  docker run -d -p 8080:5000 --name sppmwa-app sppmwa
  ```
  Then open **http://localhost:8080**.

**“Cannot connect to Docker daemon”**

- Docker is not running. Start Docker Desktop and wait until it is fully up.

**Page does not load**

- Check that the container is running: `docker ps`
- Check logs: `docker logs sppmwa-app`
- Make sure you use **http** (not https) and the correct port (e.g. 5000 or 8080).

---

## Summary (Quick Reference)

```bash
# Build image
docker build -t sppmwa .

# Run container (background, port 5000)
docker run -d -p 5000:5000 -e SECRET_KEY=change-me --name sppmwa-app sppmwa

# Open in browser
# http://localhost:5000

# Stop
docker stop sppmwa-app

# Start again
docker start sppmwa-app
```

Or with Compose:

```bash
docker compose up -d --build
# http://localhost:5000
docker compose down
```
