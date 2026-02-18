# Use an official Python image
FROM python:3.11-slim

# Set working directory inside the container
WORKDIR /app

# Install dependencies first (better layer caching)
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Copy the rest of the application
COPY . .

# Directory for SQLite when using Docker Compose volume
RUN mkdir -p /app/data

# Expose the port the app runs on
EXPOSE 5000

# Run the app with Waitress (production-style server)
# 0.0.0.0 means "listen on all interfaces" so Docker can forward ports
CMD ["waitress-serve", "--host=0.0.0.0", "--port=5000", "wsgi:app"]
