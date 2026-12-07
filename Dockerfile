FROM python:3.12-slim

WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt gunicorn

COPY app.py .

# Run as a non-root user.
RUN useradd -m runner
USER runner

EXPOSE 8787
CMD ["gunicorn", "-b", "0.0.0.0:8787", "-w", "2", "--access-logfile", "-", "app:app"]
