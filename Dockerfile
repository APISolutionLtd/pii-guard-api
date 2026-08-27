FROM python:3.12-slim

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY app ./app

# SQLite file lives at this path. In production, mount a persistent volume
# here through your hosting platform's UI (e.g. Railway Volumes) so it
# survives redeploys - Railway doesn't support the Dockerfile VOLUME
# instruction, so this is deliberately just an env var, not a VOLUME line.
ENV DB_PATH=/app/data/piiguard.db

EXPOSE 8000

CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]
