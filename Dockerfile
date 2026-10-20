# IntelData SOC platform
FROM python:3.12-slim

ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1

# docker CLI so the app can launch on-demand scanner containers via the
# host daemon (mount /var/run/docker.sock at runtime).
RUN apt-get update && apt-get install -y --no-install-recommends \
        docker.io curl \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY . .
RUN chmod +x deploy/entrypoint.sh

EXPOSE 80
ENTRYPOINT ["deploy/entrypoint.sh"]
