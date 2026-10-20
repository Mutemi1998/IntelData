#!/usr/bin/env sh
set -e
echo "Waiting for PostgreSQL at ${POSTGRES_HOST:-db}:${POSTGRES_PORT:-5432} ..."
until python -c "import socket,os,sys; s=socket.socket(); s.settimeout(2); \
  s.connect((os.getenv('POSTGRES_HOST','db'), int(os.getenv('POSTGRES_PORT','5432')))); s.close()" 2>/dev/null; do
  sleep 1
done
python manage.py migrate_schemas --shared --noinput
python manage.py bootstrap_platform
python manage.py collectstatic --noinput
exec gunicorn inteldata.wsgi:application --bind 0.0.0.0:80 \
     --workers "${GUNICORN_WORKERS:-2}" --threads "${GUNICORN_THREADS:-4}" --timeout 180 \
     --access-logfile - --error-logfile -
