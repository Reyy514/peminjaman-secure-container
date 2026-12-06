FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 DB_PATH=/data/app.db
WORKDIR /app

# user biasa tanpa hak istimewa + folder data khusus untuk database
RUN useradd --create-home --uid 10001 appuser \
    && mkdir /data && chown appuser:appuser /data

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# kode dimiliki root (read-only bagi appuser); secret TIDAK disalin ke image
COPY app.py .
COPY templates ./templates

USER appuser
EXPOSE 5000
HEALTHCHECK --interval=30s --timeout=3s CMD python -c "import urllib.request;urllib.request.urlopen('http://127.0.0.1:5000/login')" || exit 1
CMD ["gunicorn", "-b", "0.0.0.0:5000", "-w", "1", "--threads", "4", "app:app"]
