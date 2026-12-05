FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 DATA_DIR=/data
RUN pip install --no-cache-dir aiohttp==3.* maxminddb==2.* \
 && useradd -r -u 10001 -m threatmap \
 && mkdir -p /data && chown threatmap /data

WORKDIR /app
COPY app/ /app/
USER threatmap

EXPOSE 8088/tcp 5514/udp
HEALTHCHECK --interval=30s --timeout=5s --start-period=120s \
  CMD python -c "import urllib.request;urllib.request.urlopen('http://127.0.0.1:8088/api/health',timeout=4)"
CMD ["python", "collector.py"]
