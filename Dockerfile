FROM python:3.12-slim
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY app.py income_cloud.py telegram_webhook.py cloud_backup_web.py cloud_telegram.py income_opportunities.json .
COPY blomp_backup ./blomp_backup
ENV TZ=America/New_York PORT=10000
EXPOSE 10000
CMD ["python3", "app.py"]
