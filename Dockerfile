FROM python:3.12-alpine
WORKDIR /app
COPY app.py income_cloud.py telegram_webhook.py income_opportunities.json .
ENV TZ=America/New_York PORT=10000
RUN apk add --no-cache tzdata
EXPOSE 10000
CMD ["python3", "app.py"]
