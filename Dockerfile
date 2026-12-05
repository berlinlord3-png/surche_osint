FROM python:3.12-slim
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
RUN useradd -m -u 10001 appuser && mkdir -p /app/data && chown appuser:appuser /app/data
COPY bot.py audit.py knowledge.py access.py ./
USER appuser
CMD ["python", "-u", "bot.py"]
