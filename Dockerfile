FROM python:3.11-slim

RUN apt-get update && apt-get install -y --no-install-recommends \
    procps curl fping iputils-ping openssh-client nmap tzdata && \
    apt-get clean && rm -rf /var/lib/apt/lists/*

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY app ./app
RUN mkdir -p /app/data

RUN groupadd -g 1000 usuario && \
    useradd -u 1000 -g 1000 -m -d /home/usuario usuario && \
    chown -R usuario:usuario /app

USER usuario
EXPOSE 8080

CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8080"]
