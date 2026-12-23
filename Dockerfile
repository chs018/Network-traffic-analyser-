FROM python:3.11-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /app
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends tshark libgomp1 && rm -rf /var/lib/apt/lists/*
COPY . .
RUN pip install --no-cache-dir '.[neural,dashboard,research]' scapy pyshark streamlit-option-menu reportlab
EXPOSE 8501
CMD ["streamlit","run","app.py","--server.address=0.0.0.0"]
