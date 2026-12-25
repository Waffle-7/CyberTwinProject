FROM python:3.12-slim

# أدوات النظام
RUN apt-get update && apt-get install -y iptables && rm -rf /var/lib/apt/lists/*

WORKDIR /app

# تحديث pip
RUN pip install --no-cache-dir --upgrade pip

# تثبيت النسخ المطابقة لبيئة التدريب
RUN pip install --no-cache-dir \
    scikit-learn==1.8.0 \
    numpy==2.4.4 \
    joblib==1.5.3 \
    scipy \
    paho-mqtt \
    psycopg2-binary==2.9.9

# نسخ ملفات المشروع
COPY . .

# تشغيل النظام
CMD ["python", "c2_server.py"]
