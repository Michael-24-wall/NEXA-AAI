FROM python:latest
WORKDIR /app
ENV SECRET_KEY=super-secret-env-key
COPY requirements.txt .
RUN pip install -r requirements.txt
COPY . .
EXPOSE 5000
CMD ["python", "app.py"]
