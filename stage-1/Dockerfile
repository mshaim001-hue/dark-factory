FROM python:3.13-slim
WORKDIR /app
ENV PYTHONDONTWRITEBYTECODE=1 PORT=8080 STATE_DB=/data/exposure.sqlite
RUN mkdir /data && chown 10001:10001 /data
COPY model.py service.py ./
USER 10001:10001
EXPOSE 8080
CMD ["python", "service.py"]
