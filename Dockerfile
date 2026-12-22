# Runs the terminal demo. The dashboard is loopback-only by design, so run it natively.
FROM python:3.13-slim
WORKDIR /app
COPY pyproject.toml README.md LICENSE ./
COPY src ./src
RUN pip install --no-cache-dir . && useradd --create-home --uid 10001 warden && mkdir /data && chown warden /data
USER warden
ENTRYPOINT ["logwarden", "--data", "/data"]
CMD ["demo"]
