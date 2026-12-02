FROM python:3.11-slim

WORKDIR /srv
COPY app/ ./app/

# Flask is the only third-party dependency; pin a version.
RUN pip install --no-cache-dir flask==3.1.3

EXPOSE 8000

# MODE=web runs the discovery page; MODE=sample runs one UDP sample.
ENV MODE=web
COPY docker/entrypoint.sh /entrypoint.sh
RUN chmod +x /entrypoint.sh
ENTRYPOINT ["/entrypoint.sh"]
