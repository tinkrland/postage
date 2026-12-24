# postage in one container: smtp, submission, dns and the control api in one process.
# this is deliberately not a mail-server-plus-companion setup: the process that answers
# dns is the process that generated the records, and the process that accepts mail is the
# one holding the store. splitting them would put a network call between a dkim key and
# the zone that publishes it.
FROM python:3.12-slim

RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates tini \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt

COPY src ./src
COPY bin ./bin
COPY readme.md directory.md ./

ENV POSTAGE_DB=/data/postage.db \
    PYTHONUNBUFFERED=1 \
    PYTHONPATH=/app

VOLUME ["/data"]

# 25 inbound mail, 587 submission, 53 dns (udp+tcp), 4319 control api
EXPOSE 25 587 53/tcp 53/udp 4319

ENTRYPOINT ["/usr/bin/tini", "--"]
CMD ["python3", "-m", "src.cli", "serve", "--host", "0.0.0.0"]
