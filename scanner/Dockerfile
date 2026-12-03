FROM python:3.12-slim-bookworm

RUN groupadd --gid 10001 scanner \
    && useradd --uid 10001 --gid 10001 --create-home --shell /usr/sbin/nologin scanner

WORKDIR /app

COPY requirements.txt .
RUN grep -v '^torch==' requirements.txt > /tmp/requirements-no-torch.txt \
    && pip install --no-cache-dir -r /tmp/requirements-no-torch.txt \
    && pip install --no-cache-dir torch==2.15.0 --index-url https://download.pytorch.org/whl/cpu \
    && rm /tmp/requirements-no-torch.txt

COPY main.py .
COPY veilmcp ./veilmcp

RUN mkdir -p /home/scanner/.cache/huggingface \
    && chown -R scanner:scanner /app /home/scanner

USER scanner

ENV HOME=/home/scanner \
    HF_HOME=/home/scanner/.cache/huggingface \
    PYTHONUNBUFFERED=1

ENTRYPOINT ["python", "main.py"]
