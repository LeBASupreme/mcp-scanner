# python:3.12-slim-bookworm, pinned by digest
FROM python:3.12-slim-bookworm@sha256:44cf1793efa7c7a476bb0f2cff81443f4a072c90c1cb127e2924933daa3e8c64

ARG MODEL_ID=protectai/deberta-v3-base-prompt-injection-v2
ARG MODEL_REVISION=90c9989b1a342275dd0d1a95aad283c04e075671

RUN groupadd --gid 10001 scanner \
    && useradd --uid 10001 --gid 10001 --create-home --shell /usr/sbin/nologin scanner

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir --require-hashes -r requirements.txt

ENV HF_HOME=/opt/huggingface
RUN python -c "from huggingface_hub import snapshot_download; \
snapshot_download('${MODEL_ID}', revision='${MODEL_REVISION}', \
allow_patterns=['*.json', 'model.safetensors', 'spm.model'], ignore_patterns=['onnx/*'])"

# Le code et le modèle restent à root, en lecture seule pour l'utilisateur du scan.
COPY main.py ./
COPY veilmcp ./veilmcp
RUN mkdir /out && chown scanner:scanner /out

USER scanner

ENV HOME=/home/scanner \
    HF_HUB_OFFLINE=1 \
    TRANSFORMERS_OFFLINE=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    VEILMCP_OUTPUT=/out/findings.json

VOLUME ["/out"]
ENTRYPOINT ["python", "main.py"]
