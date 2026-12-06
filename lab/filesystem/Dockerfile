# node:24-bookworm-slim, pinned by digest
FROM node:24-bookworm-slim@sha256:f3690d9da7fcdea20facb2f14f08cbd0f6e442164d8b4bae44f11e850597b48f

WORKDIR /opt/lab
COPY package.json package-lock.json ./
RUN npm ci --omit=dev --ignore-scripts --no-audit --no-fund \
    && npm cache clean --force

USER node
WORKDIR /sandbox

ENTRYPOINT ["/opt/lab/node_modules/.bin/mcp-server-filesystem", "/sandbox"]
