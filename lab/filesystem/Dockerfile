FROM node:24-bookworm-slim

RUN npm install -g @modelcontextprotocol/server-filesystem@2.4.0 \
    && npm cache clean --force

USER node
WORKDIR /sandbox

ENTRYPOINT ["mcp-server-filesystem", "/sandbox"]
