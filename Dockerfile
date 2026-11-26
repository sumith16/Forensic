# better-sqlite3 v13 requires Node >= 22.
FROM node:22-bookworm-slim

WORKDIR /app

# build-essential + python3 are needed by node-gyp to compile better-sqlite3.
RUN apt-get update \
 && apt-get install -y --no-install-recommends build-essential python3 python3-venv \
 && rm -rf /var/lib/apt/lists/*

COPY package*.json ./
RUN npm ci --omit=dev

# Optional local image-matching worker (OpenCLIP + CPU PyTorch, ~2 GB larger image):
#   docker compose build --build-arg INSTALL_MATCHING=true
ARG INSTALL_MATCHING=false
COPY matching-model/requirements.txt /tmp/matching-requirements.txt
RUN if [ "$INSTALL_MATCHING" = "true" ]; then \
      python3 -m venv /opt/venv \
      && /opt/venv/bin/pip install --no-cache-dir torch torchvision --index-url https://download.pytorch.org/whl/cpu \
      && /opt/venv/bin/pip install --no-cache-dir -r /tmp/matching-requirements.txt \
      && ln -s /opt/venv/bin/python /usr/local/bin/python; \
    fi

COPY . .

# Run as the unprivileged "node" user; data, evidence and model cache are volumes.
RUN mkdir -p /app/data /app/storage/evidence /models \
 && chown -R node:node /app/data /app/storage /models
USER node

ENV NODE_ENV=production \
    PORT=3000 \
    HF_HOME=/models \
    TORCH_HOME=/models
EXPOSE 3000

HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=5 \
  CMD node -e "fetch('http://127.0.0.1:'+(process.env.PORT||3000)+'/healthz').then(r=>process.exit(r.ok?0:1)).catch(()=>process.exit(1))"

CMD ["node", "server.js"]
