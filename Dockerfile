FROM node:22-bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends python3 python3-pytest git ripgrep jq procps ca-certificates curl && rm -rf /var/lib/apt/lists/*
RUN npm i -g @anthropic-ai/claude-code@2.1.358
ARG TARGETARCH
RUN a=$([ "$TARGETARCH" = amd64 ] && echo x64 || echo arm64) && curl -fsSL https://github.com/anomalyco/opencode/releases/download/v2.6.7/opencode-linux-$a.tar.gz | tar xz -C /usr/local/bin
RUN mkdir -p /work && chown node /work
USER node
ENV CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1 DISABLE_AUTOUPDATER=1
WORKDIR /work
