# Runs both test suites (Python against the official SDK, TypeScript parity) and prints the demo.
FROM node:22-bookworm
RUN apt-get update && apt-get install -y --no-install-recommends python3 python3-venv \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY python/requirements-test.txt python/
RUN python3 -m venv /venv && /venv/bin/pip install --no-cache-dir -r python/requirements-test.txt
ENV PATH="/venv/bin:$PATH"
COPY ts/package.json ts/package-lock.json ts/
RUN cd ts && npm ci --no-audit --no-fund
COPY . .
RUN cd ts && npm run build
CMD ["sh", "-c", "set -e; echo '== Python (vs official SDK) =='; cd python && python -m pytest -q tests -p no:cacheprovider; cd ../ts; echo '== TypeScript (parity + PQ vectors) =='; npm test 2>&1 | grep -E '^# (tests|pass|fail)'; cd ../python; echo '== Demo =='; python -m hl_clearsign demo"]
