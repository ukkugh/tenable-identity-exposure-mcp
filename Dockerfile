FROM python:3.11-slim

WORKDIR /app

RUN pip install --no-cache-dir uv

COPY pyproject.toml ./
COPY src/ ./src/

RUN uv pip install --system --no-cache .

# No ENV for TIE_URL / TIE_API_KEY / TIE_VERIFY_SSL: they are supplied at run
# time (docker-compose.yml, or -e). Declaring the key's name as an image ENV
# bought nothing and drew a BuildKit SecretsUsedInArgOrEnv warning.

# Drop privileges: this process listens on a network port and holds an API key
# for a security console, so it has no reason to be root. Port 8000 is above
# 1024, so no capability is needed to bind it.
RUN useradd --create-home --uid 10001 --shell /usr/sbin/nologin tie
USER tie

EXPOSE 8000

ENTRYPOINT ["tenable-tie-mcp"]
# 0.0.0.0 is required to reach the port from outside the container. The SSE
# endpoint has no authentication of its own, so publish it on loopback only
# (see docker-compose.yml) or front it with an authenticating proxy.
#
# Binding wide is not on its own enough to be reachable: FastMCP checks the Host
# header against a loopback allow-list, so clients that address this container by
# name or IP get 421 until you name that host. docker-compose publishes on
# 127.0.0.1, which works as-is; for anything else append the name your clients
# use, e.g. CMD [..., "--allowed-host", "tie-mcp.internal:8000"].
CMD ["--transport", "sse", "--host", "0.0.0.0", "--port", "8000"]
