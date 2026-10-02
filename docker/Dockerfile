FROM python:3.13.15-slim-bookworm

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PIP_NO_CACHE_DIR=1

WORKDIR /workspace

COPY pyproject.toml README.md VERSION ./
COPY core ./core
COPY config ./config
COPY interfaces ./interfaces
COPY providers ./providers
COPY security ./security
COPY policy ./policy
COPY agents ./agents
COPY tools ./tools
COPY sandbox ./sandbox
COPY memory ./memory
COPY controller_api ./controller_api
COPY tool_runtime ./tool_runtime
COPY safe_tools ./safe_tools
COPY home_server ./home_server
COPY orchestration ./orchestration
COPY master_ai ./master_ai
COPY channels ./channels
COPY knowledge ./knowledge
COPY tests ./tests

RUN python -m pip install --no-cache-dir ".[dev]"

RUN groupadd --gid 10001 orvyn \
    && useradd \
       --uid 10001 \
       --gid 10001 \
       --no-create-home \
       --home-dir /nonexistent \
       --shell /usr/sbin/nologin \
       orvyn

USER 10001:10001

CMD ["python", "-m", "pytest"]
