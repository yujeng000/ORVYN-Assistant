# ALCYONE

ALCYONE adalah nama produk resmi yang sebelumnya bernama ORVYN-Assistant.
ALCYONE adalah proyek jangka panjang untuk membangun foundation modular,
terisolasi, dapat diaudit, dapat diuji, dan security-first untuk sistem multi-AI.

Identifier teknis lama dipertahankan selama masa transisi identitas.

## Current Status

PHASE 1 — FOUNDATION

Saat ini project belum memiliki AI core, provider AI, Telegram integration,
OS control, atau privileged host access.

## Foundation Priorities

1. Security
2. Isolation
3. Stability
4. Correctness
5. Maintainability
6. Modularity
7. Performance
8. Features

## Initial Structure

- `core/`
- `security/`
- `policy/`
- `interfaces/`
- `sandbox/`
- `tests/`
- `docker/`
- `config/`
- `docs/`

## Runtime

- Python 3.13+
- Docker as primary development environment
- Git for version control

## Security Boundary

ALCYONE must not:

- run privileged containers
- mount the host root filesystem
- mount the Docker socket
- receive unrestricted host networking
- store secrets in source code
- modify unrelated projects

## Version

Current foundation version: `0.1.0`
