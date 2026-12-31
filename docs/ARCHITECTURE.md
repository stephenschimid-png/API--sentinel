# Architecture

## Flow
Upload -> app/main.py -> app/scanner.py -> JSON result

## Parts
- app/main.py: FastAPI routes (/health, /scan)
- app/scanner.py: parsing and authentication analysis
- tests/: automated tests
- app/core, analyzers, models, services: reserved for later

## Decisions
- YAML is loaded with safe_load only
- Nothing is stored and no requests are sent to target APIs

## Planned
PostgreSQL, React dashboard, background scan queue
