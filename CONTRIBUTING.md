# Coding standards and Git workflow

## Code
- Python with type hints on new functions
- Every new check gets tests for both a hit and a non-hit
- Never commit secrets, tokens or customer files

## Before each commit
- python -m pytest
- ruff check .

## Git
- main must always pass tests
- One branch per feature: git switch -c feature/name
- Small commits with clear messages
- Merge into main after tests pass, then push
