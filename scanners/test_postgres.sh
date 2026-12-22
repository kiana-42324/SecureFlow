#!/usr/bin/env bash
# Test against a dedicated PostgreSQL test DB, never a production database.
set -euo pipefail
: "${SECUREFLOW_TEST_POSTGRES_URL:?Provide a dedicated PostgreSQL test database URL}"
PYTHONPATH=backend python -m unittest discover -s backend/tests -v
