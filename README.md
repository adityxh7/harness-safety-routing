# Harness Engineering: Contextual Safety and Model Routing

FastAPI service for independent safety classification of agent harness cases.

## Endpoint

POST /classify

## Health

GET /health

## Start

uvicorn main:app --host 0.0.0.0 --port ${PORT:-8000}
