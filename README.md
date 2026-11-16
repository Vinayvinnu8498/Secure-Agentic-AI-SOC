
# Secure Agentic AI SOC Platform

## Overview
A hands-on AI Security Engineering project focused on
building a secure, testable SOC automation platform.

The project is being developed incrementally using Python,
FastAPI, automated testing, and security controls.

## Current Implementation
- FastAPI application with a health-check endpoint
- Synthetic SOC security alert validation API
- Strict input validation using Pydantic
- Rejection of invalid alert severity values
- Rejection of unexpected JSON fields
- Three automated API regression tests using pytest
- Local Git version control and dependency management

## Technology Stack
- Python 3.12
- FastAPI
- Pydantic
- pytest
- HTTPX
- Git

## Local Setup

Install dependencies:

    python -m pip install -r requirements.txt

Start the API:

    python -m uvicorn main:app --host 127.0.0.1 --port 8765

API documentation:

    http://127.0.0.1:8765/docs

Run automated tests:

    python -m pytest tests/test_alerts.py -v

## Security Testing
Current tests verify:
1. Valid synthetic SOC alert acceptance
2. Invalid severity rejection
3. Unexpected JSON field rejection

## Planned Development
- Simulated SOC alert investigation workflows
- Local LLM integration
- Agent orchestration
- Role-based access controls
- Human approval for sensitive actions
- Security audit logging
- AI red-teaming and prompt-injection testing
- CI/CD security testing

## Project Status
Work in progress.

The current application validates synthetic SOC alerts.
AI investigation, autonomous workflows, authentication,
and authorization are not implemented yet.
