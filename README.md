# DebugX

**AI-Powered Software Incident Analysis and Debugging Platform**

DebugX is a full-stack incident analysis platform designed to help developers understand application errors, inspect relevant source code, validate proposed fixes, and streamline GitHub pull-request workflows.

## Live Demo

**Frontend:** https://debugx-frontend-3sy2.onrender.com

**Backend Health:** https://debugx-backend-m8rv.onrender.com/api/health

DebugX is deployed using Render, with TiDB Cloud providing the production database.

> Note: The free Render services may sleep after periods of inactivity. The first request after inactivity can take longer while the backend starts.

## Overview

DebugX brings incident analysis, source-code context, fix validation, and GitHub automation into one workflow.

It provides a React-based dashboard for monitoring incidents and a FastAPI backend for processing errors, managing incident records, and integrating with external services.

The platform also includes user authentication and role-based access control to distinguish administrators from developers.

## Key Features

- **AI-assisted incident analysis:** Submit application errors and receive AI-generated analysis and suggested fixes.
- **Source-code context:** Retrieve relevant source files from a configured local source root or GitHub repository.
- **Incident management:** View, inspect, and manage recorded incidents.
- **Incident trends:** Review incident trends over time.
- **Error correlation:** Group related incidents to identify recurring failure patterns.
- **Failure memory:** Retain historical failure and fix information to support future analysis.
- **Fix review and validation:** Review suggested fixes and validate proposed code before proceeding.
- **GitHub pull-request workflow:** Create a branch, commit a validated fix, and open a pull request for developer review.
- **CI visibility:** Retrieve GitHub Actions workflow status for supported pull requests.
- **Authentication:** Register, log in, and maintain authenticated sessions.
- **Role-based access control:** Assign administrator privileges to the first registered account and developer privileges to subsequent accounts.
- **User management:** Allow administrators to view users and manage eligible account statuses.
- **Dashboard and fix history:** Monitor incident summaries and previously generated fixes.

> DebugX assists developers; it does not automatically merge pull requests. Developers should inspect and approve changes before merging.

## Technology Stack

| Component | Technology |
|---|---|
| Frontend | React 19, JavaScript |
| Frontend tooling | Vite 8 |
| Backend API | Python 3.12, FastAPI |
| Data validation | Pydantic |
| Database | MySQL-compatible TiDB Cloud |
| Database access | SQLAlchemy, PyMySQL |
| AI integration | OpenRouter API |
| Source control integration | GitHub API |
| CI integration | GitHub Actions |
| Authentication | Scrypt password hashing, HMAC-signed sessions |
| Containerization | Docker, Docker Compose |
| Web server / reverse proxy | Nginx |
| Deployment | Render |

## Architecture

```text
                    Developer
                        |
                        v
                 React + Vite UI
                        |
                        v
                  FastAPI Backend
                   /    |     \
                  /     |      \
                 v      v       v
             OpenRouter GitHub  TiDB Cloud
                 AI      API    Database
                          |
                          v
                    GitHub Actions
                       CI Status
```

### Local Docker Architecture

```text
                 Browser
                    |
                    v
             Nginx (:8080)
                    |
              /api reverse proxy
                    |
                    v
             FastAPI (:8000)
                    |
          -----------------------
          |          |          |
       OpenRouter  GitHub     MySQL
```

The frontend is built into static assets and served by Nginx in the Docker setup. Nginx forwards `/api/` requests to the FastAPI backend.

The backend integrates with the configured AI provider, GitHub, and the database.

The deployed application uses separate Render frontend and backend services, with TiDB Cloud as the production database.

## Project Structure

```text
DebugX/
├── backend/
│   ├── auth.py
│   ├── main.py
│   ├── analyzer.py
│   ├── correlation.py
│   ├── database.py
│   ├── db_models.py
│   ├── error_ingestion.py
│   ├── github_ci.py
│   ├── github_pr.py
│   ├── github_search.py
│   ├── github_source.py
│   ├── ingestion_repository.py
│   ├── memory.py
│   ├── memory_repository.py
│   ├── models.py
│   ├── risk.py
│   └── requirements.txt
├── frontend/
│   ├── src/
│   ├── Dockerfile
│   └── nginx.conf
├── tests/
│   ├── test_github_pr_safety.py
│   ├── test_keyerror_validation.py
│   ├── test_source_evidence.py
│   ├── test_suggested_fix.py
│   └── test_users.py
├── Dockerfile
├── docker-compose.yml
└── README.md
```

## Prerequisites

- Docker Engine
- Docker Compose plugin
- A MySQL-compatible database reachable by the backend
- An OpenRouter API key
- A GitHub personal access token with permissions appropriate to the repositories and operations you intend to use

For local development without Docker, also install:

- Python 3.12
- Node.js 22
- npm

## Configuration

Create `backend/.env` and provide the required values. Do not commit this file.

```dotenv
OPENROUTER_API_KEY=your_openrouter_api_key
GITHUB_TOKEN=your_github_token

DEBUGX_INGEST_API_KEY=your_ingest_api_key
DEBUG
