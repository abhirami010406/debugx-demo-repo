# DebugX

**AI-Powered Software Incident Analysis and Debugging Platform**

DebugX is a full-stack incident analysis platform designed to help developers understand application errors, inspect relevant source code, validate proposed fixes, and streamline GitHub pull-request workflows.

## Overview

DebugX brings incident analysis, source-code context, fix validation, and GitHub automation into one workflow. It provides a dashboard for monitoring incidents and exposes a FastAPI backend consumed by a React frontend.

## Key Features

- **Incident analysis:** Submit error details and receive an AI-assisted analysis.
- **Source-code context:** Retrieve relevant source files from a configured local source root or GitHub repository.
- **Incident management:** View, inspect, and manage recorded incidents.
- **Incident trends:** Review incident trends over time.
- **Error correlation:** Group related incidents to help identify recurring failure patterns.
- **Failure memory:** Retain historical failure and fix information to support analysis.
- **Fix review and validation:** Review suggested fixes and validate proposed code before proceeding.
- **GitHub pull-request workflow:** Create a branch, commit a validated fix, and open a pull request for developer review.
- **CI visibility:** Retrieve GitHub Actions workflow status for supported pull requests.
- **Dashboard and fix history:** Monitor incident summaries and previously generated fixes.

> DebugX assists developers; it does not automatically merge pull requests. A developer should inspect and approve changes before merging.

## Technology Stack

| Component | Technology |
|---|---|
| Frontend | React 19, JavaScript |
| Frontend tooling | Vite 8 |
| Backend API | Python 3.12, FastAPI |
| Data validation | Pydantic |
| Database | MySQL |
| Database access | SQLAlchemy, PyMySQL |
| AI integration | OpenRouter API |
| Source control integration | GitHub API |
| CI integration | GitHub Actions |
| Containerization | Docker, Docker Compose |
| Web server / reverse proxy | Nginx |

## Architecture

```text
                 Developer
                     |
                     v
             React + Vite UI
              (Nginx :8080)
                     |
              /api reverse proxy
                     |
                     v
              FastAPI backend
                (:8000)
               /    |     \
              /     |      \
             v      v       v
          OpenRouter GitHub  MySQL
             AI       API   Database
                       |
                       v
                 GitHub Actions
                    CI status
```

The frontend is built into static assets and served by Nginx. Nginx forwards `/api/` requests to the FastAPI backend. The backend integrates with the configured AI provider, GitHub, and MySQL database.

## Project Structure

```text
DebugX/
├── backend/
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
│   ├── test_keyerror_validation.py
│   └── test_suggested_fix.py
├── Dockerfile
├── docker-compose.yml
└── README.md
```

## Prerequisites

- Docker Engine
- Docker Compose plugin
- A MySQL database reachable by the backend container
- An OpenRouter API key
- A GitHub personal access token with permissions appropriate to the repositories and operations you intend to use

For local development without Docker, also install Python 3.12 and Node.js 22.

## Configuration

Create `backend/.env` (do not commit this file) and provide the required values:

```dotenv
OPENROUTER_API_KEY=your_openrouter_api_key
GITHUB_TOKEN=your_github_token

DEBUGX_INGEST_API_KEY=your_ingest_api_key
DEBUGX_REVIEW_API_KEY=your_review_api_key

DEBUGX_DB_HOST=your_mysql_host
DEBUGX_DB_PORT=3306
DEBUGX_DB_USER=your_mysql_user
DEBUGX_DB_NAME=debugx
DEBUGX_DB_PASSWORD=your_mysql_password

DEBUGX_SOURCE_ROOT=path_to_your_source_repository
DEBUGX_CORS_ORIGINS=http://localhost:5173,http://127.0.0.1:5173
DEBUGX_LOG_LEVEL=INFO
```

Set values appropriate to your environment. Do not use the example values literally.

### Configuration notes

- `OPENROUTER_API_KEY` is used for AI-assisted analysis.
- `GITHUB_TOKEN` is used for GitHub source, pull-request, and CI operations. Grant only the permissions needed for your workflow.
- `DEBUGX_INGEST_API_KEY` protects the incident-ingestion endpoint.
- `DEBUGX_REVIEW_API_KEY` protects developer review and fix-acceptance operations.
- `DEBUGX_DB_*` variables configure the MySQL connection.
- `DEBUGX_SOURCE_ROOT` points to the source repository used for local source retrieval.
- `DEBUGX_CORS_ORIGINS` is a comma-separated list of allowed browser origins. Set it to the deployed frontend origin when deploying.
- `DEBUGX_LOG_LEVEL` controls backend logging verbosity.

The current `docker-compose.yml` also sets `DEBUGX_DB_HOST` to a WSL-specific host address for the development environment. Review and replace that override with the correct database hostname or service name for your own setup before running elsewhere.

Never publish API keys, database passwords, or other secrets in source control, screenshots, logs, or issue reports.

## Run with Docker Compose

1. Clone the repository and enter the project directory.
2. Create and configure `backend/.env`.
3. Review the database host setting in `docker-compose.yml` and ensure the MySQL database is reachable from the backend container.
4. Build and start the services:

```bash
docker compose up -d --build
```

5. Check service status:

```bash
docker compose ps
```

6. Check backend health:

```bash
curl http://localhost:8080/api/health
```

7. Open the application:

```text
http://localhost:8080
```

To view logs:

```bash
docker compose logs -f backend
docker compose logs -f frontend
```

To stop the services:

```bash
docker compose down
```

The frontend is published on port `8080`. The backend listens on port `8000` inside the Docker network and is accessed through the Nginx `/api/` reverse proxy.

## Local Development

### Backend

From the project root, create and activate a Python virtual environment, install dependencies, and start the API:

```bash
python -m venv .venv
```

On Linux / WSL:

```bash
source .venv/bin/activate
pip install -r backend/requirements.txt
uvicorn backend.main:app --reload --host 0.0.0.0 --port 8000
```

The backend API is then available at `http://localhost:8000`.

### Frontend

In a separate terminal:

```bash
cd frontend
npm install
npm run dev
```

Vite normally serves the frontend at `http://localhost:5173`. Configure the frontend development proxy and backend CORS settings for your local environment as required.

## API Overview

The backend exposes the following main routes:

| Method | Endpoint | Purpose |
|---|---|---|
| GET | `/api/health` | Health check |
| POST | `/api/analyze` | Analyze an incident |
| POST | `/api/ingest` | Ingest an incident |
| GET | `/api/incidents` | List incidents |
| GET | `/api/incidents/recent` | Retrieve recent incidents |
| GET | `/api/incidents/{incident_id}` | Retrieve incident details |
| DELETE | `/api/incidents/{incident_id}` | Delete an incident |
| DELETE | `/api/incidents` | Delete incidents |
| GET | `/api/dashboard` | Dashboard summary |
| GET | `/api/incidents/trends` | Incident trend data |
| GET | `/api/incidents/correlation` | Correlated incident groups |
| POST | `/api/incidents/{incident_id}/review-fix` | Review a proposed fix |
| POST | `/api/accept-fix` | Accept a validated fix and initiate the GitHub PR workflow |
| GET | `/api/fix-history` | Retrieve fix history |
| GET | `/api/incidents/{incident_id}/ci` | Retrieve CI status for an incident's pull request |

Protected endpoints require the appropriate API key header:
- Incident ingestion: `X-DebugX-API-Key`
- Developer review and fix acceptance: `X-DebugX-Review-Key`

Refer to the backend route definitions and request models for exact payload schemas and response formats.

## Testing

The automated test suite covers:

- GitHub pull-request safety and complete fix validation.
- KeyError fix validation.
- Source-evidence validation.
- Suggested-fix descriptions.
- User authentication and API behavior.

The suite contains **20 tests across five test modules**.

Run the tests from the project root:

```bash
python -m pytest -v --import-mode=importlib tests/

```
## Security Notes

- Keep `backend/.env` out of version control.
- Use strong, unique ingestion and review API keys.
- Restrict GitHub token permissions to the required repositories and operations.
- Configure explicit CORS origins; do not use wildcard origins with credentials.
- The backend Docker image runs as a non-root user.
- The backend Compose service drops Linux capabilities and enables `no-new-privileges`.
- Nginx adds browser security headers, including Content Security Policy, frame protection, and content-type protection.
- Review proposed code and pull requests before merging.

## Current Development Status

DebugX has a working React frontend, FastAPI backend, MySQL integration, Docker Compose setup, incident analysis and correlation features, and a GitHub pull-request workflow with CI status retrieval.

DebugX is deployed on Render with separate frontend and backend services. The backend exposes a health-check endpoint. The free hosting plan may spin services down after inactivity, so the first request can take longer while a service wakes up.

## Screenshots

### Dashboard
![DebugX Dashboard](screenshot%20debugx/dashboard.jpeg)

### Analyze Incident
![Analyze Incident](screenshot%20debugx/analyze-incident.jpeg)

### Incident Details and Fix Validation
![Incident Details](screenshot%20debugx/incident-details.jpeg)

### User Management
![User Management](screenshot%20debugx/user-management.jpeg)

## Future Improvements

Potential areas for further development include broader automated test coverage, improved monitoring and alerting, deployment automation, and additional usability and accessibility improvements.

## License

No license has been specified yet. Add a license before distributing or accepting external contributions.
