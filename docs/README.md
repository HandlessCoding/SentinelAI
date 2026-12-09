# SentinelAI documentation

Start with [project status and roadmap](ROADMAP.md), then read the
[architecture](ARCHITECTURE.md) for the component you are changing.
[AGENTS.md](../AGENTS.md) owns security and human approval requirements.
Use the [glossary](../GLOSSARY.md) for domain terms and [ADRs](adr/) for decisions.

## Run and understand the application

| Guide | Use it for |
| --- | --- |
| [Local installation and analyst workflow](../README.md#local-installation) | Run the Level 1 dashboard and API |
| [Isolated Ubuntu development](UBUNTU_DEVELOPMENT.md) | Start the development VM and run PostgreSQL, Zeek, and the backend |
| [Architecture](ARCHITECTURE.md) | Components, request flows, and persistence |
| [FastAPI and request contracts](BACKEND_SETUP.md) | API startup, OpenAPI, and prediction examples |
| [PostgreSQL and migrations](DATABASE_SETUP.md) | Local connection settings, schema migrations, and integration tests |
| [Dashboard](DASHBOARD_SETUP.md) | CSV and JSON analysis, alerts, incidents, and notes |
| [Model packaging](MODEL_PACKAGING.md) | Build or load the trusted Level 1 artifact |
| [Testing and access boundaries](RELIABILITY_TESTING.md) | Reproduce the local workflow and understand its security assumptions |
| [G37 offline development closeout](G37_OFFLINE_PROVISIONING.md) | Review the demonstrated guest results, retained recovery media, and setup retrospective |
| [Offline Rust Zeek parser](RUST_ZEEK_PARSER.md) | Compare synthetic parser outcomes without changing the worker |
| [Offline file triage prototype](../tools/file_triage/README.md) | Run static checks on the supplied fixture in an isolated lab |
| [Coding standards](CODING_STANDARDS.md) | Run the pinned development checks and plan stack changes |
| [Python dependency locking](../requirements-locks/README.md) | Install or refresh the hash-checked platform locks |
| [Offline DNS context prototype](ZEEK_DNS_CONTEXT.md) | Match synthetic DNS questions to demonstration alerts |

## Research and project material

| Guide | Use it for |
| --- | --- |
| [Level 1 official evaluation](FINAL_MODEL_EVALUATION.md) | Frozen model fingerprints, held-out metrics, and benchmark limits |
| [Recording-separated model validation](research/level-2/RECORDING_VALIDATION_2026-12-09.md) | Recent results, evidence limits, and the next validation gate |
| [Controlled capture lab](LAB_GUIDE.md) | Authorized research procedures and historical G26–G36 evidence |
| [Research archive](research/README.md) | Dataset provenance, development experiments, negative findings, and capture evidence |
| [Datasets and citations](DATASETS_AND_CITATIONS.md) | Release identities, research roles, publisher references, and usage rights |
| [Status and roadmap](ROADMAP.md) | Implemented capabilities and next research work |
| [Engineering review](G27_5_ENGINEERING_REVIEW.md) | Priorities, safe refactors, verification, and remaining debt |
| [December 6 quality audit](QUALITY_AUDIT_2026-12-06.md) | Reviewed merge history, verified fixes, and remaining quality gates |
| [Power of Ten audit](POWER_OF_TEN_AUDIT.md) | Review applied principles, verified bounds, and open deviations |
| [Level 1 technical report](TECHNICAL_REPORT.md) | Academic methodology and system implementation |
| [Project explanation](../PROJECT_EXPLANATION.md) | Beginner-friendly walkthrough |
| [Presentation and demo](PRESENTATION_AND_DEMO.md) | Suggested graduation presentation and local demonstration |
