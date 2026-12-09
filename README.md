# AI-Powered SOC Threat Intelligence Agent

An AI-assisted Security Operations Center (SOC) platform for security log analysis, threat detection, incident investigation and threat intelligence retrieval.

The application combines deterministic detection rules with Retrieval-Augmented Generation (RAG) and Google Gemini to help analysts investigate suspicious security activity.

## Features

- **Log Ingestion:** Import CSV and JSON security logs, with parsing, normalisation and dataset management.
- **Threat Detection:** Rule-based detection of suspicious activity, including brute-force attempts, password spraying and network scanning.
- **Incident Management:** Group detections into incidents, assign severity, track investigation status and maintain analyst notes.
- **Threat Intelligence (RAG):** Index threat intelligence documents and retrieve relevant information through semantic search.
- **AI Investigation:** Use Gemini to explain detections, analyse incidents and suggest investigation steps using supporting evidence.
- **Incident Reports:** Generate structured incident reports in downloadable formats.
- **SOC Dashboard:** Monitor security events, detections, incidents and severity distributions through a React interface.
- **Offline Fallback:** Mock analysis mode for environments where Gemini API access is unavailable.

## Technology Stack

| Component | Technologies |
|---|---|
| Frontend | React.js, Tailwind CSS, Vite, Recharts |
| Backend | Python, FastAPI, Pydantic |
| Database | SQLite, SQLAlchemy |
| Vector Database | ChromaDB |
| AI & RAG | Google Gemini API, LangChain |
| Reports | ReportLab |

## Architecture

```text
                React Dashboard
                       |
                       v
                  FastAPI Backend
                       |
          +------------+------------+
          |            |            |
          v            v            v
      Log Engine   Detection     Incident
      & Parser      Engine      Management
                       |
                       v
                AI Investigation
                       |
              +--------+--------+
              |                 |
              v                 v
          Gemini API       ChromaDB
                           + RAG
              |
              v
         Incident Reports
```

## Project Structure

```text
AISOC/
├── backend/
│   ├── app/
│   │   ├── api/
│   │   ├── core/
│   │   ├── database/
│   │   ├── detection/
│   │   ├── ingestion/
│   │   ├── llm/
│   │   ├── models/
│   │   ├── reports/
│   │   └── services/
│   ├── data/
│   ├── scripts/
│   ├── tests/
│   ├── .env.example
│   └── requirements.txt
│
├── frontend/
│   ├── src/
│   ├── .env.example
│   ├── package.json
│   └── vite.config.js
│
├── .gitignore
└── README.md
```

## Getting Started

### Prerequisites

- Python 3.12+
- Node.js and npm
- Git

### 1. Clone the repository

```bash
git clone https://github.com/Prajjwal-V-Harave/AI-SOC-Threat-Intelligence-Agent.git

cd AI-SOC-Threat-Intelligence-Agent
```

### 2. Set up the backend

```bash
cd backend

py -3.12 -m venv .venv
```

Activate the virtual environment:

**Windows PowerShell**
```powershell
.\.venv\Scripts\Activate.ps1
```

Install dependencies:

```bash
python -m pip install -r requirements.txt
```

Create the environment file:

```powershell
Copy-Item .env.example .env
```

Configure the required environment variables in `backend/.env`. Add your Gemini API key if you want to use live AI analysis.

Start the backend:

```bash
python -m uvicorn app.main:app --reload --port 8000
```

Backend API documentation:

http://127.0.0.1:8000/docs

### 3. Set up the frontend

Open a second terminal:

```bash
cd frontend

npm install
npm run dev
```

Open the local URL printed by Vite in your terminal.

## Demo Workflow

1. Launch the backend and frontend.
2. Import the bundled sample security log datasets.
3. Execute the detection engine.
4. Review generated detections and associated incidents.
5. Inspect supporting security events.
6. Retrieve relevant threat intelligence.
7. Generate AI-assisted investigation summaries.
8. Generate incident reports.

## Configuration

Backend and frontend environment-variable templates are provided in their respective `.env.example` files.

- Gemini API credentials should remain in the backend environment.
- Never commit actual API keys or `.env` files.
- AI analysis can use the available mock fallback when Gemini is not configured.

## License

This project is developed for educational, research and portfolio purposes.
