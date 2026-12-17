# Google Workspace Security: RBAC Delegation, OAuth Control & Automated Audit

Security hardening and continuous auditing project for **Google Workspace / Cloud Identity Free**, implementing least-privilege admin delegation (RBAC), third-party OAuth app access restrictions, and a local **GAM7 + Python** security auditing pipeline.

## Architecture Overview

```mermaid
flowchart LR
    subgraph AUDIT["3. Automated Audit Pipeline"]
        GAM["GAM7 Export<br/>(Users, Roles, Tokens)"]
        PY["Python Analyzer<br/>(analyze_audit.py)"]
        RPT["Findings Report<br/>(2SV, Dormant, Scopes, RBAC)"]
        GAM -->|Local CSVs<br/>gitignored| PY --> RPT
    end

    subgraph OAUTH["2. App Access Control"]
        API["API Controls Policy"]
        BLOCK["Unconfigured Apps:<br/>BLOCKED"]
        TRUST["Approved Tools (GAM7):<br/>TRUSTED"]
        API --> BLOCK
        API --> TRUST
    end

    subgraph RBAC["1. Least Privilege (RBAC)"]
        OU["/Employees OU"]
        ROLE["Helpdesk L1 Role<br/>(Read + Reset Password)"]
        ROLE -->|Scoped strictly to| OU
    end
```

## Components

### 1. Least-Privilege Admin Delegation (RBAC)
- Dedicated `/IT-Support` OU to isolate privileged support accounts from regular employees (`/Employees`).
- Custom role **`Helpdesk L1 (OU-Scoped)`** limited to user read and password reset privileges (omitting global permissions such as `Groups` and `Organizational Units` so Google allows OU-level scoping).
- Role assignment strictly scoped to `/Employees` rather than the entire domain.

### 2. Third-Party OAuth App Access Control
- Global policy configured under **Security → Access and data control → API controls**:
  - **Unconfigured third-party apps:** `Don't allow users to access any third-party apps` (blocks Shadow IT / risky OAuth consent prompts).
  - **Internal apps:** `Trust internal apps`.
  - **User requests:** `Allow users to request access` (creates an approval workflow instead of silent blockage).
- Operational tooling (GAM7) explicitly vetted and marked `Trusted` prior to enforcing the default-deny policy.

### 3. Automated Security Audit Pipeline (`scripts/`)
- **`run_security_audit.sh`** — exports users (2SV, admin flags, last login), admin roles, role assignments, and OAuth tokens locally via GAM7 (works on **Cloud Identity Free** without Google Drive storage).
- **`analyze_audit.py`** — parses the exported CSVs and flags:
  - Super Admins vs. OU-scoped Delegated Admins.
  - Active admins and standard users without 2-Step Verification (`2SV`).
  - Dormant accounts (`>= 90` days since last login).
  - Discrepancies between active Super Admin flags and assigned `_SEED_ADMIN_ROLE` records.
  - High-risk OAuth token scopes (e.g., full Gmail, Drive, Admin Directory, or Cloud Platform access).

## Usage

```bash
chmod +x scripts/run_security_audit.sh
./scripts/run_security_audit.sh
```

> Exported CSV artifacts are written to `raw_export/` and excluded from version control via `.gitignore`.

## Verification & Key Findings

### 1. OU-Scoped Custom Admin Role (`Helpdesk L1`)
![Helpdesk L1 OU-Scoped Admin Role](docs/01-rbac-helpdesk-role.jpeg)

### 2. OAuth App Access Control Policy
![API Controls Settings](docs/02-api-controls-policy.jpeg)

### 3. Automated Audit Output
In the live lab run, the pipeline surfaced:
- **1 delegated admin** without 2SV enrolled (`[HIGH]` finding on the newly created test account).
- **3 active users** without 2SV and **2 dormant accounts** (`>= 90d`).
- **3 high-risk OAuth tokens** held by admin accounts (`Google Cloud SDK`, `GAM Project Creation`, `GAM`).
- **Stale role hygiene check:** 2 active Super Admins vs. 3 `_SEED_ADMIN_ROLE` assignments (confirmed on a legacy inactive account; documented as a remediation recommendation without altering unrelated tenant accounts).

![GWS Security Audit Summary](docs/03-security-audit-summary.jpeg)

## Repository Structure

```text
.
├── scripts/
│   ├── run_security_audit.sh   # Local GAM7 data collection script
│   └── analyze_audit.py        # Python risk-scoring and summary report
├── docs/                       # Sanitized Admin Console & terminal screenshots
├── .gitignore                  # Blocks CSV exports, OAuth tokens, and secrets
└── README.md
```

## Security & Privacy Notes
- All domains, emails, organization names, and OU IDs in documentation and screenshots have been sanitized (`example.com`, `Example`, `admin1`–`admin3`, `03ph00000000001`).
- Tested completely on a **Cloud Identity Free** tenant.
- Temporary test account (`helpdesk.demo@example.com`) was removed after verification.
