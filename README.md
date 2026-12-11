# Looply Auth Service (`looply-auth-service`) — AWS Deployment & DevSecOps Strategy

This document outlines a cost-efficient, multi-branch deployment strategy and local operational guide for **`looply-auth-service`** (Next.js N-Tier Identity, SSO & Authorization service fronting Amazon Cognito, PostgreSQL via Prisma, and Redis) on AWS, leveraging GitHub Actions for CI/CD and DevSecOps tools for shift-left security.

---

## 1. Branching Strategy

A multi-branch strategy ensures smooth progression from development to production across `auth.looply.in`:

* **`dev` (Development)**: Active development branch. Commits trigger automatic deployments to the Dev environment.
* **`staging` (Staging)**: Pre-production branch. Used for final QA, SSO integration testing (with `forum`, `marketplace`, and `admin`), and migration dry-runs against production-like data.
* **`main` / `master` (Production)**: The stable branch serving live authentication and JWKS traffic. Deployments are triggered by merging from `staging` or tagging a release.
* **`feat/*` & `fix/*`**: Ephemeral branches for daily work. PRs from these branches trigger CI (linting, typechecking, unit tests, security scans) without deploying.

---

## 2. Cost-Efficient AWS Infrastructure

To balance security, sub-5 ms `/api/v1/auth/verify` latency, and budget, infrastructure scales by environment inside the Looply VPC.

### Compute (`looply-auth-service`)
* **AWS Elastic Container Service (ECS)** orchestrates the standalone Next.js container built from [`Dockerfile`](Dockerfile).
* **Dev/Staging**: Run on **ECS Fargate Spot** (up to 70% discount over On-Demand).
* **Production**: Run **ECS Fargate (On-Demand)** across multiple Availability Zones for guaranteed availability on login, SSO, and JWKS endpoints.

### Database (PostgreSQL)
* **Dev/Staging**: **Amazon RDS `db.t3.micro`** / `db.t4g.micro` (Single-AZ) to minimize cost while keeping full PostgreSQL and Prisma migration parity.
* **Production**: **Amazon RDS Aurora Serverless v2** or a Multi-AZ PostgreSQL instance (`db.t4g.medium` / `db.m6g`) with TLS enabled (`DATABASE_SSL=true` / `RDS_TLS_CA_FILE`).

### Caching & Instant Revocation (Redis)
* **Dev/Staging**: Run a Redis 7 container alongside the service in ECS to save cost.
* **Production**: **Amazon ElastiCache for Redis** inside the private VPC for low-latency session caching (`auth:session:{sid}`), authorization snapshots (`auth:authz:{id}`), and instant token-version lockouts (`auth:min_ver:{id}`).

### Identity, Keys & Secrets
* **Amazon Cognito User Pool**: Single identity provider behind `src/infra/cognito/cognito.adapter.ts` (replaced locally by **Floci** via `COGNITO_ENDPOINT_URL`).
* **AWS Secrets Manager & KMS**: Stores the RS256/EdDSA Looply JWT signing keys (`LOOPLY_JWT_PRIVATE_KEY` / `LOOPLY_JWT_KEYS_JSON`), the AES-256-GCM refresh-token encryption key (`TOKEN_ENCRYPTION_KEY`), `SERVICE_SECRET_PEPPER`, and RDS credentials—injected into ECS tasks at runtime.

### Container Registry
* **Amazon ECR**: Stores `looply-auth-service` Docker images with lifecycle policies configured to expire untagged/old images (e.g., retain last 30) to control storage cost.

### Networking, Routing & Edge Security
* **AWS WAF**: Protects public endpoints (`/api/v1/auth/login`, `/api/v1/auth/forgot-password`, `/api/v1/apps/:slug/register`) with managed rule groups and IP rate limiting on top of Redis rate limits.
* **Application Load Balancer (ALB)**: Routes `https://auth.<domain>` to the Auth Service target group; downstream apps (`forum`, `marketplace`, `admin`) call `/api/v1/auth/verify` privately over internal VPC DNS.
* **Route 53 & ACM**: DNS management for `auth.looply.in` (same root domain `.looply.in` for `looply_sid` and `looply_token` cookies) with automated ACM TLS certificates.

---

## 3. Should We Use DevSecOps Tools?

**Absolutely.** Because `looply-auth-service` is the central gateway for Cognito, user sessions, and JWT signing, integrating security early ("Shift-Left") is critical:

1. **Code Analysis (SAST)**: **GitHub CodeQL** or **SonarCloud** to scan TypeScript/Next.js routes, redirect validation (`redirect.policy.ts`), and crypto code before merge.
2. **Dependency Scanning (SCA)**: **Dependabot** to automatically detect and PR fixes for vulnerable packages (`jose`, `@prisma/client`, `next`, `@aws-sdk/*`).
3. **Secret Scanning**: **GitHub Secret Scanning** or **TruffleHog** to block accidental commits of `.env`, JWT private keys, `TOKEN_ENCRYPTION_KEY`, or Cognito/app secrets.
4. **Container Scanning**: **Trivy** to scan the built `looply-auth-service` Docker image for OS and dependency CVEs before pushing to Amazon ECR.

---

## 4. GitHub Actions CI/CD Pipeline Workflow

### Phase 1: Continuous Integration (Runs on PRs)
1. **Checkout Code**: Pull the branch.
2. **Setup Node & pnpm**: Install dependencies with `pnpm install --frozen-lockfile`.
3. **Lint & Typecheck**: Run `pnpm lint` and `pnpm check-types` (`prisma generate && next typegen && tsc --noEmit`).
4. **Unit & Policy Tests**: Run `pnpm test` (`vitest run`) covering redirect allowlists, RBAC/access policies, AES-256-GCM token cipher, RS256/JWKS signing, lazy migration, and revocation flows.
5. **Code Security Scan**: Run GitHub CodeQL / SonarCloud and Secret Scanning.

### Phase 2: Continuous Deployment (Runs on push to `dev`, `staging`, `main`)
1. **AWS Authentication**: Authenticate via GitHub OIDC (`aws-actions/configure-aws-credentials`) without storing static IAM keys in GitHub Secrets.
2. **Build Docker Image**: Build the standalone image from `Dockerfile`.
3. **Container Security Scan**: Run **Trivy** on the built image; fail the pipeline if `CRITICAL` vulnerabilities are found.
4. **Push to ECR**: Tag with Git SHA and environment tag, then push to Amazon ECR.
5. **Database Migration & App Seed**: Run a one-off ECS task inside the VPC executing `pnpm db:migrate:deploy` and `pnpm db:seed` to apply Prisma SQL migrations and seed/update registered applications (`forum`, `marketplace`, `admin`).
6. **Deploy to ECS**: Register the updated ECS Task Definition (referencing Secrets Manager keys) and roll out with `aws ecs update-service --force-new-deployment`.

---

## Summary Diagram

```mermaid
flowchart TD
    Dev[Developer] -->|Push Code / PR| GH(GitHub Repository)

    subgraph Phase 1: CI & Security
        GH -->|Trigger| CI{GitHub Actions CI}
        CI -->|Lint, Typecheck & Vitest| Verify[pnpm lint / check-types / test]
        CI -->|SAST & Secrets| SAST[CodeQL & Secret Scan]
        CI -->|SCA| SCA[Dependabot]
    end

    Verify --> Merge{Merge to Branch <br/> dev / staging / main}

    subgraph Phase 2: Build & Push
        Merge -->|Trigger| CD[GitHub Actions CD]
        CD -->|Build Image| Docker[Build Auth Service Docker Image]
        Docker -->|Container Scan| Trivy[Trivy Vulnerability Scan]
        Trivy -->|Pass| ECR[(Amazon ECR)]
    end

    subgraph Phase 3: AWS Deployment
        ECR -->|DB Migration & Seed| Prisma[ECS Task: prisma migrate deploy + seed]
        Prisma -->|Update Service| ECS[Deploy to ECS Fargate <br/> Spot / On-Demand]
        ECS --> Backends[(RDS PostgreSQL + ElastiCache + Cognito + KMS)]
        ECS --> WAF[AWS WAF + ALB]
        WAF --> Route53[Route 53 DNS + ACM]
    end

    Route53 --> Live((auth.looply.in))

    classDef default fill:#f9f9f9,stroke:#333,stroke-width:1px;
    classDef aws fill:#FF9900,stroke:#232F3E,stroke-width:2px,color:white;
    classDef github fill:#2b3137,stroke:#fafbfc,stroke-width:2px,color:white;
    classDef security fill:#e34c26,stroke:#fff,stroke-width:2px,color:white;

    class ECR,Prisma,ECS,Backends,WAF,Route53 aws;
    class GH,CI,CD,Merge github;
    class SAST,SCA,Trivy security;
```

---

## 5. Local Development & Migration Reference

```bash
# 1. Configure environment (point COGNITO_ENDPOINT_URL to Floci if running locally)
cp .env.example .env

# 2. Start local PostgreSQL & Redis
docker compose up -d postgres redis

# 3. Install dependencies, apply schema, seed apps, and start dev server (:3005)
pnpm install
pnpm db:migrate:deploy
pnpm db:seed
pnpm dev

# 4. Run verification checks
pnpm check-types
pnpm lint
pnpm test
pnpm build

# 5. Migrate existing identities from single-looply-SSO Postgres
pnpm migrate:postgres -- --dry-run
pnpm migrate:postgres -- --live
```

Downstream Next.js apps (`forum`, `marketplace`, `admin`) can integrate using the shared proxy helper in [`clients/nextjs-proxy.ts`](clients/nextjs-proxy.ts).
