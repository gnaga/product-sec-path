# Product Security Learning Path
### Security as Part of the Software Development Lifecycle (SDLC)

> **Audience:** Product engineers, security champions, DevSecOps practitioners  
> **Goal:** Build a structured, end-to-end understanding of how security integrates at every stage of product development — from planning through runtime.

---

## Table of Contents

1. [SDLC Process Basics](#1-sdlc-process-basics)
2. [Security Standards Overview](#2-security-standards-overview)
3. [Security Standards by Domain](#3-security-standards-by-domain)
4. [Security at Each SDLC Stage](#4-security-at-each-sdlc-stage)
5. [Types of Security Scanning](#5-types-of-security-scanning)
6. [JFrog Security Toolchain Reference](#6-jfrog-security-toolchain-reference)
7. [Learning Resources & Certifications](#7-learning-resources--certifications)
8. [Mind Map of the Learning Path](#8-mind-map-of-the-learning-path)

---

## 1. SDLC Process Basics

The **Software Development Lifecycle (SDLC)** is a structured process that defines how software is planned, built, tested, deployed, and maintained. Security is no longer a final-stage gate — it must be embedded at every phase.

### The Seven Phases of SDLC

| Phase | Key Activities | Security Entry Point |
|---|---|---|
| **1. Planning** | Scope, feasibility, resources, timeline | Threat modeling, risk classification |
| **2. Requirements** | Functional and non-functional requirements | Security requirements, compliance mapping |
| **3. Design** | Architecture, data flows, API design | Secure design review, architecture threat modeling |
| **4. Development** | Write code, integrate libraries and packages | SAST, SCA, secret scanning in IDE and CI |
| **5. Testing** | Unit, integration, QA, performance testing | DAST, dependency audit, container scanning |
| **6. Deployment** | Release to production via CI/CD pipeline | SBOM generation, image signing, policy gates |
| **7. Maintenance** | Monitor, patch, update, incident response | Runtime security, CVE response, periodic audits |

### Why Security Must Shift Left

The cost of fixing a vulnerability grows exponentially the later it is found:

```
Fix cost at Design:     1×
Fix cost at Development: 6×
Fix cost at Testing:    15×
Fix cost at Production: 64×
```

**Shift-left security** means introducing security checks as early as the coding phase — even in the IDE — rather than waiting for a dedicated security team to review after the fact.

> A flaw caught at design costs roughly 6× less to fix than one found in production. Every day a critical CVE sits undetected in a deployed image is an unacceptable risk.

### Key References

- [OWASP SDLC Integration Guide](https://owasp.org/www-project-integration-standards/)
- [NIST Secure Software Development Framework (SSDF) — SP 800-218](https://csrc.nist.gov/Projects/ssdf)
- [Microsoft Security Development Lifecycle (SDL)](https://www.microsoft.com/en-us/securityengineering/sdl)
- [CISA Secure by Design Guidance](https://www.cisa.gov/resources-tools/resources/secure-by-design)

---

## 2. Security Standards Overview

Security standards provide a common language and enforceable baseline for how software, infrastructure, and supply chains should be protected.

### Core Industry Standards

| Standard | Full Name | Focus Area | Who Uses It |
|---|---|---|---|
| **OWASP Top 10** | Open Web App Security Project | Web app vulnerability classification | All development teams |
| **OWASP ASVS** | Application Security Verification Standard | Detailed security requirements (286 controls) | Security architects, QA |
| **NIST SP 800-53** | Security and Privacy Controls | Control catalog for enterprise systems | Enterprise, government |
| **NIST SSDF** | Secure Software Development Framework | Secure SDLC practices | Software vendors, DevSecOps |
| **ISO/IEC 27001** | Information Security Management | Information security management systems | Enterprise compliance |
| **SOC 2 Type II** | Service Organization Controls | Cloud service provider security posture | SaaS vendors |
| **CIS Benchmarks** | Center for Internet Security | Hardening guides for OS, containers, cloud | Platform and ops teams |
| **SLSA** | Supply Chain Levels for Software Artifacts | Build integrity and provenance | CI/CD, artifact management |
| **OpenSSF Scorecard** | Open Source Security Foundation | OSS dependency health scoring | Open source consumers |

### How the Standards Relate

```
Strategic guidance     →  NIST Cybersecurity Framework, ISO 27001
SDLC requirements      →  NIST SSDF, OWASP SAMM
Application controls   →  OWASP Top 10, OWASP ASVS
Supply chain           →  SLSA, OpenSSF Scorecard, CISA guidance
Infrastructure         →  CIS Benchmarks, NIST SP 800-53
Compliance             →  SOC 2, PCI DSS, HIPAA, FedRAMP
```

---

## 3. Security Standards by Domain

### 3.1 Application Security

| Standard | What It Covers | Link |
|---|---|---|
| OWASP Top 10 (2021) | The 10 most critical web application risks | [owasp.org/www-project-top-ten](https://owasp.org/www-project-top-ten/) |
| OWASP ASVS 4.0 | 286 security verification requirements across 14 chapters | [owasp.org/www-project-application-security-verification-standard](https://owasp.org/www-project-application-security-verification-standard/) |
| OWASP SAMM | Software Assurance Maturity Model — assess and improve security posture | [owaspsamm.org](https://owaspsamm.org/) |
| CWE/SANS Top 25 | Most dangerous software weaknesses | [cwe.mitre.org/top25](https://cwe.mitre.org/top25/) |
| OWASP Cheat Sheets | Practical implementation guides (70+ topics) | [cheatsheetseries.owasp.org](https://cheatsheetseries.owasp.org/) |

**OWASP Top 10 — 2021 Edition:**

| # | Risk | Description |
|---|---|---|
| A01 | Broken access control | Users acting beyond their intended permissions |
| A02 | Cryptographic failures | Sensitive data exposed due to weak or missing encryption |
| A03 | Injection | SQL, NoSQL, OS, LDAP injection via untrusted data |
| A04 | Insecure design | Missing security controls at architecture level |
| A05 | Security misconfiguration | Default credentials, open storage, verbose errors |
| A06 | Vulnerable components | Libraries with known CVEs |
| A07 | Auth and session failures | Weak passwords, no MFA, broken session management |
| A08 | Software/data integrity failures | Unverified code updates and CI/CD pipeline integrity |
| A09 | Logging and monitoring failures | Breaches undetected due to missing logs |
| A10 | Server-side request forgery | Server fetching attacker-controlled URLs |

**OWASP ASVS Levels:**

| Level | Target | Verification Method |
|---|---|---|
| L1 — Minimum | All software | Black-box testing, SAST (fully automatable) |
| L2 — Defense in depth | Apps handling sensitive data | Pen testing, code review + SAST |
| L3 — Critical assurance | Banking, critical infrastructure | Threat modeling, formal architecture review |

### 3.2 Container and Cloud Security

| Standard | What It Covers | Link |
|---|---|---|
| CIS Docker Benchmark | Docker daemon and container hardening | [cisecurity.org/benchmark/docker](https://www.cisecurity.org/benchmark/docker) |
| CIS Kubernetes Benchmark | Kubernetes cluster and node hardening | [cisecurity.org/benchmark/kubernetes](https://www.cisecurity.org/benchmark/kubernetes) |
| NIST SP 800-190 | Application container security guide | [csrc.nist.gov/publications/detail/sp/800-190/final](https://csrc.nist.gov/publications/detail/sp/800-190/final) |
| CSA CCM | Cloud Controls Matrix — cloud service assessment | [cloudsecurityalliance.org](https://cloudsecurityalliance.org/research/cloud-controls-matrix/) |
| CNCF Security Whitepaper | Cloud-native security for Kubernetes ecosystems | [github.com/cncf/tag-security](https://github.com/cncf/tag-security/blob/main/security-whitepaper/v2/CNCF_cloud-native-security-whitepaper-May2022-v2.pdf) |

### 3.3 Supply Chain Security

| Standard | What It Covers | Link |
|---|---|---|
| SLSA Framework | Build integrity levels 1–4 | [slsa.dev](https://slsa.dev/) |
| NIST SSDF (SP 800-218) | Secure software development framework | [csrc.nist.gov/Projects/ssdf](https://csrc.nist.gov/Projects/ssdf) |
| OpenSSF Scorecard | OSS dependency health scoring | [securityscorecards.dev](https://securityscorecards.dev/) |
| CISA Supply Chain Guidance | Software supply chain security guidance | [cisa.gov/resources-tools](https://www.cisa.gov/resources-tools/resources/software-supply-chain-security-guidance) |
| CycloneDX | SBOM standard — Bill of Materials specification | [cyclonedx.org](https://cyclonedx.org/) |
| SPDX | SBOM standard — Linux Foundation specification | [spdx.dev](https://spdx.dev/) |

### 3.4 Compliance Frameworks

| Framework | Scope | Link |
|---|---|---|
| PCI DSS | Payment card industry — data security | [pcisecuritystandards.org](https://www.pcisecuritystandards.org/) |
| HIPAA | Healthcare data protection (US) | [hhs.gov/hipaa](https://www.hhs.gov/hipaa/) |
| FedRAMP | US federal cloud authorization | [fedramp.gov](https://www.fedramp.gov/) |
| SOC 2 Type II | Cloud service trust services criteria | [aicpa-cima.com](https://www.aicpa-cima.com/topic/audit-assurance/audit-and-assurance-greater-than-soc-2) |
| GDPR | EU data protection regulation | [gdpr-info.eu](https://gdpr-info.eu/) |
| ISO/IEC 27001 | Information security management | [iso.org](https://www.iso.org/standard/27001) |

---

## 4. Security at Each SDLC Stage

### Stage 1 — Planning

**Goal:** Establish risk posture before a line of code is written.

**Security activities:**
- Run threat modeling using **STRIDE** or **PASTA** frameworks
- Classify data sensitivity (PII, financial, regulated, public)
- Define security requirements as first-class user stories
- Identify applicable compliance frameworks (PCI, HIPAA, FedRAMP, SOC 2)
- Define security SLAs: Critical CVE response ≤ 24h, High ≤ 7 days

**Tools and references:**
- [OWASP Threat Modeling Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Threat_Modeling_Cheat_Sheet.html)
- [Microsoft STRIDE Threat Modeling Tool](https://learn.microsoft.com/en-us/azure/security/develop/threat-modeling-tool-threats)
- [OWASP Threat Model Playbook](https://github.com/OWASP/threat-model-playbook)

---

### Stage 2 — Requirements

**Goal:** Make security requirements explicit and measurable.

**Security activities:**
- Map security requirements to **OWASP ASVS** controls (L1 baseline for all features)
- Define authentication and authorization requirements
- Specify audit logging, data retention, and encryption requirements
- Align requirements with regulatory obligations identified in planning
- Write security acceptance criteria into each user story

**Tools and references:**
- [OWASP ASVS Requirements Checklist](https://owasp.org/www-project-application-security-verification-standard/)
- [OWASP Security Requirements Guide](https://owasp.org/www-project-security-requirements-standard/)
- [OWASP SAMM — Requirements Activity](https://owaspsamm.org/model/design/security-requirements/)

---

### Stage 3 — Design

**Goal:** Validate architecture before development begins. Decisions made here are the hardest to undo.

**Security activities:**
- Secure architecture review — validate data flows and trust boundaries
- Design API authentication: OAuth2, API keys, or mTLS
- Define secrets management strategy (HashiCorp Vault, AWS KMS, Azure Key Vault)
- Plan SBOM generation from the start
- Perform IaC (Infrastructure as Code) security design review

**Tools and references:**
- [OWASP Secure Design Principles](https://owasp.org/www-project-developer-guide/draft/foundations/secure_design/)
- [OWASP API Security Top 10](https://owasp.org/www-project-api-security/)
- [HashiCorp Vault Secrets Management](https://developer.hashicorp.com/vault/docs)
- [AWS Secrets Manager](https://docs.aws.amazon.com/secretsmanager/latest/userguide/intro.html)

---

### Stage 4 — Development

**Goal:** Catch vulnerabilities as code is written — in the IDE and on every pull request.

**Security activities:**
- SAST integrated in IDE via **JFrog IDE Plugin** or SonarLint
- Pre-commit hooks for secret scanning
- SCA on every dependency added or updated
- PR-level security gate — block merge on critical findings
- Peer code review with security focus (injection, auth, crypto)

**JFrog tools:**
- [JFrog IDE Plugin — SAST and SCA in VS Code / IntelliJ](https://docs.jfrog.com/display/JFROG/IDE+Integration)
- [JFrog Advanced Security (JAS) — SAST](https://docs.jfrog.com/display/JFROG/JFrog+Advanced+Security)
- [JFrog Xray — SCA for Dependencies](https://docs.jfrog.com/display/JFROG/JFrog+Xray)
- [JFrog CLI Security Commands](https://docs.jfrog.com/display/CLI/CLI+for+JFrog+Security)

**Third-party tools:**
- [Semgrep — Fast rule-based SAST](https://semgrep.dev/docs/)
- [SonarQube — SAST for code quality and security](https://docs.sonarqube.org/latest/)
- [Gitleaks — Secret scanning](https://github.com/zricethezav/gitleaks)
- [Pre-commit framework](https://pre-commit.com/)

---

### Stage 5 — Testing

**Goal:** Add dynamic and integration-level security testing on top of static analysis.

**Security activities:**
- DAST scanning against running application
- Container image scanning before registry push
- Dependency audit against current NVD / OSV feeds
- Penetration testing for high-risk systems or features
- Fuzz testing for APIs and input validation boundaries

**JFrog tools:**
- [JFrog Xray — Container Image Scanning](https://docs.jfrog.com/display/JFROG/Xray+Scanning)
- [JFrog Frogbot — Automated PR Scanning](https://docs.jfrog.com/display/JFROG/Frogbot)

**Third-party tools:**
- [OWASP ZAP — Dynamic Application Security Testing](https://www.zaproxy.org/)
- [Burp Suite — Professional DAST](https://portswigger.net/burp)
- [Google OSV — Open Source Vulnerability Database](https://osv.dev/)
- [NVD — National Vulnerability Database](https://nvd.nist.gov/)

---

### Stage 6 — Deployment

**Goal:** Ensure only verified, scanned, and signed artifacts reach production.

**Security activities:**
- Enforce **Xray security policy gates** in CI/CD — block on critical severity
- Generate and attach SBOM (CycloneDX or SPDX) to every release artifact
- Sign images with **Sigstore / Cosign** before registry push
- Use **JFrog Curation** to block malicious packages at ingestion
- Enforce SLSA build integrity levels in the pipeline

**JFrog tools:**
- [JFrog Curation — Block Malicious Packages](https://docs.jfrog.com/display/JFROG/JFrog+Curation)
- [JFrog Xray — Policies and Watches](https://docs.jfrog.com/display/JFROG/Creating+Xray+Policies+and+Rules)
- [JFrog SBOM Report Generation](https://docs.jfrog.com/display/JFROG/SBOM+Report)
- [JFrog Pipelines — CI/CD Security Gate](https://docs.jfrog.com/display/JFROG/JFrog+Pipelines)

**Third-party tools:**
- [Sigstore / Cosign — Artifact Signing](https://www.sigstore.dev/)
- [SLSA GitHub Generator](https://github.com/slsa-framework/slsa-github-generator)
- [Trivy — Container and IaC scanning](https://trivy.dev/)
- [Syft — SBOM generation](https://github.com/anchore/syft)

---

### Stage 7 — Maintenance

**Goal:** Continuous monitoring and fast CVE response after deployment.

**Security activities:**
- Configure **Xray** to re-scan indexed artifacts against updated CVE feeds
- Set up runtime security monitoring (Falco, Aqua, Sysdig)
- Establish SLA for CVE response by severity
  - Critical: remediate within 24 hours
  - High: remediate within 7 days
  - Medium: remediate within 30 days
- Run periodic penetration tests and architecture reviews
- Rotate secrets and certificates before expiry

**JFrog tools:**
- [JFrog Xray — Continuous Background Monitoring](https://docs.jfrog.com/display/JFROG/Xray+Scanning#XrayScanning-ContinuousBackground)
- [JFrog Security Documentation Hub](https://docs.jfrog.com/display/JFROG/Security+and+Compliance)

**Third-party tools:**
- [Falco — Runtime Threat Detection for Containers (CNCF)](https://falco.org/docs/)
- [Aqua Security — Full Lifecycle Container Protection](https://www.aquasec.com/products/container-security/)
- [Sysdig Secure — Cloud-native Runtime Security](https://docs.sysdig.com/en/docs/sysdig-secure/)
- [OpenVAS — Vulnerability Assessment](https://www.openvas.org/)

---

## 5. Types of Security Scanning

### 5.1 SCA — Software Composition Analysis

SCA analyzes the open source and third-party components in your codebase. It compares your dependency tree against known vulnerability databases (NVD, OSV, GitHub Advisory) and flags packages with CVEs, license violations, or known malicious code.

| Attribute | Detail |
|---|---|
| **What it scans** | `package.json`, `pom.xml`, `go.mod`, `requirements.txt`, `Gemfile`, `Cargo.toml`, etc. |
| **What it finds** | CVEs in OSS dependencies, outdated packages, license policy violations, malware |
| **When to run** | On every commit, PR, artifact build, and continuously against deployed artifacts |
| **SDLC phases** | Development, Testing, Deployment, Maintenance |
| **Standards addressed** | OWASP A06 Vulnerable Components, NIST SSDF PW.4 |

**JFrog tools:**
- [JFrog Xray — SCA for all package types and binary artifacts](https://docs.jfrog.com/display/JFROG/JFrog+Xray)
- [JFrog Curation — Block vulnerable packages before ingestion](https://docs.jfrog.com/display/JFROG/JFrog+Curation)
- [JFrog Advanced Security — Contextual Analysis](https://docs.jfrog.com/display/JFROG/JFrog+Advanced+Security)

**Third-party tools:**
- [OWASP Dependency-Check — Free SCA for CI pipelines](https://owasp.org/www-project-dependency-check/)
- [Snyk Open Source — Developer-first SCA](https://docs.snyk.io/products/snyk-open-source)
- [GitHub Dependabot — Automated dependency updates](https://docs.github.com/en/code-security/dependabot)
- [Google OSV-Scanner — OSS vulnerability scanner](https://google.github.io/osv-scanner/)
- [Grype — Vulnerability scanner for container images](https://github.com/anchore/grype)

---

### 5.2 SAST — Static Application Security Testing

SAST analyzes source code without executing it. It identifies insecure code patterns — SQL injection, XSS, buffer overflows, hardcoded secrets — by scanning the AST and data flow of your application code.

| Attribute | Detail |
|---|---|
| **What it scans** | Application source code (Java, Python, JavaScript, Go, C/C++, Ruby, etc.) |
| **What it finds** | Injection flaws, insecure APIs, insecure crypto, code-level CVEs, logic errors |
| **When to run** | In IDE (immediate), on pre-commit, on every PR |
| **SDLC phases** | Development (primary), Testing (validation) |
| **Standards addressed** | OWASP Top 10, CWE Top 25, NIST SSDF PW.7 |

**JFrog tools:**
- [JFrog Advanced Security (JAS) — SAST for multiple languages](https://docs.jfrog.com/display/JFROG/JFrog+Advanced+Security)
- [JFrog IDE Plugin — SAST directly in VS Code / IntelliJ](https://docs.jfrog.com/display/JFROG/IDE+Integration)

**Third-party tools:**
- [SonarQube — SAST for code quality and security](https://docs.sonarqube.org/latest/)
- [Semgrep — Fast, rule-based SAST for CI](https://semgrep.dev/docs/)
- [Checkmarx SAST — Enterprise SAST platform](https://checkmarx.com/product/static-application-security-testing-sast/)
- [Bandit — Python-focused SAST](https://bandit.readthedocs.io/)
- [SpotBugs + Find Security Bugs — Java SAST](https://find-sec-bugs.github.io/)
- [CodeQL — GitHub's semantic code analysis](https://codeql.github.com/)

---

### 5.3 Secret Detection

Secret detection scans code, commits, and configuration files for accidentally committed secrets — API keys, database passwords, tokens, certificates. A committed secret is an immediate critical finding because git history is permanent and often public.

| Attribute | Detail |
|---|---|
| **What it scans** | Git history, source files, CI config, Dockerfiles, `.env` files, Kubernetes manifests |
| **What it finds** | API keys, tokens, passwords, certificates, private keys, connection strings |
| **When to run** | Pre-commit (IDE), on every commit, on every PR — as early as possible |
| **SDLC phases** | Development (critical), all phases |
| **Standards addressed** | OWASP A02 Cryptographic Failures, CWE-798 Hard-coded Credentials |

**JFrog tools:**
- [JFrog Advanced Security — Secret Detection in source and artifacts](https://docs.jfrog.com/display/JFROG/JFrog+Advanced+Security)

**Third-party tools:**
- [GitGuardian — Real-time secret detection in git](https://docs.gitguardian.com/)
- [TruffleHog — Scans git history for secrets](https://github.com/trufflesecurity/trufflehog)
- [Gitleaks — Fast secret scanning for CI](https://github.com/zricethezav/gitleaks)
- [GitHub Secret Scanning — Native GitHub detection](https://docs.github.com/en/code-security/secret-scanning)
- [Detect-secrets — Yelp's pre-commit secret scanner](https://github.com/Yelp/detect-secrets)

**Response when a secret is found:**
1. Revoke the secret immediately (do not wait)
2. Remove from current code
3. Purge from git history using `git filter-repo` or BFG Repo Cleaner
4. Audit access logs for the exposed credential
5. Rotate all dependent secrets

---

### 5.4 Runtime Security

Runtime security monitors applications and containers while they are actually running in production. It detects behavioral anomalies, unauthorized system calls, lateral movement, and exploitation attempts that static tools cannot catch.

| Attribute | Detail |
|---|---|
| **What it monitors** | Running containers, processes, network calls, file access, syscalls, registry access |
| **What it finds** | Exploits in progress, privilege escalation, lateral movement, unauthorized access, data exfiltration |
| **When it runs** | Continuously in production (and staging/pre-prod) |
| **SDLC phases** | Deployment, Maintenance |
| **Standards addressed** | NIST SP 800-53 SI-4, CIS Benchmark runtime controls |

**JFrog tools:**
- [JFrog Xray — Continuous Background Scanning of Deployed Artifacts](https://docs.jfrog.com/display/JFROG/Xray+Scanning)
- [JFrog Advanced Security — Contextual Analysis and Exposure Assessment](https://docs.jfrog.com/display/JFROG/JFrog+Advanced+Security)

**Third-party tools:**
- [Falco — Open source runtime threat detection (CNCF)](https://falco.org/docs/)
- [Aqua Security — Full lifecycle container runtime protection](https://www.aquasec.com/products/container-security/)
- [Sysdig Secure — Cloud-native runtime security](https://docs.sysdig.com/en/docs/sysdig-secure/)
- [Tetragon — eBPF-based runtime enforcement (Cilium)](https://tetragon.io/)
- [Tracee — Runtime security and forensics (Aqua)](https://github.com/aquasecurity/tracee)

### Scan Coverage Summary

| Scan type | Development | Testing | Deployment | Runtime |
|---|---|---|---|---|
| SCA | ✓ (PR gate) | ✓ (artifact scan) | ✓ (promotion gate) | ✓ (continuous) |
| SAST | ✓ (IDE + PR) | ✓ (validation) | — | — |
| Secret detection | ✓ (pre-commit + PR) | ✓ | ✓ | — |
| DAST | — | ✓ (running app) | — | — |
| Runtime | — | — | ✓ (baseline) | ✓ (continuous) |
| IaC scanning | ✓ (design/dev) | ✓ | ✓ (pre-deploy) | — |

---

## 6. JFrog Security Toolchain Reference

The JFrog platform provides an integrated security toolchain spanning the entire SDLC — from package ingestion through runtime monitoring.

| JFrog Tool | Security Function | Scan Type | Documentation |
|---|---|---|---|
| **JFrog Xray** | SCA — scans binaries and packages for CVEs, license issues, and malware | SCA, SBOM | [docs.jfrog.com/display/JFROG/JFrog+Xray](https://docs.jfrog.com/display/JFROG/JFrog+Xray) |
| **JFrog Curation** | Blocks malicious, vulnerable, or policy-violating packages before they enter Artifactory | SCA (preventive) | [docs.jfrog.com/display/JFROG/JFrog+Curation](https://docs.jfrog.com/display/JFROG/JFrog+Curation) |
| **JFrog Advanced Security (JAS)** | SAST, secret detection, contextual analysis, IaC scanning, CVE applicability | SAST, Secrets, SCA, IaC | [docs.jfrog.com/display/JFROG/JFrog+Advanced+Security](https://docs.jfrog.com/display/JFROG/JFrog+Advanced+Security) |
| **JFrog IDE Plugin** | Developer-side SAST, SCA, and secret scanning inside VS Code / IntelliJ | SAST, SCA, Secrets | [docs.jfrog.com/display/JFROG/IDE+Integration](https://docs.jfrog.com/display/JFROG/IDE+Integration) |
| **JFrog Frogbot** | Automated PR scanning — creates GitHub/GitLab PRs with vulnerability fixes | SCA, Secrets | [docs.jfrog.com/display/JFROG/Frogbot](https://docs.jfrog.com/display/JFROG/Frogbot) |
| **JFrog Pipelines** | Security gate enforcement in CI/CD — fail builds on policy violations | Policy gate | [docs.jfrog.com/display/JFROG/JFrog+Pipelines](https://docs.jfrog.com/display/JFROG/JFrog+Pipelines) |
| **Artifactory + SBOM** | Generate and store SBOM (CycloneDX, SPDX) for every build artifact | SBOM generation | [docs.jfrog.com/display/JFROG/SBOM+Report](https://docs.jfrog.com/display/JFROG/SBOM+Report) |
| **Xray Policies & Watches** | Define and enforce security rules — block promotion on Critical CVEs | Policy enforcement | [Creating Xray Policies and Rules](https://docs.jfrog.com/display/JFROG/Creating+Xray+Policies+and+Rules) |
| **JFrog CLI** | Security scanning from the command line — integrates into any CI/CD system | All scan types | [docs.jfrog.com/display/CLI/CLI+for+JFrog+Security](https://docs.jfrog.com/display/CLI/CLI+for+JFrog+Security) |

### JFrog Security at Each SDLC Stage

```
Planning     →  Define Xray policies and watches that match your risk SLAs
Design       →  Configure Curation policies per package registry
Development  →  IDE Plugin (SAST + SCA + secrets) + pre-commit Frogbot
Testing      →  Xray scan on built artifacts + JAS contextual analysis
Deployment   →  Xray policy gate blocks promotion on Critical CVEs
              →  Artifactory generates SBOM for release artifacts
Maintenance  →  Xray continuous background scan against updated CVE feeds
```

---

## 7. Learning Resources & Certifications

### 7.1 JFrog Learning Resources

| Resource | Type | Link |
|---|---|---|
| JFrog Academy | Free video courses — Xray, Curation, JAS, Artifactory | [academy.jfrog.com](https://academy.jfrog.com/) |
| JFrog Security Blog | Case studies, CVE analysis, best practices | [jfrog.com/blog/category/security](https://jfrog.com/blog/category/security/) |
| JFrog Security Documentation | Full platform security reference | [docs.jfrog.com/display/JFROG/Security+and+Compliance](https://docs.jfrog.com/display/JFROG/Security+and+Compliance) |
| JFrog Research — Security | Threat research, disclosed CVEs, malware findings | [research.jfrog.com](https://research.jfrog.com/) |

### 7.2 OWASP Learning Resources

| Resource | Type | Link |
|---|---|---|
| OWASP Top 10 — 2021 | Risk reference | [owasp.org/www-project-top-ten](https://owasp.org/www-project-top-ten/) |
| OWASP Cheat Sheet Series | 70+ practical implementation guides | [cheatsheetseries.owasp.org](https://cheatsheetseries.owasp.org/) |
| OWASP WebGoat | Hands-on deliberately vulnerable app | [owasp.org/www-project-webgoat](https://owasp.org/www-project-webgoat/) |
| OWASP Juice Shop | Modern vulnerable app for DAST practice | [owasp.org/www-project-juice-shop](https://owasp.org/www-project-juice-shop/) |
| OWASP SAMM | Security maturity model self-assessment | [owaspsamm.org](https://owaspsamm.org/) |
| OWASP DevSecOps Guideline | Practical DevSecOps implementation guide | [owasp.org/www-project-devsecops-guideline](https://owasp.org/www-project-devsecops-guideline/) |

### 7.3 Industry Learning Platforms

| Resource | Focus | Link |
|---|---|---|
| SANS Institute | Security training and GIAC certifications | [sans.org](https://www.sans.org/) |
| Secure Code Warrior | Developer-focused security training | [securecodewarrior.com](https://www.securecodewarrior.com/) |
| Hack The Box | Hands-on offensive security labs | [hackthebox.com](https://www.hackthebox.com/) |
| TryHackMe | Beginner-friendly security learning | [tryhackme.com](https://tryhackme.com/) |
| PentesterLab | Web application security exercises | [pentesterlab.com](https://pentesterlab.com/) |
| Linux Foundation — Supply Chain Security | SLSA and supply chain security course | [training.linuxfoundation.org](https://training.linuxfoundation.org/training/securing-the-software-supply-chain/) |

### 7.4 Certifications

| Certification | Focus | Level | Link |
|---|---|---|---|
| (ISC)² CSSLP | Certified Secure Software Lifecycle Professional | Advanced | [isc2.org/CSSLP](https://www.isc2.org/Certifications/CSSLP) |
| CSA CCSP | Certified Cloud Security Professional | Advanced | [cloudsecurityalliance.org/ccsp](https://cloudsecurityalliance.org/education/ccsp/) |
| GIAC GWEB | Web Application Penetration Tester | Intermediate | [giac.org/certifications/gweb](https://www.giac.org/certifications/web-application-penetration-tester-gweb/) |
| GIAC GSSP | Secure Software Programmer (.NET / Java) | Intermediate | [giac.org](https://www.giac.org/) |
| CompTIA Security+ | Foundational security certification | Foundation | [comptia.org/security-plus](https://www.comptia.org/certifications/security) |
| OSCP | Offensive Security Certified Professional | Advanced | [offensive-security.com](https://www.offensive-security.com/pwk-oscp/) |

### 7.5 Standards and Reference Databases

| Resource | Type | Link |
|---|---|---|
| NIST Cybersecurity Framework | Strategic guidance | [nist.gov/cyberframework](https://www.nist.gov/cyberframework) |
| NIST SSDF — SP 800-218 | Secure SDLC framework | [csrc.nist.gov/Projects/ssdf](https://csrc.nist.gov/Projects/ssdf) |
| CVE Database — MITRE | Vulnerability identifiers | [cve.mitre.org](https://cve.mitre.org/) |
| NVD — National Vulnerability Database | CVE detail and CVSS scores | [nvd.nist.gov](https://nvd.nist.gov/) |
| OSV — Open Source Vulnerability Database | OSS-focused CVEs | [osv.dev](https://osv.dev/) |
| GitHub Advisory Database | Package-level security advisories | [github.com/advisories](https://github.com/advisories) |
| CycloneDX SBOM Standard | SBOM specification | [cyclonedx.org](https://cyclonedx.org/) |
| SPDX SBOM Standard | SBOM specification | [spdx.dev](https://spdx.dev/) |

---

## 8. Mind Map of the Learning Path

```
                         PRODUCT SECURITY
                         LEARNING PATH
                              │
          ┌───────────────────┼───────────────────┐
          │                   │                   │
    SDLC PHASES          SCAN TYPES          STANDARDS
          │                   │                   │
    ┌─────┴─────┐       ┌─────┴─────┐       ┌─────┴─────┐
    │           │       │           │       │           │
 Planning   Design    SCA        SAST   App sec    Supply
    │           │       │           │    (OWASP)   chain
 Threat     Arch     Xray,      JAS,   Top 10,    (SLSA)
 modeling   review   Curation   IDE    ASVS           │
    │           │     Plugin    Plugin     │       CycloneDX
 Require-   Deploy-     │           │   Container    SPDX
  ments      ment    Depend-    Code   (CIS K8s)      │
    │         gate    ency    analysis      │       OpenSSF
 ASVS L1   Signing  manifest   taint    Cloud       Score-
 controls  SBOM     scan       flow     (CSA CCM)    card
    │           │       │           │
 Testing   Maintain  Secret     Runtime
    │           │    detection  security
  DAST     Xray CVE     │           │
  ZAP      re-scan  Gitleaks   Falco
  Burp     Falco    TruffleHog Aqua
           runtime  GitGuardian Sysdig
                │
          JFROG PLATFORM
                │
    ┌───────────┼───────────┐
    │           │           │
  Xray      Curation      JAS
  (SCA)    (preventive)  (SAST +
            block)       secrets +
                          IaC)
                │
         LEARNING PATH
                │
    ┌───────────┼───────────┐
    │           │           │
 JFrog       OWASP     Certifications
 Academy   WebGoat,   CSSLP, CCSP
           Juice Shop  GIAC GWEB
```

### Recommended Learning Sequence

```
Week 1–2   │ SDLC basics + threat modeling fundamentals
           │ Read: NIST SSDF, OWASP Integration Guide
           │ Practice: STRIDE threat model on a sample architecture
           │
Week 3–4   │ OWASP Top 10 deep dive
           │ Read: OWASP Top 10 2021, Cheat Sheet Series
           │ Practice: OWASP WebGoat or Juice Shop
           │
Week 5–6   │ SCA and dependency security
           │ Read: JFrog Xray docs, OWASP Dependency-Check docs
           │ Hands-on: Set up Xray, configure a watch and policy
           │ Configure: Curation for your primary package registry
           │
Week 7–8   │ SAST and secret detection
           │ Read: JFrog JAS docs, Semgrep docs
           │ Hands-on: Install JFrog IDE Plugin, run first SAST scan
           │ Configure: Pre-commit hooks with Gitleaks
           │
Week 9–10  │ Deployment security + SBOM
           │ Read: SLSA framework, CycloneDX spec
           │ Hands-on: Set up Xray policy gate in CI/CD pipeline
           │ Generate: First SBOM from Artifactory build
           │
Week 11–12 │ Runtime security + maintenance
           │ Read: Falco docs, CIS Kubernetes Benchmark
           │ Hands-on: Deploy Falco in a test cluster
           │ Configure: Xray continuous monitoring alerts
           │
Ongoing    │ Monitor: NVD, OSV, GitHub Advisory for new CVEs
           │ Certify: CSSLP or GIAC GWEB
           │ Contribute: OWASP projects, OpenSSF
```

---

## Quick Reference — Security Tool Selection

| Need | JFrog Tool | Open Source Alternative |
|---|---|---|
| Scan packages for CVEs | Xray | OWASP Dependency-Check, Grype |
| Block bad packages early | Curation | — |
| SAST in IDE | JAS + IDE Plugin | SonarLint, Semgrep |
| Scan PRs automatically | Frogbot | Dependabot, Renovate |
| Detect secrets in code | JAS | Gitleaks, TruffleHog |
| Scan IaC (Terraform, Helm) | JAS | Checkov, tfsec |
| Generate SBOM | Artifactory | Syft, CycloneDX CLI |
| Runtime threat detection | Xray continuous | Falco, Tetragon |
| Policy enforcement in CI | Xray Policies | — |
| Dynamic app testing (DAST) | — | OWASP ZAP, Burp Suite |

---

*Document version: 1.0 — June 2026*  
*References: OWASP 2021, NIST SSDF SP 800-218, SLSA v1.0, CIS Benchmarks 2024
