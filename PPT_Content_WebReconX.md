# WebReconX PPT Content

## Slide 1: Title Slide
**WebReconX: Intelligent Web Security Analysis Tool with AI-Powered Risk Assessment**

- Mini Project Presentation
- Department of Computer Science / Information Technology
- Academic Year: 2025-2026
- Presented by: Soundhareshwaran S.R

---

## Slide 2: Abstract
WebReconX is a web security analysis tool designed to perform automated reconnaissance and vulnerability assessment on websites. The system combines port scanning, WAF detection, technology identification, directory enumeration, security header analysis, XSS testing, and SQL injection testing in one platform. The collected scan results are further analyzed using AI to estimate risk level and generate meaningful security recommendations. The main goal of this project is to provide a simple, unified, and intelligent solution for identifying common web security weaknesses and improving website security posture.

---

## Slide 3: Problem Description
**Existing Problem**

- Many security tools focus on only one type of testing.
- Users must combine different tools manually.
- Reports often show findings but not clear risk priority.
- Small teams and students need a simple and low-cost solution.
- Many websites still suffer from XSS, SQL Injection, weak headers, and exposed endpoints.

**Problem Statement**

There is a need for a single platform that can perform web reconnaissance, detect common vulnerabilities, analyze security configuration, and provide AI-based risk assessment with actionable recommendations.

---

## Slide 4: Objectives
- To design a unified web security analysis platform.
- To detect common issues such as XSS and SQL Injection.
- To identify open ports, WAF presence, technologies, and hidden directories.
- To analyze HTTP security headers and domain information.
- To generate AI-powered risk assessment and security recommendations.
- To provide a user-friendly dashboard and downloadable reports.

---

## Slide 5: Proposed System
**WebReconX Modules**

- URL input and scan option selection
- WHOIS and hostname resolution
- Port scanning module
- WAF detection module
- Technology detection module
- Directory enumeration module
- XSS scanner
- SQL Injection scanner
- Security headers analyzer
- AI analysis and report generation

**Expected Output**

- Security status of the target website
- Detected vulnerabilities and weaknesses
- Risk score and recommendations
- HTML/PDF security report

---

## Slide 6: System Flowchart
```mermaid
flowchart TD
    A[Start] --> B[Enter Target URL]
    B --> C[Select Required Security Tests]
    C --> D[Send Request to Flask Backend]
    D --> E[Resolve Hostname and IP]
    E --> F[Run Selected Scan Modules]
    F --> F1[WHOIS Lookup]
    F --> F2[Port Scanning]
    F --> F3[WAF Detection]
    F --> F4[Technology Detection]
    F --> F5[Directory Enumeration]
    F --> F6[XSS Testing]
    F --> F7[SQL Injection Testing]
    F --> F8[Security Headers Analysis]
    F1 --> G[Collect All Results]
    F2 --> G
    F3 --> G
    F4 --> G
    F5 --> G
    F6 --> G
    F7 --> G
    F8 --> G
    G --> H[AI Risk Assessment]
    H --> I[Display Dashboard]
    I --> J[Generate HTML/PDF Report]
    J --> K[End]
```

---

## Slide 7: System Architecture Diagram
```mermaid
flowchart LR
    U[User] --> F[React Frontend]
    F --> A[Flask API Server]
    A --> M1[WHOIS Module]
    A --> M2[Port Scanner]
    A --> M3[WAF Detector]
    A --> M4[Tech Detector]
    A --> M5[Directory Scanner]
    A --> M6[XSS Scanner]
    A --> M7[SQLi Scanner]
    A --> M8[Security Headers Scanner]
    A --> M9[AI Analyzer]
    M1 --> R[Combined Results]
    M2 --> R
    M3 --> R
    M4 --> R
    M5 --> R
    M6 --> R
    M7 --> R
    M8 --> R
    M9 --> R
    R --> O[Dashboard and Reports]
```

---

## Slide 8: Prototype Development
**Development Tools and Technologies**

- Frontend: React + Vite + Tailwind CSS
- Backend: Python + Flask
- Supporting Libraries: Requests, BeautifulSoup, wafw00f, python-whois, xhtml2pdf
- AI Support: Google Gemini API

**Prototype Features Developed**

- Search section for entering website URL
- Scan options modal for selecting tests
- Real-time loading and progress display
- Dashboard for website overview and findings
- Separate sections for headers, directory scan, XSS, SQLi, and WHOIS
- Report download in HTML and PDF format

**Prototype Outcome**

- A working full-stack security analysis prototype was developed.
- The system provides both technical findings and simple security guidance.

---

## Slide 9: Advantages of the Project
- Combines multiple security checks in one tool.
- Reduces manual effort in basic web security assessment.
- Provides simple risk understanding using AI analysis.
- User-friendly interface for students and beginners.
- Useful for educational, research, and controlled testing environments.

---

## Slide 10: Conclusion
WebReconX demonstrates how web reconnaissance, vulnerability scanning, and AI-based analysis can be integrated into a single platform. The prototype improves the efficiency of basic security assessment by combining detection, visualization, and reporting. It can help learners and security practitioners understand website risks more clearly and take appropriate remediation steps.

---

## Slide 11: Reference
1. OWASP Foundation. OWASP Top 10 Web Application Security Risks.
2. Flask Documentation. https://flask.palletsprojects.com/
3. React Documentation. https://react.dev/
4. Vite Documentation. https://vitejs.dev/
5. Google AI Documentation for Gemini API. https://ai.google.dev/
6. wafw00f Documentation. https://github.com/EnableSecurity/wafw00f
7. xhtml2pdf Documentation. https://xhtml2pdf.readthedocs.io/

---

## Optional Viva Lines
- Why AI is used: To summarize scan findings, estimate risk, and provide recommendations.
- Why this project is useful: It combines multiple security checks in one easy interface.
- Future scope: Add CSRF, SSRF, authentication testing, and better severity scoring.