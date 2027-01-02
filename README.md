# FirewallZero_SCAMORYX
Unified Threat Detection Across Phishing, QR Codes, and Log Anomalies.
# SCAMORYX – Intelligent Cyber Threat Detection System

## 1. Project Overview

SCAMORYX is an intelligent cybersecurity solution designed to identify, analyze, and report potential online threats. It aims to help users recognize suspicious digital activities and improve their online security.

The system consists of a web-based security dashboard and a browser extension, supported by a shared backend and database architecture.

## 2. Problem Statement

With the increasing use of digital platforms, users are exposed to various cybersecurity threats, including phishing websites, malicious URLs, suspicious emails, fraudulent QR codes, and unusual login activities.

Identifying these threats manually can be difficult and time-consuming. SCAMORYX aims to simplify this process through a centralized threat detection and monitoring system.

## 3. Proposed Solution

SCAMORYX provides a unified platform for analyzing different types of potential cyber threats. It is designed to collect and process security-related information through its dashboard and browser extension and present the findings in an organized manner.

## 4. Key Features

- **URL Analysis:** Analyze submitted website URLs for potential suspicious indicators.
- **Email Analysis:** Examine email-related information to identify potential phishing indicators.
- **QR Code Analysis:** Analyze submitted QR codes for potentially suspicious content.
- **Login Anomaly Detection:** Identify unusual login activity patterns.
- **Threat Monitoring Dashboard:** Display security statistics and analysis results.
- **Threat Reports:** Present analysis findings and recommended actions.
- **Evidence Management:** Organize information associated with detected threats.
- **Threat History:** Maintain records of previous analyses.
- **Duplicate Detection:** Identify repeated threat records.
- **Campaign Analysis:** Organize related threat information.
- **Browser Extension:** Provide a browser-based interface for security-related analysis.

## 5. Technology Stack

The project uses the following technologies:

- **Frontend:** HTML, CSS, JavaScript
- **Backend:** Python and Flask
- **Database:** [Add the database technology used]
- **Browser Extension:** JavaScript and Chrome Extension APIs
- **Development Tools:** Visual Studio Code, Git and GitHub

## 6. System Architecture

SCAMORYX consists of three primary components:

1. **Web Dashboard:** Provides the main interface for users to access security analysis and monitoring features.
2. **Browser Extension:** Provides browser-based access to security-related functionality.
3. **Backend and Database:** Handle processing, communication, and storage of security-related information.

The dashboard and browser extension are designed to communicate with a shared backend and database.

## 7. Project Structure

```text
SCAMORYX/
│
├── frontend/
│   ├── dashboard/
│   │   ├── index.html
│   │   ├── style.css
│   │   └── script.js
│   │
│   └── extension/
│       ├── manifest.json
│       ├── service-worker.js
│       ├── sidepanel.html
│       ├── sidepanel.css
│       └── sidepanel.js
│
├── backend/
│
├── database/
│
├── .gitignore
└── README.md
```

## 8. Implementation Status

Development of the individual project components has been completed, including the frontend dashboard, browser extension, backend, and database components.

**Current Status:** Final integration of the dashboard, browser extension, backend, and database is the remaining project activity.

## 9. Future Scope

- Complete integration of all project components.
- Improve threat identification and classification.
- Enhance real-time threat monitoring.
- Expand threat intelligence capabilities.
- Improve reporting and visualization.
- Conduct comprehensive system testing.

## 10. Conclusion

SCAMORYX aims to provide a unified cybersecurity platform that brings multiple threat analysis capabilities into one system. By combining a web dashboard, browser extension, backend services, and database architecture, the project seeks to make identifying and monitoring potential cyber threats more organized and accessible.
