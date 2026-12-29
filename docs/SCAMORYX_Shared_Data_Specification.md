# SCAMORYX --- Shared Frontend, Backend & Database Data Specification

**Project:** SCAMORYX --- Unified Threat Detection Across Phishing, QR
Codes, and Log Anomalies\
**Purpose:** Give all three team members one agreed data contract so the
frontend, backend, and database use the same field names, types, and
meanings.\
**Status:** Proposed Version 1.0 --- review and agree as a team before
implementation.

------------------------------------------------------------------------

## 1. How to use this document

This document is divided by **product area** and by **team
responsibility**:

-   **Frontend:** what the extension/dashboard collects, sends, and
    displays.
-   **Backend:** what the API receives, analyses, calculates, and
    returns.
-   **Database:** what must be stored and how records relate.

The same field must keep the same spelling and meaning in all three
layers. A frontend field must not be renamed differently in the backend
or database without the team agreeing to update this document.

### Ownership at a glance

  -----------------------------------------------------------------------
  Team member             Main responsibility     Must coordinate with
  ----------------------- ----------------------- -----------------------
  Frontend                Extension and dashboard Backend for
                          screens; forms; API     request/response
                          requests; result        formats
                          display                 

  Backend                 API endpoints;          Frontend for API
                          validation; detection;  contract; DB for
                          risk scoring;           stored/retrieved
                          correlation; report     records
                          generation              

  Database                Tables; keys;           Backend for schema and
                          relationships;          queries; Frontend
                          persistence; queries    indirectly through API
                                                  responses
  -----------------------------------------------------------------------

**Important:** The frontend should not calculate or invent security
verdicts. It displays results returned by the backend. The backend owns
validation, detection and risk scoring. The database stores records; it
does not independently decide whether something is malicious.

------------------------------------------------------------------------

## 2. Common data rules --- all members must follow

### 2.1 Naming

-   Use `snake_case` for JSON keys, Python variables and database column
    names.
-   Use the exact field names in this document.
-   Use plural names for arrays, e.g. `findings`, `recommended_actions`,
    `related_event_ids`.
-   Use IDs to connect records, e.g. `scan_id`, `incident_id`,
    `evidence_id`.
-   Do not use alternate names for the same concept. For example, always
    use `risk_level`, not sometimes `severity` and sometimes `risk`.

### 2.2 Data types and formats

  -----------------------------------------------------------------------
  Data                                Standard
  ----------------------------------- -----------------------------------
  Identifier                          String UUID, unless the team later
                                      agrees on another ID format

  Text                                String

  True/false                          Boolean

  Count                               Integer

  Risk/confidence score               Number from 0 to 100

  Date/time                           ISO 8601 timestamp with timezone,
                                      preferably UTC,
                                      e.g. `2026-12-28T10:30:00Z`

  Missing value                       `null`; do not invent a value

  List                                JSON array

  Structured details                  JSON object
  -----------------------------------------------------------------------

### 2.3 Standard values

Use these exact lowercase values in API requests and responses:

  -----------------------------------------------------------------------
  Field                               Allowed values
  ----------------------------------- -----------------------------------
  `scan_type`                         `url`, `email`, `qr`

  `risk_level`                        `low`, `medium`, `high`,
                                      `critical`, `unknown`

  `final_verdict`                     `safe`, `suspicious`,
                                      `potential_phishing`, `malicious`,
                                      `unknown`

  `login_status`                      `success`, `failed`, `unknown`

  `anomaly_severity`                  `low`, `medium`, `high`, `critical`

  `incident_status`                   `open`, `investigating`,
                                      `resolved`, `closed`

  `report_status`                     `draft`, `generated`, `submitted`

  `evidence_status`                   `available`, `missing`, `archived`

  `duplicate_status`                  `possible_duplicate`,
                                      `confirmed_duplicate`,
                                      `not_duplicate`, `review_required`

  `campaign_status`                   `monitoring`, `under_review`,
                                      `confirmed`, `closed`
  -----------------------------------------------------------------------

For fields such as `anomaly_type`, `correlation_type`, `evidence_type`,
and `detection_source`, use consistent documented values. Do not invent
a new value in only one module.

### 2.4 Security and privacy rules

-   Do not store passwords, session cookies, authentication tokens, or
    other secrets in scan records or logs.
-   Collect only the email content, URLs, QR content, and log fields
    needed for the prototype.
-   Use prepared/simulated authentication logs unless a legitimate
    authorized log source is specifically integrated.
-   Do not automatically open or visit a suspicious URL during analysis.
-   Treat a decoded UPI ID or payee name as extracted information, not
    proof of account ownership.
-   Store uploaded files safely; use a file reference/path in records
    rather than putting large file contents into ordinary database
    columns.
-   Hashes are useful for evidence integrity, but a hash alone does not
    prove that evidence is genuine.

------------------------------------------------------------------------

# PART A --- BROWSER EXTENSION

The extension runs in the browser side panel. Its navigation stays
visible while the selected screen changes inside the panel.

Extension sections: 1. Home 2. URL Scanner 3. QR Scanner 4. Email
Scanner 5. Security Logs 6. Detection History

The extension sends scan inputs to the backend and displays the
backend's response.

## 3. Extension --- Frontend data

### 3.1 Home

**Frontend displays:**

  ------------------------------------------------------------------------
  Field                    Type                    Meaning
  ------------------------ ----------------------- -----------------------
  `total_scans`            integer                 Total scans available
                                                   to the current
                                                   user/session

  `recent_scans`           array of scan summaries Most recent scan
                                                   records

  `recent_alerts`          array of alert          Recent security alerts
                           summaries               

  `url_scanner_status`     string                  URL scanner
                                                   availability

  `email_scanner_status`   string                  Email scanner
                                                   availability

  `qr_scanner_status`      string                  QR scanner availability

  `security_logs_status`   string                  Log analysis
                                                   availability
  ------------------------------------------------------------------------

The backend should provide a home/summary response. The frontend should
not calculate these counts by guessing from incomplete local data.

### 3.2 URL Scanner

**Frontend input fields:**

  -----------------------------------------------------------------------------
  Field            Type                         Required? Meaning
  ---------------- ---------------- --------------------- ---------------------
  `scanned_url`    string                             Yes URL entered or
                                                          selected by the user

  `scan_source`    string                             Yes Where the URL came
                                                          from,
                                                          e.g. `manual_input`
                                                          or `browser_page`
  -----------------------------------------------------------------------------

**Frontend displays from backend response:**

  --------------------------------------------------------------------------------
  Field                          Type                    Meaning
  ------------------------------ ----------------------- -------------------------
  `scan_id`                      string                  Unique scan ID

  `normalized_url`               string                  Normalized URL used for
                                                         analysis

  `domain_name`                  string                  Extracted domain

  `domain_age`                   string or null          Domain age, only if a
                                                         reliable source provides
                                                         it

  `domain_reputation`            string                  Reputation result or
                                                         `unknown`

  `domain_pattern_status`        string                  Result of
                                                         suspicious-domain pattern
                                                         checks

  `brand_impersonation_status`   string                  Possible brand
                                                         impersonation result

  `https_certificate_status`     string                  Certificate result, if
                                                         checked

  `redirect_analysis_status`     string                  Redirect result, if
                                                         safely available

  `url_features`                 object                  Extracted URL
                                                         characteristics

  `risk_score`                   number                  Score from 0 to 100

  `risk_level`                   string                  Standard risk level

  `final_verdict`                string                  Standard verdict

  `findings`                     array                   Explanations/indicators
                                                         found

  `recommended_actions`          array                   Suggested user actions

  `scanned_at`                   timestamp               Scan time
  --------------------------------------------------------------------------------

### 3.3 Email Scanner

**Frontend input fields:**

  --------------------------------------------------------------------------------------
  Field                   Type                         Required? Meaning
  ----------------------- ---------------- --------------------- -----------------------
  `sender_email`          string                     Recommended Sender address, if
                                                                 available

  `sender_display_name`   string or null                      No Display name shown by
                                                                 email client

  `reply_to_email`        string or null                      No Reply-to address, if
                                                                 available

  `email_subject`         string                     Recommended Email subject

  `email_body`            string                             Yes Email body supplied by
                                                                 the user or supported
                                                                 page

  `email_headers`         object or null                      No Headers, only if
                                                                 available and permitted

  `embedded_urls`         array of strings                    No URLs extracted from the
                                                                 email

  `email_attachments`     array of                            No Attachment
                          attachment                             names/types/metadata;
                          metadata                               do not upload or
                                                                 execute files by
                                                                 default
  --------------------------------------------------------------------------------------

**Frontend displays from backend response:**

  ------------------------------------------------------------------------------
  Field                          Type                    Meaning
  ------------------------------ ----------------------- -----------------------
  `scan_id`                      string                  Unique scan ID

  `sender_verification_status`   string                  Sender verification
                                                         result or `unknown`

  `reply_to_mismatch`            boolean or null         Whether sender and
                                                         reply-to differ

  `header_analysis_status`       string                  Header analysis result
                                                         or `unknown`

  `spf_status`                   string                  SPF result or `unknown`

  `dkim_status`                  string                  DKIM result or
                                                         `unknown`

  `dmarc_status`                 string                  DMARC result or
                                                         `unknown`

  `subject_risk_indicators`      array                   Subject-related
                                                         findings

  `body_risk_indicators`         array                   Body-related findings

  `embedded_url_results`         array                   URL analysis results

  `email_findings`               array                   Email-specific findings

  `risk_score`                   number                  Score from 0 to 100

  `risk_level`                   string                  Standard risk level

  `final_verdict`                string                  Standard verdict

  `recommended_actions`          array                   Suggested user actions

  `scanned_at`                   timestamp               Scan time
  ------------------------------------------------------------------------------

**Note:** SPF, DKIM and DMARC results must be `unknown` if the required
headers or trusted verification are unavailable. Do not claim these
checks passed without evidence.

### 3.4 QR Scanner and UPI analysis

**Frontend input fields:**

  ------------------------------------------------------------------------
  Field            Type                         Required? Meaning
  ---------------- ---------------- --------------------- ----------------
  `qr_image`       file upload        Yes, for image scan QR image
                                                          selected by user

  `qr_source`      string                             Yes `upload` or
                                                          supported
                                                          `browser_page`
                                                          source
  ------------------------------------------------------------------------

**Frontend displays from backend response:**

  -----------------------------------------------------------------------------
  Field                         Type                    Meaning
  ----------------------------- ----------------------- -----------------------
  `qr_scan_id`                  string                  Unique QR scan ID

  `qr_decoded_content`          string or null          Decoded QR payload

  `qr_type`                     string                  `url`, `upi_payment`,
                                                        `text`, or `unknown`

  `upi_id`                      string or null          Extracted UPI ID

  `payee_name`                  string or null          Payee name encoded in
                                                        payload, if present

  `payment_amount`              number or null          Amount encoded in
                                                        payload, if present

  `currency`                    string or null          Currency, if present

  `payment_note`                string or null          Payment note, if
                                                        present

  `upi_format_status`           string                  Format validation
                                                        result

  `payee_verification_status`   string                  `verified`,
                                                        `unverified`, or
                                                        `unknown`, based on
                                                        actual verification

  `fraud_indicators`            array                   Suspicious payment
                                                        indicators

  `qr_findings`                 array                   QR-specific findings

  `risk_score`                  number                  Score from 0 to 100

  `risk_level`                  string                  Standard risk level

  `final_verdict`               string                  Standard verdict

  `recommended_actions`         array                   Suggested user actions

  `scanned_at`                  timestamp               Scan time
  -----------------------------------------------------------------------------

**Important:** Decoding a QR code does not prove the recipient owns the
displayed UPI ID or payee name. Use `unverified` or `unknown` unless a
trusted verification source is connected.

### 3.5 Security Logs

**Frontend input fields:**

  ---------------------------------------------------------------------------
  Field               Type                         Required? Meaning
  ------------------- ---------------- --------------------- ----------------
  `user_id`           string              Yes for each event Pseudonymous
                                                             user/account
                                                             identifier

  `ip_address`        string                    If available Login IP

  `login_timestamp`   timestamp                          Yes Login event time

  `login_status`      string                             Yes `success`,
                                                             `failed`, or
                                                             `unknown`

  `device_info`       string or null                      No Device/browser
                                                             details

  `location`          string or null                      No Approximate
                                                             location if
                                                             supplied by the
                                                             log source

  `auth_event_id`     string                             Yes Unique
                                                             authentication
                                                             event ID
  ---------------------------------------------------------------------------

**Frontend displays from backend response:**

  Field                   Type        Meaning
  ----------------------- ----------- ----------------------------------------
  `anomaly_id`            string      Unique anomaly ID
  `anomaly_type`          string      Type of anomaly
  `anomaly_score`         number      Score from 0 to 100
  `anomaly_severity`      string      Standard severity
  `anomaly_findings`      array       Explanation of detected irregularities
  `anomaly_detected_at`   timestamp   Detection time
  `related_event_ids`     array       Related authentication event IDs
  `recommended_actions`   array       Suggested actions

### 3.6 Detection History

**Frontend displays:**

  Field                Type             Meaning
  -------------------- ---------------- -------------------------------------
  `detection_id`       string           Unique detection record
  `scan_id`            string           Related scan
  `detection_type`     string           `url`, `email`, `qr`, or `auth_log`
  `detection_source`   string           Origin of detection
  `risk_score`         number           Score from 0 to 100
  `risk_level`         string           Standard risk level
  `final_verdict`      string           Standard verdict
  `detection_status`   string           Processing/review status
  `detected_at`        timestamp        Detection time
  `incident_id`        string or null   Related incident, if one exists

------------------------------------------------------------------------

# PART B --- WEB DASHBOARD

The dashboard is a separate full-page web application. It provides
investigation and management features beyond quick scanning in the
extension.

Dashboard sections: 1. Overview 2. Threat Detection 3. Log Anomalies 4.
Cross-Channel Incident Correlation 5. Incident Reports 6. Evidence
Management 7. Detection History 8. Duplicate Threat Detection 9.
Campaign Detection

## 4. Dashboard --- Frontend data

### 4.1 Security Overview

  Field                       Type      Meaning
  --------------------------- --------- ------------------------------
  `total_scans`               integer   Total scans
  `total_incidents`           integer   Total incidents
  `high_risk_incidents`       integer   High/critical incident count
  `medium_risk_incidents`     integer   Medium incident count
  `low_risk_incidents`        integer   Low incident count
  `total_anomalies`           integer   Detected log anomalies
  `total_duplicate_threats`   integer   Duplicate threats identified
  `total_campaigns`           integer   Campaign records
  `recent_incidents`          array     Recent incident summaries
  `recent_detections`         array     Recent detection summaries

### 4.2 Log Anomalies

  Field                   Type             Meaning
  ----------------------- ---------------- ----------------------------
  `anomaly_id`            string           Unique anomaly ID
  `user_id`               string           Pseudonymous account ID
  `ip_address`            string or null   IP address
  `login_timestamp`       timestamp        Login event time
  `login_status`          string           Login result
  `anomaly_type`          string           Anomaly category
  `anomaly_score`         number           Score from 0 to 100
  `anomaly_severity`      string           Standard severity
  `anomaly_description`   string           Human-readable explanation
  `related_event_ids`     array            Related login events
  `anomaly_status`        string           Review status

### 4.3 Cross-Channel Incident Correlation

  --------------------------------------------------------------------------
  Field                      Type                    Meaning
  -------------------------- ----------------------- -----------------------
  `correlation_id`           string                  Unique correlation
                                                     record

  `incident_id`              string                  Incident containing the
                                                     correlated events

  `related_event_ids`        array                   Related event IDs

  `related_scan_ids`         array                   Related scan IDs

  `related_anomaly_ids`      array                   Related anomaly IDs

  `correlation_type`         string                  Type of relationship

  `correlation_confidence`   number                  Confidence from 0 to
                                                     100

  `correlation_reason`       string                  Explanation of why
                                                     events were linked

  `correlated_at`            timestamp               Correlation time
  --------------------------------------------------------------------------

Only correlate events when there is supporting evidence such as shared
indicators, identifiers, or a meaningful time relationship. A
correlation score is not proof that two events have the same attacker.

### 4.4 Incident Reports

  ------------------------------------------------------------------------
  Field                    Type                    Meaning
  ------------------------ ----------------------- -----------------------
  `report_id`              string                  Unique report ID

  `incident_id`            string                  Related incident

  `report_title`           string                  Report title

  `report_type`            string                  Report format/category

  `executive_summary`      string                  Short incident summary

  `incident_description`   string                  Detailed description

  `affected_entities`      array                   Affected accounts,
                                                   URLs, domains, etc.

  `risk_score`             number                  Score from 0 to 100

  `risk_level`             string                  Standard risk level

  `findings`               array                   Findings included in
                                                   report

  `evidence_ids`           array                   Supporting evidence IDs

  `recommended_actions`    array                   Suggested response
                                                   actions

  `generated_at`           timestamp               Report creation time

  `generated_by`           string                  User/system that
                                                   generated it

  `report_status`          string                  Standard report status

  `report_file_url`        string or null          Download/view link, if
                                                   generated
  ------------------------------------------------------------------------

### 4.5 Evidence Management

  ------------------------------------------------------------------------
  Field                    Type                    Meaning
  ------------------------ ----------------------- -----------------------
  `evidence_id`            string                  Unique evidence ID

  `incident_id`            string                  Related incident

  `evidence_type`          string                  URL, email, QR, log,
                                                   screenshot, file, etc.

  `evidence_name`          string                  Display name

  `evidence_description`   string                  Description

  `evidence_source`        string                  Where evidence came
                                                   from

  `evidence_file_url`      string or null          Stored file reference

  `evidence_hash`          string or null          Integrity hash, if
                                                   calculated

  `collected_at`           timestamp               Collection time

  `collected_by`           string                  User/system that
                                                   collected it

  `evidence_status`        string                  Standard evidence
                                                   status
  ------------------------------------------------------------------------

### 4.6 Detection History

Use the same detection record structure as the extension's Detection
History section. The dashboard may show more fields, filters, and
pagination, but it must not create a second naming convention.

### 4.7 Duplicate Threat Detection

  -----------------------------------------------------------------------
  Field                   Type                    Meaning
  ----------------------- ----------------------- -----------------------
  `duplicate_id`          string                  Unique duplicate-match
                                                  record

  `threat_fingerprint`    string                  Stable fingerprint
                                                  derived from selected
                                                  indicators

  `original_threat_id`    string                  Original threat record

  `duplicate_threat_id`   string                  Matching threat record

  `similarity_score`      number                  Similarity from 0 to
                                                  100

  `matching_indicators`   array                   Indicators that matched

  `first_detected_at`     timestamp               First observed time

  `last_detected_at`      timestamp               Most recent observed
                                                  time

  `duplicate_status`      string                  Standard duplicate
                                                  status
  -----------------------------------------------------------------------

A high similarity score should be treated as a candidate match for
review, not automatic proof of a duplicate.

### 4.8 Campaign Detection

  ------------------------------------------------------------------------
  Field                    Type                    Meaning
  ------------------------ ----------------------- -----------------------
  `campaign_id`            string                  Unique campaign ID

  `campaign_name`          string                  Human-readable campaign
                                                   name

  `campaign_fingerprint`   string                  Fingerprint for
                                                   campaign indicators

  `related_threat_ids`     array                   Related threat IDs

  `related_incident_ids`   array                   Related incident IDs

  `common_indicators`      array                   Shared indicators

  `campaign_confidence`    number                  Confidence from 0 to
                                                   100

  `first_detected_at`      timestamp               First observed time

  `last_detected_at`       timestamp               Most recent observed
                                                   time

  `campaign_status`        string                  Standard campaign
                                                   status
  ------------------------------------------------------------------------

------------------------------------------------------------------------

# PART C --- BACKEND TEAM'S IMPLEMENTATION LIST

The backend team owns the API, validation, detection logic, risk
scoring, correlation and report generation.

## 5. Backend --- Extension APIs

Suggested API prefix: `/api`

  --------------------------------------------------------------------------------
  Method            Endpoint                   Receives          Returns
  ----------------- -------------------------- ----------------- -----------------
  POST              `/api/scans/url`           `scanned_url`,    URL scan result
                                               `scan_source`     

  POST              `/api/scans/email`         Email input       Email scan result
                                               fields            

  POST              `/api/scans/qr`            `qr_image`,       QR/UPI scan
                                               `qr_source`       result

  POST              `/api/auth-logs/analyze`   Authentication    Anomaly results
                                               log events        

  GET               `/api/scans/{scan_id}`     Scan ID           Stored scan
                                                                 result

  GET               `/api/detections`          Optional filters  Detection history

  GET               `/api/extension/summary`   No body;          Home summary
                                               authenticated     
                                               context if        
                                               applicable        
  --------------------------------------------------------------------------------

### Backend processing checklist

-   [ ] Validate request fields and file types.
-   [ ] Normalize URLs and extract domains.
-   [ ] Extract URL features and check available reputation sources.
-   [ ] Decode QR images and parse supported UPI payloads.
-   [ ] Analyse email sender/body/headers only to the extent data is
    available.
-   [ ] Extract embedded URLs and reuse the URL analysis module.
-   [ ] Parse supplied authentication log events.
-   [ ] Detect suspicious patterns using documented rules/models.
-   [ ] Calculate `risk_score`, `risk_level`, and `final_verdict`.
-   [ ] Return clear `findings` and `recommended_actions`.
-   [ ] Save scan and detection records.
-   [ ] Return the same field names defined in Parts A and B.

## 6. Backend --- Dashboard APIs

  --------------------------------------------------------------------------------
  Method                  Endpoint                         Purpose
  ----------------------- -------------------------------- -----------------------
  GET                     `/api/dashboard/overview`        Overview counts and
                                                           recent activity

  GET                     `/api/anomalies`                 List/filter log
                                                           anomalies

  GET                     `/api/incidents`                 List/filter incidents

  GET                     `/api/incidents/{incident_id}`   Incident details and
                                                           timeline

  POST                    `/api/incidents/correlate`       Run correlation on
                                                           eligible events

  GET                     `/api/correlations`              List correlation
                                                           records

  POST                    `/api/reports`                   Generate incident
                                                           report

  GET                     `/api/reports/{report_id}`       Retrieve report
                                                           metadata/content

  GET                     `/api/evidence`                  List evidence

  POST                    `/api/evidence`                  Register/upload
                                                           evidence

  GET                     `/api/detections`                Detection history

  GET                     `/api/duplicates`                Duplicate threat
                                                           candidates

  POST                    `/api/duplicates/analyze`        Run duplicate matching

  GET                     `/api/campaigns`                 Campaign list/details

  POST                    `/api/campaigns/analyze`         Run campaign grouping
  --------------------------------------------------------------------------------

These are proposed routes. The backend teammate should confirm the final
endpoint names and request/response schemas with the frontend teammate
before implementation.

### Backend processing checklist

-   [ ] Build incident records from relevant detections.
-   [ ] Correlate URL, email, QR and authentication events only when
    evidence supports a relationship.
-   [ ] Save the correlation reason and confidence.
-   [ ] Create incident timelines from timestamped events.
-   [ ] Generate reports from incident data and evidence references.
-   [ ] Register evidence metadata and file references.
-   [ ] Detect possible duplicate threats using fingerprints and
    similarity.
-   [ ] Group potential campaigns using common indicators and explain
    why they were grouped.
-   [ ] Provide dashboard summary counts and filters.
-   [ ] Support pagination for longer histories.
-   [ ] Handle errors consistently and never return fabricated analysis
    results.

------------------------------------------------------------------------

# PART D --- DATABASE TEAM'S IMPLEMENTATION LIST

The database team owns tables, keys, relationships, indexes and
persistence. The backend should be the layer that reads/writes the
database and exposes data to the frontend.

## 7. Database --- Extension tables

  -----------------------------------------------------------------------
  Table                               Main fields to store
  ----------------------------------- -----------------------------------
  `scans`                             `scan_id`, `scan_type`,
                                      `scan_source`, `risk_score`,
                                      `risk_level`, `final_verdict`,
                                      `scanned_at`

  `url_scan_details`                  `scan_id`, `scanned_url`,
                                      `normalized_url`, `domain_name`,
                                      `domain_age`, `domain_reputation`,
                                      `url_features`

  `email_scan_details`                `scan_id`, `sender_email`,
                                      `sender_display_name`,
                                      `reply_to_email`, `email_subject`,
                                      `email_body`, `email_headers`

  `qr_scan_details`                   `qr_scan_id`, `scan_id`,
                                      `qr_decoded_content`, `qr_type`,
                                      `upi_id`, `payee_name`,
                                      `payment_amount`, `currency`,
                                      `payment_note`

  `auth_events`                       `auth_event_id`, `user_id`,
                                      `ip_address`, `login_timestamp`,
                                      `login_status`, `device_info`,
                                      `location`

  `anomalies`                         `anomaly_id`, `anomaly_type`,
                                      `anomaly_score`,
                                      `anomaly_severity`,
                                      `anomaly_findings`,
                                      `anomaly_detected_at`

  `detections`                        `detection_id`, `scan_id`,
                                      `detection_type`,
                                      `detection_source`, `risk_score`,
                                      `risk_level`, `final_verdict`,
                                      `detected_at`, `incident_id`
  -----------------------------------------------------------------------

The team may use a normalized relational design rather than storing
every field in one table. JSON columns can be used for genuinely
variable structures such as `url_features`, `findings`, and metadata,
depending on the selected database.

## 8. Database --- Dashboard tables

  -----------------------------------------------------------------------
  Table                               Main fields to store
  ----------------------------------- -----------------------------------
  `incidents`                         `incident_id`, `incident_type`,
                                      `risk_score`, `risk_level`,
                                      `incident_status`, `created_at`,
                                      `updated_at`

  `incident_events`                   `incident_id`, `event_id`,
                                      `event_type`, `event_timestamp`

  `correlations`                      `correlation_id`, `incident_id`,
                                      `correlation_type`,
                                      `correlation_confidence`,
                                      `correlation_reason`,
                                      `correlated_at`

  `reports`                           `report_id`, `incident_id`,
                                      `report_title`, `report_type`,
                                      `executive_summary`, `findings`,
                                      `evidence_ids`, `generated_at`,
                                      `generated_by`, `report_status`,
                                      `report_file_url`

  `evidence`                          `evidence_id`, `incident_id`,
                                      `evidence_type`, `evidence_name`,
                                      `evidence_description`,
                                      `evidence_source`,
                                      `evidence_file_url`,
                                      `evidence_hash`, `collected_at`,
                                      `collected_by`, `evidence_status`

  `duplicate_matches`                 `duplicate_id`,
                                      `threat_fingerprint`,
                                      `original_threat_id`,
                                      `duplicate_threat_id`,
                                      `similarity_score`,
                                      `matching_indicators`,
                                      `first_detected_at`,
                                      `last_detected_at`,
                                      `duplicate_status`

  `campaigns`                         `campaign_id`, `campaign_name`,
                                      `campaign_fingerprint`,
                                      `common_indicators`,
                                      `campaign_confidence`,
                                      `first_detected_at`,
                                      `last_detected_at`,
                                      `campaign_status`

  `campaign_threats`                  `campaign_id`, `threat_id`

  `campaign_incidents`                `campaign_id`, `incident_id`
  -----------------------------------------------------------------------

### Database relationship notes

-   One scan can produce one or more detection records.
-   A detection may be associated with an incident; `incident_id` can be
    null until correlation/incident creation.
-   One incident can contain many events.
-   One incident can have multiple evidence records and reports.
-   One campaign can contain multiple threat records and incidents.
-   Duplicate matches should reference existing threat/detection
    records, not create duplicate copies of the full scan.
-   Use primary keys, foreign keys and indexes for IDs and frequently
    filtered timestamps/status fields.
-   Decide whether `user_id` is needed for a single-user demo or
    multi-user application; do not add authentication complexity unless
    required by the project scope.

------------------------------------------------------------------------

# PART E --- SHARED API CONTRACT EXAMPLES

These examples show how the frontend and backend should communicate.
They are illustrative JSON structures; the team should use these as the
starting point for API documentation.

## 9. URL scan request

``` json
{
  "scanned_url": "https://example.com/login",
  "scan_source": "manual_input"
}
```

## 10. URL scan response

``` json
{
  "scan_id": "scan-uuid",
  "scan_type": "url",
  "scanned_url": "https://example.com/login",
  "normalized_url": "https://example.com/login",
  "domain_name": "example.com",
  "url_features": {},
  "risk_score": 35,
  "risk_level": "medium",
  "final_verdict": "suspicious",
  "findings": [
    "Illustrative finding returned by the analysis engine"
  ],
  "recommended_actions": [
    "Do not enter credentials until the site is verified"
  ],
  "scanned_at": "2026-12-28T10:30:00Z"
}
```

## 11. Email scan request

``` json
{
  "sender_email": "sender@example.com",
  "sender_display_name": "Example Support",
  "reply_to_email": null,
  "email_subject": "Account verification required",
  "email_body": "User-provided email content",
  "email_headers": null,
  "embedded_urls": [
    "https://example.com/verify"
  ],
  "email_attachments": []
}
```

## 12. QR scan request

For a file upload, use `multipart/form-data` with: - `qr_image`: image
file - `qr_source`: `upload`

Do not send a local file path as though it were the image itself.

## 13. Authentication log request

``` json
{
  "events": [
    {
      "auth_event_id": "auth-event-001",
      "user_id": "user-001",
      "ip_address": "203.0.113.10",
      "login_timestamp": "2026-12-28T10:30:00Z",
      "login_status": "failed",
      "device_info": "Browser/device metadata",
      "location": null
    }
  ]
}
```

The IP address above is an example documentation address, not a real
threat indicator.

------------------------------------------------------------------------

# PART F --- TEAM AGREEMENT AND BUILD ORDER

## 14. Before coding

All three members should agree on:

-   [ ] Exact field names and meanings in this document.
-   [ ] Required vs optional fields for each request.
-   [ ] Standard values for verdicts, risk levels and statuses.
-   [ ] API endpoint names and request/response examples.
-   [ ] Which database is being used.
-   [ ] How uploaded QR images and evidence files are stored.
-   [ ] Which features are in the first working prototype and which are
    stretch goals.

If a field needs to change, update this document and notify all three
members before changing code.

## 15. Suggested build order

  -----------------------------------------------------------------------------
  Order             Frontend             Backend              Database
  ----------------- -------------------- -------------------- -----------------
  1                 Build extension      Set up API project   Create initial
                    shell/sidebar and    and shared schemas   database and
                    dashboard layout                          tables

  2                 Build                Implement request    Add scan/detail
                    URL/email/QR/log     validation and scan  tables
                    input screens        endpoints            

  3                 Connect screens to   Implement basic      Add detection and
                    APIs                 detection and risk   anomaly tables
                                         response             

  4                 Display scan         Save and retrieve    Add
                    results/history      scans                incident/event
                                                              relationships

  5                 Build dashboard      Implement            Add reports,
                    overview and         correlation and      evidence,
                    investigation pages  reports              correlation
                                                              tables

  6                 Add                  Implement            Add duplicate and
                    duplicate/campaign   duplicate/campaign   campaign tables
                    views                analysis             

  7                 Integration testing  API testing and      Relationship,
                    and UI fixes         error handling       query and
                                                              data-integrity
                                                              testing
  -----------------------------------------------------------------------------

**Scope advice:** First make URL, email and QR scans return consistent
results and save them. Then implement log anomalies and incidents. Add
correlation, evidence, reports, duplicate matching and campaign grouping
after the basic end-to-end flow works.

------------------------------------------------------------------------

## 16. Final rule

**One field name = one meaning = one shared contract.**

Example: if the frontend sends `scanned_url`, the backend must accept
`scanned_url`, and the database must store the corresponding value under
the agreed schema. Do not independently rename it to `url_input` or
`website_link`.

This document is the team's shared starting point. Any agreed changes
should be made here first, then implemented by the frontend, backend and
database members together.
