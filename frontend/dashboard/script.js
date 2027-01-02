
// ==========================================
// SCAMORYX DASHBOARD
// Frontend functionality only
// Backend integration will be added later.
// ==========================================


// 1. DISPLAY CURRENT DATE

const dateElement = document.getElementById("dashboard-date");

if (dateElement) {
    const today = new Date();

    dateElement.textContent = today.toLocaleDateString("en-IN", {
        day: "numeric",
        month: "long",
        year: "numeric"
    });
}


// 2. SIDEBAR NAVIGATION

const navigationLinks = document.querySelectorAll(".nav-link");

const dashboardPages = {
    "overview": document.getElementById("dashboard-content"),
    "threat-detection": document.getElementById("threat-detection-page"),
    "log-anomalies": document.getElementById("log-anomalies-page"),
    "correlation": document.getElementById("correlation-page"),
    "reports": document.getElementById("reports-page"),
    "evidence": document.getElementById("evidence-page"),
    "history": document.getElementById("history-page"),
    "duplicates": document.getElementById("duplicates-page"),
    "campaigns": document.getElementById("campaigns-page")
};


// Show selected page

function showPage(sectionName) {

    const selectedPage = dashboardPages[sectionName];

    if (!selectedPage) {
        console.warn("Page not found:", sectionName);
        return;
    }

    Object.values(dashboardPages).forEach(page => {

        if (page) {
            page.hidden = true;
        }

    });

    selectedPage.hidden = false;

    // Update active sidebar link

    navigationLinks.forEach(link => {

        link.classList.remove("active");

        if (link.dataset.section === sectionName) {
            link.classList.add("active");
        }

    });

}


// Sidebar click functionality

navigationLinks.forEach(link => {

    link.addEventListener("click", function(event) {

        event.preventDefault();

        const selectedSection = this.dataset.section;

        showPage(selectedSection);

    });

});


// 3. INITIAL DASHBOARD DATA

const dashboardData = {
    total_scans: 0,
    total_incidents: 0,
    high_risk_incidents: 0,
    total_anomalies: 0,
    total_duplicates: 0,
    total_campaigns: 0
};


// 4. UPDATE DASHBOARD STATISTICS

function updateDashboard(data) {

    const statistics = {
        "total-scans": data.total_scans,
        "total-incidents": data.total_incidents,
        "high-risk": data.high_risk_incidents,
        "total-anomalies": data.total_anomalies,
        "total-duplicates": data.total_duplicates,
        "total-campaigns": data.total_campaigns
    };

    Object.entries(statistics).forEach(([id, value]) => {

        const element = document.getElementById(id);

        if (element) {
            element.textContent = value ?? 0;
        }

    });

}


// Load placeholder statistics

updateDashboard(dashboardData);


// 5. THREAT DETECTION FORMS


// 5. THREAT DETECTION FORM VALIDATION

const urlScanForm = document.getElementById("url-scan-form");
const emailScanForm = document.getElementById("email-scan-form");
const qrScanForm = document.getElementById("qr-scan-form");

const scanStatus = document.getElementById("scan-status");


// Display validation messages

function showScanMessage(message, isError = false) {

    if (!scanStatus) return;

    scanStatus.textContent = message;

    scanStatus.style.color = isError
        ? "#ff8585"
        : "#c9a8ff";

}


// URL VALIDATION

if (urlScanForm) {

    urlScanForm.addEventListener("submit", function(event) {

        event.preventDefault();

        const urlInput =
            document.getElementById("url-input");

        const urlValue = urlInput?.value.trim();

        if (!urlValue) {

            showScanMessage("Please enter a URL.", true);
            return;

        }

        try {

            const parsedURL = new URL(urlValue);

            if (
                parsedURL.protocol !== "http:" &&
                parsedURL.protocol !== "https:"
            ) {
                throw new Error("Invalid protocol");
            }

        } catch {

            showScanMessage(
                "Please enter a valid HTTP or HTTPS URL.",
                true
            );

            return;

        }

        showScanMessage(
            "URL input validated. Actual scanning requires backend integration."
        );

    });

}


// EMAIL VALIDATION

if (emailScanForm) {

    emailScanForm.addEventListener("submit", function(event) {

        event.preventDefault();

        const senderEmail =
            document.getElementById("sender-email")?.value.trim();

        const emailBody =
            document.getElementById("email-body")?.value.trim();

        const emailPattern =
            /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

        if (!senderEmail) {

            showScanMessage("Please enter the sender email address.", true);
            return;

        }

        if (!emailPattern.test(senderEmail)) {

            showScanMessage("Please enter a valid sender email address.", true);
            return;

        }

        if (!emailBody) {

            showScanMessage("Please enter the email body.", true);
            return;

        }

        showScanMessage(
            "Email input validated. Actual scanning requires backend integration."
        );

    });

}


// QR IMAGE VALIDATION

if (qrScanForm) {

    qrScanForm.addEventListener("submit", function(event) {

        event.preventDefault();

        const qrImage =
            document.getElementById("qr-image");

        const selectedFile = qrImage?.files?.[0];

        if (!selectedFile) {

            showScanMessage("Please select a QR image.", true);
            return;

        }

        if (!selectedFile.type.startsWith("image/")) {

            showScanMessage(
                "Please select a valid image file.",
                true
            );

            return;

        }

        showScanMessage(
            "QR image input validated. Actual QR analysis requires backend integration."
        );

    });

}






// 6. LOG ANOMALY FORM VALIDATION

const logAnalysisForm =
    document.getElementById("log-analysis-form");

if (logAnalysisForm) {

    logAnalysisForm.addEventListener("submit", function(event) {

        event.preventDefault();

        const statusElement =
            document.getElementById("log-analysis-status");

        const logInput =
            document.getElementById("log-events");

        const logValue = logInput?.value.trim();

        function showLogMessage(message, isError = false) {

            if (!statusElement) return;

            statusElement.textContent = message;

            statusElement.style.color = isError
                ? "#ff8585"
                : "#c9a8ff";
        }


        // Check empty input

        if (!logValue) {

            showLogMessage(
                "Please enter log event data.",
                true
            );

            return;
        }


        // Check JSON syntax

        let parsedLogs;

        try {

            parsedLogs = JSON.parse(logValue);

        } catch {

            showLogMessage(
                "Invalid JSON format. Please check your input.",
                true
            );

            return;
        }


        // Check that input is a non-empty array

        if (!Array.isArray(parsedLogs) || parsedLogs.length === 0) {

            showLogMessage(
                "Log data must be a non-empty JSON array.",
                true
            );

            return;
        }


        // Check that each event is an object

        const invalidEvent = parsedLogs.some(eventData => {

            return (
                eventData === null ||
                typeof eventData !== "object" ||
                Array.isArray(eventData)
            );

        });

        if (invalidEvent) {

            showLogMessage(
                "Each log event must be a valid JSON object.",
                true
            );

            return;
        }


        // Input passed basic structural validation

        showLogMessage(
            "Log input validated successfully. Actual anomaly analysis requires backend integration."
        );

    });

}


// 7. CAMPAIGN DETECTION SEARCH

const campaignSearch = document.getElementById("campaign-search");

const campaignTableBody =
    document.getElementById("campaign-table-body");

if (campaignSearch && campaignTableBody) {

    campaignSearch.addEventListener("input", function() {

        const searchValue = this.value.trim().toLowerCase();

        const campaignRows = campaignTableBody.querySelectorAll("tr");

        campaignRows.forEach(row => {

            // Keep the original empty-state message visible
            // when no campaign records exist.

            if (row.querySelector(".empty-state")) {
                return;
            }

            const rowText = row.textContent.toLowerCase();

            row.hidden = !rowText.includes(searchValue);

        });

    });

}


// 8. INITIAL PAGE

showPage("overview");


console.log("SCAMORYX dashboard frontend initialized successfully.");
