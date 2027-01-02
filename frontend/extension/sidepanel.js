
// Get all navigation buttons
const navButtons = document.querySelectorAll(".nav-item");

// Get all content pages
const pages = document.querySelectorAll(".page");

// Function to switch between pages
function showPage(pageId) {
  // Hide all pages
  pages.forEach((page) => {
    page.classList.remove("active");
  });

  // Remove active style from all navigation buttons
  navButtons.forEach((button) => {
    button.classList.remove("active");
  });

  // Show the selected page
  const selectedPage = document.getElementById(pageId);

  if (selectedPage) {
    selectedPage.classList.add("active");
  }

  // Highlight the selected navigation button
  const selectedButton = document.querySelector(
    `.nav-item[data-page="${pageId}"]`
  );

  if (selectedButton) {
    selectedButton.classList.add("active");
  }
}
// Back button click events
const backButtons = document.querySelectorAll(".back-button");

backButtons.forEach((button) => {
  button.addEventListener("click", () => {
    const pageId = button.dataset.page;
    showPage(pageId);
  });
});

// Navigation button click events
navButtons.forEach((button) => {
  button.addEventListener("click", () => {
    const pageId = button.dataset.page;
    showPage(pageId);
  });
});

// Home page tool buttons
const toolButtons = document.querySelectorAll(".open-tool");

toolButtons.forEach((button) => {
  button.addEventListener("click", () => {
    const pageId = button.dataset.page;
    showPage(pageId);
  });
});
// URL Scanner - Frontend Demo

const urlScanButton = document.getElementById("url-scan-button");
const urlInput = document.getElementById("url-input");
const urlResult = document.getElementById("url-result");

if (urlScanButton) {
  urlScanButton.addEventListener("click", () => {
    const enteredURL = urlInput.value.trim();

    if (!enteredURL) {
      urlResult.innerHTML = `
        <span class="result-heading">INPUT REQUIRED</span>
        <p>Please enter a website URL before scanning.</p>
      `;
      return;
    }

    urlResult.innerHTML = `
      <span class="result-heading">DEMO SCAN RESULT</span>
      <h3 style="color:#28734e; margin:10px 0 5px;">Analysis Preview</h3>
      <p><strong>Scanned URL:</strong> ${enteredURL}</p>
      <p><strong>Status:</strong> Pending real threat analysis</p>
      <p>This is a frontend demonstration. Real URL threat detection will be connected during backend integration.</p>
    `;
  });
}
// QR Scanner - Frontend Demo

const qrInput = document.getElementById("qr-input");
const qrPasteArea = document.getElementById("qr-paste-area");
const qrPreview = document.getElementById("qr-preview");
const qrPreviewContainer = document.getElementById("qr-preview-container");
const qrScanButton = document.getElementById("qr-scan-button");
const qrResult = document.getElementById("qr-result");
const qrRemoveButton = document.getElementById("qr-remove-button");

let selectedQRFile = null;
let qrPreviewURL = null;

function displayQRImage(file) {
  if (!file || !file.type.startsWith("image/")) {
    qrResult.innerHTML = `
      <span class="result-heading">INVALID FILE</span>
      <p>Please select or paste a valid image.</p>
    `;
    return;
  }

  selectedQRFile = file;

  if (qrPreviewURL) {
    URL.revokeObjectURL(qrPreviewURL);
  }

  qrPreviewURL = URL.createObjectURL(file);
  qrPreview.src = qrPreviewURL;
  qrPreviewContainer.hidden = false;

  qrResult.innerHTML = `
    <span class="result-heading">IMAGE READY</span>
    <p>Your QR image is ready for analysis.</p>
  `;
}

// Select image from computer
qrInput.addEventListener("change", () => {
  const file = qrInput.files[0];

  if (file) {
    displayQRImage(file);
  }
});

// Paste copied QR image
qrPasteArea.addEventListener("click", () => {
  qrPasteArea.focus();
});

qrPasteArea.addEventListener("paste", (event) => {
  const items = event.clipboardData.items;

  for (const item of items) {
    if (item.type.startsWith("image/")) {
      const file = item.getAsFile();
      displayQRImage(file);
      event.preventDefault();
      return;
    }
  }

  qrResult.innerHTML = `
    <span class="result-heading">NO IMAGE FOUND</span>
    <p>Please copy a QR code image before pasting.</p>
  `;
});

// Remove selected image
qrRemoveButton.addEventListener("click", () => {
  selectedQRFile = null;
  qrInput.value = "";
  qrPreview.src = "";
  qrPreviewContainer.hidden = true;

  if (qrPreviewURL) {
    URL.revokeObjectURL(qrPreviewURL);
    qrPreviewURL = null;
  }

  qrResult.innerHTML = `
    <span class="result-heading">SCAN RESULT</span>
    <p>Your QR code analysis result will appear here.</p>
  `;
});

// Analyse button - frontend demo only
qrScanButton.addEventListener("click", () => {
  if (!selectedQRFile) {
    qrResult.innerHTML = `
      <span class="result-heading">IMAGE REQUIRED</span>
      <p>Please select or paste a QR code image first.</p>
    `;
    return;
  }

  qrResult.innerHTML = `
    <span class="result-heading">DEMO SCAN RESULT</span>
    <h3 style="color:#28734e;">QR Image Received</h3>
    <p><strong>File:</strong> ${selectedQRFile.name.replace(/[&<>"']/g, "")}</p>
    <p><strong>Status:</strong> Pending QR decoding and threat analysis.</p>
    <p>This is a frontend demonstration. Actual QR destination and UPI/payment fraud detection will be added during integration.</p>
  `;
});
// EMAIL SCANNER
const emailScanButton = document.getElementById("email-scan-button");

if (emailScanButton) {
    emailScanButton.addEventListener("click", () => {
        const sender = document.getElementById("sender-input").value.trim();
        const subject = document.getElementById("subject-input").value.trim();
        const content = document.getElementById("email-input").value.trim();
        const result = document.getElementById("email-result");

        if (!sender || !subject || !content) {
            result.innerHTML = `
                <span class="result-heading">MISSING INFORMATION</span>
                <p>Please fill in all three fields before analysing.</p>
            `;
            result.style.display = "block";
            return;
        }

        result.innerHTML = `
            <span class="result-heading">EMAIL RECEIVED</span>
            <p><strong>Sender:</strong> ${sender.replace(/[&<>"']/g, "")}</p>
            <p><strong>Subject:</strong> ${subject.replace(/[&<>"']/g, "")}</p>
            <p>Email content received successfully.</p>
            <p><strong>Status:</strong> Pending real phishing analysis.</p>
        `;

        result.style.display = "block";
    });
}