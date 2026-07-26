"use strict";

/* =========================================
   Lawyer Portal — Frontend Client
   Talks to the Node.js / Express backend.
   Passwords are hashed server-side (bcrypt).
   Sessions are stored in sessionStorage only
   (cleared automatically when the browser closes).
========================================= */


/* ── Session Helpers ─────────────────────────────────────────────────────── */

function getToken() {
  return sessionStorage.getItem("lp_token");
}

function storeSession(token, user) {
  sessionStorage.setItem("lp_token", token);
  sessionStorage.setItem("lp_user", JSON.stringify(user));
}

function clearSession() {
  sessionStorage.removeItem("lp_token");
  sessionStorage.removeItem("lp_user");
}

function getSessionUser() {
  const raw = sessionStorage.getItem("lp_user");
  return raw ? JSON.parse(raw) : null;
}


/* ── API Fetch Helper ────────────────────────────────────────────────────── */

async function apiFetch(path, options = {}) {
  const token = getToken();
  const headers = { "Content-Type": "application/json" };
  if (token) headers["Authorization"] = "Bearer " + token;

  const res  = await fetch(path, { ...options, headers: { ...headers, ...options.headers } });
  const data = await res.json().catch(() => ({}));

  if (!res.ok) {
    const err = new Error(data.error || "Request failed (" + res.status + ").");
    err.status = res.status;
    throw err;
  }

  return data;
}


/* ── Case Cache (in-memory per session) ─────────────────────────────────── */

let _casesCache = null;

async function loadCases() {
  if (_casesCache) return _casesCache;
  const data = await apiFetch("/api/cases");
  _casesCache = data.cases || [];
  return _casesCache;
}

function invalidateCache() {
  _casesCache = null;
}


/* ── App State ───────────────────────────────────────────────────────────── */

let openedCaseId = null;


/* ── Boot ────────────────────────────────────────────────────────────────── */

document.addEventListener("DOMContentLoaded", async function () {
  hideBrokenImages();

  const signupForm = document.getElementById("signupForm");
  const loginForm  = document.getElementById("loginForm");
  const logoutBtn  = document.getElementById("logoutBtn");

  if (signupForm) signupForm.addEventListener("submit", handleSignup);
  if (loginForm)  loginForm.addEventListener("submit", handleLogin);
  if (logoutBtn)  logoutBtn.addEventListener("click",  handleLogout);

  await protectPages();
  showWelcomeUser();
  await initCaseManagement();
  await initNotifications();
  initFilePanel();
});


/* ── Signup ──────────────────────────────────────────────────────────────── */

async function handleSignup(event) {
  event.preventDefault();
  clearMessages();

  const firstName       = document.getElementById("firstName").value.trim();
  const lastName        = document.getElementById("lastName").value.trim();
  const officeName      = document.getElementById("officeName").value.trim();
  const email           = document.getElementById("signupEmail").value.trim();
  const phoneNumber     = document.getElementById("phoneNumber").value.trim();
  const password        = document.getElementById("signupPassword").value;
  const confirmPassword = document.getElementById("confirmPassword").value;

  let valid = true;

  if (firstName.length < 2) {
    showError("firstNameError", "First name must be at least 2 characters."); valid = false;
  }
  if (lastName.length < 2) {
    showError("lastNameError", "Last name must be at least 2 characters."); valid = false;
  }
  if (officeName.length < 2) {
    showError("officeNameError", "Office or chamber name is required."); valid = false;
  }
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
    showError("signupEmailError", "Please enter a valid email address."); valid = false;
  }
  if (!/^(\+92|92|0)3[0-9]{9}$/.test(phoneNumber)) {
    showError("phoneNumberError", "Enter a valid Pakistani number (e.g. 03XXXXXXXXX)."); valid = false;
  }
  if (
    password.length < 8 ||
    !/[A-Z]/.test(password) || !/[a-z]/.test(password) ||
    !/[0-9]/.test(password) || !/[^A-Za-z0-9]/.test(password)
  ) {
    showError("signupPasswordError", "Password needs 8+ chars with uppercase, lowercase, number and symbol."); valid = false;
  }
  if (password !== confirmPassword) {
    showError("confirmPasswordError", "Passwords do not match."); valid = false;
  }

  if (!valid) return;

  const btn = event.target.querySelector(".btn");
  btn.disabled = true;
  btn.textContent = "Creating Account...";

  try {
    await apiFetch("/api/auth/register", {
      method: "POST",
      body: JSON.stringify({ firstName, lastName, officeName, email, phoneNumber, password })
    });

    showMessage("signupMessage", "Account created. Redirecting to login...", "success");
    setTimeout(() => { window.location.href = "index.html"; }, 1200);
  } catch (err) {
    showMessage("signupMessage", err.message, "error");
    btn.disabled    = false;
    btn.textContent = "Create Account";
  }
}


/* ── Login ───────────────────────────────────────────────────────────────── */

async function handleLogin(event) {
  event.preventDefault();
  clearMessages();

  const email    = document.getElementById("loginEmail").value.trim();
  const password = document.getElementById("loginPassword").value;

  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
    showError("loginEmailError", "Please enter a valid email address.");
    return;
  }
  if (!password) {
    showError("loginPasswordError", "Password is required.");
    return;
  }

  const btn = event.target.querySelector(".btn");
  btn.disabled    = true;
  btn.textContent = "Signing In...";

  try {
    const data = await apiFetch("/api/auth/login", {
      method: "POST",
      body: JSON.stringify({ email, password })
    });

    storeSession(data.token, data.user);
    showMessage("loginMessage", "Login successful. Redirecting...", "success");
    setTimeout(() => { window.location.href = "dashboard.html"; }, 800);
  } catch (err) {
    showMessage("loginMessage", err.message, "error");
    btn.disabled    = false;
    btn.textContent = "Login";
  }
}


/* ── Logout ──────────────────────────────────────────────────────────────── */

function handleLogout() {
  clearSession();
  window.location.href = "index.html";
}


/* ── Page Protection ─────────────────────────────────────────────────────── */

async function protectPages() {
  const page          = window.location.pathname.split("/").pop() || "index.html";
  const protectedPages = ["dashboard.html", "high-court.html", "lower-court.html"];
  const authPages      = ["index.html", "signup.html", ""];
  const token          = getToken();

  if (protectedPages.includes(page)) {
    if (!token) {
      window.location.href = "index.html";
      return;
    }
    try {
      const data = await apiFetch("/api/auth/verify");
      storeSession(token, data.user);
    } catch {
      clearSession();
      window.location.href = "index.html";
    }
  }

  if (authPages.includes(page) && token) {
    window.location.href = "dashboard.html";
  }
}


/* ── Welcome Message ─────────────────────────────────────────────────────── */

function showWelcomeUser() {
  const el   = document.getElementById("welcomeUser");
  const user = getSessionUser();
  if (el && user) {
    el.textContent = "Welcome, " + user.firstName + " " + user.lastName;
  }
}


/* ── Court Navigation ────────────────────────────────────────────────────── */

function setVisible(id, visible) {
  const el = document.getElementById(id);
  if (!el) return;
  visible ? el.classList.remove("hidden") : el.classList.add("hidden");
}

function showAddCase() {
  setVisible("addCaseSection",  true);
  setVisible("caseListSection", false);
  setVisible("caseDiarySection",false);
}

function showCaseList() {
  setVisible("addCaseSection",  false);
  setVisible("caseListSection", true);
  setVisible("caseDiarySection",false);
  renderCaseList();
}


/* ── Notifications ───────────────────────────────────────────────────────── */

let _allHearings      = [];
let _activeNotifFilter = "week";

async function initNotifications() {
  const notifPanel = document.getElementById("notifPanel");
  if (!notifPanel) return;

  notifPanel.querySelectorAll(".notif-filter-btn").forEach(function (btn) {
    btn.addEventListener("click", function () {
      notifPanel.querySelectorAll(".notif-filter-btn").forEach(function (b) { b.classList.remove("active"); });
      btn.classList.add("active");
      _activeNotifFilter = btn.dataset.filter;
      renderNotifList(_activeNotifFilter);
    });
  });

  const printBtn = document.getElementById("printHearingsBtn");
  if (printBtn) printBtn.addEventListener("click", printHearingsList);

  await refreshHearingsData();
  renderNotifList(_activeNotifFilter);
}

async function refreshHearingsData() {
  let allCases;
  try {
    allCases = await loadCases();
  } catch {
    return;
  }

  const today = new Date();
  today.setHours(0, 0, 0, 0);

  const hearings = [];
  for (let ci = 0; ci < allCases.length; ci++) {
    const c    = allCases[ci];
    const rows = normalizeProceedingRows((c.diary || {}).proceedings || [])
      .filter(function (r) { return r.date; })
      .map(function (r) {
        const d = new Date(r.date);
        d.setHours(0, 0, 0, 0);
        return { date: d, dateStr: r.date, status: r.status || "" };
      })
      .filter(function (r) { return !isNaN(r.date.getTime()); })
      .sort(function (a, b) { return a.date - b.date; });

    const pastRows   = rows.filter(function (r) { return r.date < today; });
    const futureRows = rows.filter(function (r) { return r.date >= today; });
    const prevRow     = pastRows.length ? pastRows[pastRows.length - 1] : null;

    for (let ri = 0; ri < futureRows.length; ri++) {
      const row = futureRows[ri];
      hearings.push({
        date:        row.date,
        dateStr:     row.dateStr,
        status:      row.status,
        prevDateStr: prevRow ? prevRow.dateStr : "",
        prevStatus:  prevRow ? prevRow.status  : "",
        caseTitle:   c.caseTitle,
        caseNo:      c.caseNo,
        caseId:      c.id,
        courtType:   c.courtType
      });
    }
  }

  hearings.sort(function (a, b) { return a.date - b.date; });
  _allHearings = hearings;
}

function filterHearingsByPeriod(filter) {
  const today = new Date();
  today.setHours(0, 0, 0, 0);

  const cutoff = new Date(today);
  if (filter === "day") {
    cutoff.setDate(cutoff.getDate() + 1);
  } else if (filter === "week") {
    cutoff.setDate(cutoff.getDate() + 7);
  } else {
    cutoff.setMonth(cutoff.getMonth() + 1);
  }

  return _allHearings.filter(function (h) {
    return h.date >= today && h.date < cutoff;
  });
}

function renderNotifList(filter) {
  const list = document.getElementById("notifList");
  if (!list) return;

  const today = new Date();
  today.setHours(0, 0, 0, 0);

  const tomorrow = new Date(today);
  tomorrow.setDate(tomorrow.getDate() + 1);

  const filtered = filterHearingsByPeriod(filter);

  if (filtered.length === 0) {
    list.innerHTML = '<p class="notif-empty">No upcoming hearings in this period.</p>';
    return;
  }

  list.innerHTML = filtered.map(function (h, idx) {
    const isToday    = h.date.getTime() === today.getTime();
    const isTomorrow = h.date.getTime() === tomorrow.getTime();
    let badge = "";
    if (isToday)    badge = '<span class="notif-badge today">Today</span>';
    else if (isTomorrow) badge = '<span class="notif-badge tomorrow">Tomorrow</span>';

    const courtLabel = h.courtType === "high" ? "High Court" : "Lower Courts";
    const courtHref  = h.courtType === "high" ? "high-court.html" : "lower-court.html";

    return '<div class="notif-item">' +
      '<span class="notif-index">' + (idx + 1) + '.</span>' +
      '<div class="notif-date-col">' +
        '<span class="notif-date">' + formatNotifDate(h.dateStr) + '</span>' +
        badge +
      '</div>' +
      '<div class="notif-info">' +
        '<strong class="notif-case-title">' + escapeHTML(h.caseTitle) + '</strong>' +
        '<span class="notif-meta">Case No: ' + escapeHTML(h.caseNo) + ' &middot; ' + courtLabel + '</span>' +
        (h.status ? '<span class="notif-status">' + escapeHTML(h.status) + '</span>' : '') +
      '</div>' +
      '<div class="notif-item-actions">' +
        '<button class="btn secondary-btn notif-update-btn" data-case-id="' + escapeAttribute(h.caseId) + '" type="button">Update</button>' +
        '<a href="' + courtHref + '" class="notif-goto btn secondary-btn">Open &rarr;</a>' +
      '</div>' +
    '</div>';
  }).join("");

  list.querySelectorAll(".notif-update-btn").forEach(function (btn) {
    btn.addEventListener("click", function () { toggleNotifUpdateForm(btn); });
  });
}

function toggleNotifUpdateForm(btn) {
  const item = btn.closest(".notif-item");
  if (!item) return;

  const existing = item.nextElementSibling;
  if (existing && existing.classList.contains("notif-update-form")) {
    existing.remove();
    return;
  }

  document.querySelectorAll(".notif-update-form").forEach(function (f) { f.remove(); });

  const caseId = btn.dataset.caseId;
  const form   = document.createElement("div");
  form.className = "notif-update-form";
  form.innerHTML =
    '<label>Next Date<input type="date" class="nuf-date" /></label>' +
    '<label>Status / Proceedings<input type="text" class="nuf-status" placeholder="e.g. Adjourned, arguments heard..." /></label>' +
    '<div class="nuf-actions">' +
      '<button type="button" class="btn primary-btn nuf-save">Save</button>' +
      '<button type="button" class="btn secondary-btn nuf-cancel">Cancel</button>' +
    '</div>' +
    '<p class="nuf-msg"></p>';

  item.insertAdjacentElement("afterend", form);

  form.querySelector(".nuf-cancel").addEventListener("click", function () { form.remove(); });
  form.querySelector(".nuf-save").addEventListener("click", async function () {
    const dateVal   = form.querySelector(".nuf-date").value;
    const statusVal = form.querySelector(".nuf-status").value.trim();
    const msgEl     = form.querySelector(".nuf-msg");

    if (!dateVal && !statusVal) {
      msgEl.textContent = "Enter a next date and/or status.";
      return;
    }

    try {
      await addProceedingToCase(caseId, { date: dateVal, status: statusVal });
      form.remove();
      await refreshHearingsData();
      renderNotifList(_activeNotifFilter);
    } catch (err) {
      msgEl.textContent = err.message;
    }
  });
}

async function addProceedingToCase(caseId, entry) {
  invalidateCache();
  const cases = await loadCases();
  const c     = cases.find(function (x) { return x.id === caseId; });
  if (!c) throw new Error("Case not found.");

  const diary = c.diary || {};
  const rows  = normalizeProceedingRows(diary.proceedings || []);

  if (rows.length >= 24) {
    throw new Error("This case already has 24 proceeding entries (maximum). Open the case record to review/edit.");
  }

  rows.push({ date: entry.date || "", status: entry.status || "" });
  diary.proceedings = rows;

  await apiFetch("/api/cases/" + caseId, {
    method: "PUT",
    body:   JSON.stringify({ diary })
  });

  invalidateCache();
}

function printHearingsList() {
  const printView = document.getElementById("hearingsPrintView");
  if (!printView) return;

  const filter   = _activeNotifFilter;
  const filtered = filterHearingsByPeriod(filter);
  const user     = getSessionUser();
  const titleMap = { day: "Today", week: "This Week", month: "This Month" };

  const rowsHtml = filtered.length
    ? filtered.map(function (h, idx) {
        return '<tr>' +
          '<td>' + (idx + 1) + '</td>' +
          '<td>' + escapeHTML(h.caseTitle) + '</td>' +
          '<td>' + escapeHTML(h.prevDateStr ? formatNotifDate(h.prevDateStr) : "-") + '</td>' +
          '<td>' + escapeHTML(formatNotifDate(h.dateStr)) + '</td>' +
          '<td>' + escapeHTML(h.prevStatus || h.status || "-") + '</td>' +
        '</tr>';
      }).join("")
    : '<tr><td colspan="5" class="hpv-empty">No upcoming hearings in this period.</td></tr>';

  printView.innerHTML =
    '<div class="hpv-header">' +
      '<h1>' + escapeHTML((user && user.officeName) || "Chamber") + '</h1>' +
      '<h2>' + escapeHTML(user ? (user.firstName + " " + user.lastName) : "") + '</h2>' +
    '</div>' +
    '<h3 class="hpv-subtitle">Upcoming Hearings &mdash; ' + (titleMap[filter] || "") + '</h3>' +
    '<p class="hpv-date">Printed on ' + formatNotifDate(new Date().toISOString()) + '</p>' +
    '<table class="hpv-table">' +
      '<thead><tr><th>#</th><th>Case Title</th><th>Previous Date</th><th>Next Date</th><th>Proceedings / Status</th></tr></thead>' +
      '<tbody>' + rowsHtml + '</tbody>' +
    '</table>';

  document.body.classList.add("printing-hearings");
  window.print();

  window.addEventListener("afterprint", function handler() {
    document.body.classList.remove("printing-hearings");
    window.removeEventListener("afterprint", handler);
  });
}

function formatNotifDate(dateStr) {
  if (!dateStr) return "";
  const d = new Date(dateStr);
  if (isNaN(d.getTime())) return dateStr;
  return d.toLocaleDateString("en-GB", { day: "2-digit", month: "short", year: "numeric" });
}


/* ── File / Additional Data Panel ────────────────────────────────────────── */

function initFilePanel() {
  const additionalDataBtn = document.getElementById("additionalDataBtn");
  const closePanelBtn     = document.getElementById("closePanelBtn");
  const fileUploadInput   = document.getElementById("fileUploadInput");
  const fileUploadZone    = document.getElementById("fileUploadZone");

  if (!additionalDataBtn) return;

  additionalDataBtn.addEventListener("click", async function () {
    if (!openedCaseId) { alert("Please open a case first."); return; }
    const panel = document.getElementById("filePanelSection");
    if (panel) {
      panel.classList.remove("hidden");
      panel.scrollIntoView({ behavior: "smooth", block: "start" });
    }
    await renderFileList(openedCaseId);
  });

  if (closePanelBtn) {
    closePanelBtn.addEventListener("click", function () {
      setVisible("filePanelSection", false);
    });
  }

  if (fileUploadInput) {
    fileUploadInput.addEventListener("change", async function () {
      const file = fileUploadInput.files[0];
      if (!file || !openedCaseId) return;
      await uploadCaseFile(openedCaseId, file);
      fileUploadInput.value = "";
    });
  }

  if (fileUploadZone) {
    fileUploadZone.addEventListener("dragover", function (e) {
      e.preventDefault();
      fileUploadZone.classList.add("dragging");
    });
    fileUploadZone.addEventListener("dragleave", function () {
      fileUploadZone.classList.remove("dragging");
    });
    fileUploadZone.addEventListener("drop", async function (e) {
      e.preventDefault();
      fileUploadZone.classList.remove("dragging");
      const file = e.dataTransfer.files[0];
      if (!file || !openedCaseId) return;
      await uploadCaseFile(openedCaseId, file);
    });
  }
}

async function uploadCaseFile(caseId, file) {
  const msg = document.getElementById("fileUploadMsg");
  if (msg) { msg.textContent = "Uploading..."; msg.className = "message"; }

  const formData = new FormData();
  formData.append("file", file);

  try {
    const res = await fetch("/api/cases/" + caseId + "/files", {
      method:  "POST",
      headers: { "Authorization": "Bearer " + getToken() },
      body:    formData
    });
    const data = await res.json().catch(function () { return {}; });
    if (!res.ok) throw new Error(data.error || "Upload failed.");

    if (msg) { msg.textContent = "File uploaded successfully."; msg.className = "message success"; }
    setTimeout(function () { if (msg) msg.textContent = ""; }, 2500);
    await renderFileList(caseId);
  } catch (err) {
    if (msg) { msg.textContent = err.message; msg.className = "message error"; }
  }
}

async function renderFileList(caseId) {
  const fileList = document.getElementById("fileList");
  if (!fileList) return;

  fileList.innerHTML = '<p class="notif-empty">Loading files...</p>';

  try {
    const data  = await apiFetch("/api/cases/" + caseId + "/files");
    const files = data.files || [];

    if (files.length === 0) {
      fileList.innerHTML = '<p class="notif-empty">No files uploaded yet for this case.</p>';
      return;
    }

    fileList.innerHTML = files.map(function (f) {
      return '<div class="file-item">' +
        '<span class="file-item-icon">' + getFileIcon(f.mimeType, f.origName) + '</span>' +
        '<div class="file-item-info">' +
          '<span class="file-item-name">' + escapeHTML(f.origName) + '</span>' +
          '<span class="file-item-meta">' + formatFileSize(f.size) + ' &middot; ' + formatNotifDate(f.uploadedAt) + '</span>' +
        '</div>' +
        '<div class="file-item-actions">' +
          '<a href="/api/uploads/' + escapeAttribute(f.fileName) + '" target="_blank" class="btn secondary-btn file-action-btn">View</a>' +
          '<button class="btn danger-btn file-action-btn delete-file-btn" data-file-id="' + f.id + '" data-orig-name="' + escapeAttribute(f.origName) + '">Delete</button>' +
        '</div>' +
      '</div>';
    }).join("");

    fileList.querySelectorAll(".delete-file-btn").forEach(function (btn) {
      btn.addEventListener("click", async function () {
        const ok = await confirmWithPassword("Enter your password to delete \"" + btn.dataset.origName + "\".");
        if (!ok) return;
        await deleteCaseFile(caseId, btn.dataset.fileId);
      });
    });
  } catch {
    fileList.innerHTML = '<p class="notif-empty">Could not load files.</p>';
  }
}

async function deleteCaseFile(caseId, fileId) {
  try {
    await apiFetch("/api/cases/" + caseId + "/files/" + fileId, { method: "DELETE" });
    await renderFileList(caseId);
  } catch (err) {
    alert("Error deleting file: " + err.message);
  }
}

function getFileIcon(mimeType, fileName) {
  if (mimeType && mimeType.startsWith("image/")) return "🖼";
  const ext = (fileName || "").split(".").pop().toLowerCase();
  if (ext === "pdf")                   return "📄";
  if (ext === "doc" || ext === "docx") return "📝";
  if (ext === "xls" || ext === "xlsx") return "📊";
  if (ext === "txt")                   return "📃";
  return "📎";
}

function formatFileSize(bytes) {
  if (!bytes) return "0 B";
  if (bytes < 1024)        return bytes + " B";
  if (bytes < 1024 * 1024) return (bytes / 1024).toFixed(1) + " KB";
  return (bytes / (1024 * 1024)).toFixed(1) + " MB";
}


/* ── Case Management Init ────────────────────────────────────────────────── */

async function initCaseManagement() {
  const caseForm = document.getElementById("caseForm");
  if (!caseForm) return;

  const user = getSessionUser();
  if (!user) return;

  caseForm.addEventListener("submit", handleCaseSubmit);

  const caseSearch      = document.getElementById("caseSearch");
  const caseSort        = document.getElementById("caseSort");
  const closeDiaryBtn   = document.getElementById("closeDiaryBtn");
  const saveDiaryBtn    = document.getElementById("saveDiaryBtn");
  const printDiaryBtn   = document.getElementById("printDiaryBtn");
  const goAddCase       = document.getElementById("goAddCase");
  const backFromAddCase = document.getElementById("backFromAddCase");

  if (caseSearch)      caseSearch.addEventListener("input",  renderCaseList);
  if (caseSort)        caseSort.addEventListener("change",   renderCaseList);
  if (closeDiaryBtn)   closeDiaryBtn.addEventListener("click",  closeDiary);
  if (saveDiaryBtn)    saveDiaryBtn.addEventListener("click",   () => saveOpenedDiary(true));
  if (printDiaryBtn)   printDiaryBtn.addEventListener("click",  () => { saveOpenedDiary(false); window.print(); });
  if (goAddCase)       goAddCase.addEventListener("click",   showAddCase);
  if (backFromAddCase) backFromAddCase.addEventListener("click", showCaseList);

  await updateCaseSuggestions();
  showCaseList();
}

function getCourtType() { return document.body.dataset.courtType || "general"; }
function getCourtName() { return document.body.dataset.courtName || "Court"; }

async function getCasesForCourt() {
  const courtType = getCourtType();
  const all       = await loadCases();
  return all.filter(c => c.courtType === courtType);
}


/* ── Add Case ────────────────────────────────────────────────────────────── */

async function handleCaseSubmit(event) {
  event.preventDefault();

  const user = getSessionUser();
  if (!user) return;

  const regNo     = document.getElementById("regNo").value.trim();
  const caseNo    = document.getElementById("caseNo").value.trim();
  const caseTitle = document.getElementById("caseTitle").value.trim();
  const caseType  = document.getElementById("caseType").value.trim();
  const clientRef = document.getElementById("clientRef").value.trim();
  const cellNo    = document.getElementById("cellNo").value.trim();

  if (!regNo || !caseNo || !caseTitle || !caseType || !clientRef || !cellNo) {
    alert("Please fill all required case fields.");
    return;
  }

  const newCase = {
    id:        "case-" + Date.now(),
    userId:    user.id,
    courtType: getCourtType(),
    courtName: getCourtName(),
    regNo, caseNo, caseTitle, caseType, clientRef, cellNo,
    createdAt: new Date().toISOString(),
    diary: {
      filingDate: "", registrationDate: "", counsel: "",
      civilCriminal: "", appealGrievance: "", oppositeParty: "",
      proceedings: [
        { date: "", status: "" },
        { date: "", status: "" },
        { date: "", status: "" }
      ],
      caseResult: "", decisionDate: "", clientAddress: ""
    }
  };

  const btn = event.target.querySelector(".btn");
  btn.disabled    = true;
  btn.textContent = "Adding...";

  try {
    await apiFetch("/api/cases", { method: "POST", body: JSON.stringify(newCase) });
    invalidateCache();
    event.target.reset();
    await updateCaseSuggestions();
    openCaseDiary(newCase.id);
  } catch (err) {
    alert("Error adding case: " + err.message);
  } finally {
    btn.disabled    = false;
    btn.textContent = "Add Case";
  }
}


/* ── Case List ───────────────────────────────────────────────────────────── */

async function renderCaseList() {
  const caseList = document.getElementById("caseList");
  if (!caseList) return;

  const searchValue = (document.getElementById("caseSearch")?.value || "").trim().toLowerCase();
  const sortValue   = document.getElementById("caseSort")?.value || "date-desc";

  let cases;
  try {
    cases = await getCasesForCourt();
  } catch {
    caseList.innerHTML = '<p class="empty-message">Could not load cases. Is the server running?</p>';
    return;
  }

  if (searchValue) {
    cases = cases.filter(c =>
      [c.regNo, c.caseNo, c.caseTitle, c.caseType, c.clientRef, c.cellNo]
        .join(" ").toLowerCase().includes(searchValue)
    );
  }

  cases.sort(function (a, b) {
    if (sortValue === "date-asc")   return new Date(a.createdAt) - new Date(b.createdAt);
    if (sortValue === "date-desc")  return new Date(b.createdAt) - new Date(a.createdAt);
    if (sortValue === "alpha-asc")  return a.caseTitle.localeCompare(b.caseTitle);
    if (sortValue === "alpha-desc") return b.caseTitle.localeCompare(a.caseTitle);
    return 0;
  });

  if (cases.length === 0) {
    caseList.innerHTML = '<p class="empty-message">No cases found.</p>';
    return;
  }

  caseList.innerHTML = cases.map(c => {
    const summary = getCaseHearingSummary(c.diary);
    return `
    <div class="case-item-min case-item-clickable" data-case-id="${escapeAttribute(c.id)}" role="button" tabindex="0" aria-label="Open case ${escapeAttribute(c.caseTitle)}">
      <div class="case-item-min-info">
        <h4 class="case-title-link">${escapeHTML(c.caseTitle)}</h4>
        <div class="case-min-tags">
          <span class="case-tag">Prev: ${summary.prevDate ? escapeHTML(formatNotifDate(summary.prevDate)) : "—"}</span>
          <span class="case-tag">Next: ${summary.nextDate ? escapeHTML(formatNotifDate(summary.nextDate)) : "—"}</span>
        </div>
      </div>
      <div class="case-item-min-actions">
        <button type="button" class="btn danger-btn delete-case-btn" data-case-id="${escapeAttribute(c.id)}">Delete</button>
      </div>
    </div>
  `;
  }).join("");

  document.querySelectorAll(".case-item-clickable").forEach(function (row) {
    row.addEventListener("click", function (e) {
      if (e.target.closest(".case-item-min-actions")) return;
      openCaseDiary(row.dataset.caseId);
    });
    row.addEventListener("keydown", function (e) {
      if (e.target.closest(".case-item-min-actions")) return;
      if (e.key === "Enter" || e.key === " ") {
        e.preventDefault();
        openCaseDiary(row.dataset.caseId);
      }
    });
  });

  document.querySelectorAll(".delete-case-btn").forEach(function (btn) {
    btn.addEventListener("click", function (e) {
      e.preventDefault();
      e.stopPropagation();
      deleteCase(btn.dataset.caseId);
    });
  });
}

function getCaseHearingSummary(diary) {
  const today = new Date();
  today.setHours(0, 0, 0, 0);

  const rows = normalizeProceedingRows((diary || {}).proceedings || [])
    .filter(function (r) { return r.date; })
    .map(function (r) {
      const d = new Date(r.date);
      return { date: d, dateStr: r.date, valid: !isNaN(d.getTime()) };
    })
    .filter(function (r) { return r.valid; })
    .sort(function (a, b) { return a.date - b.date; });

  const past   = rows.filter(function (r) { return r.date < today; });
  const future = rows.filter(function (r) { return r.date >= today; });

  return {
    prevDate: past.length   ? past[past.length - 1].dateStr : "",
    nextDate: future.length ? future[0].dateStr : ""
  };
}

async function deleteCase(caseId) {
  const ok = await confirmWithPassword("Enter your password to delete this case record.");
  if (!ok) return;

  const finalOk = window.confirm("Are you sure you want to permanently delete this case? This action cannot be undone.");
  if (!finalOk) return;

  try {
    await apiFetch("/api/cases/" + caseId, { method: "DELETE" });
    invalidateCache();

    if (openedCaseId === caseId) {
      openedCaseId = null;
      setVisible("caseDiarySection", false);
    }

    renderCaseList();
  } catch (err) {
    alert("Error deleting case: " + err.message);
  }
}

async function updateCaseSuggestions() {
  const caseTypeSuggestions  = document.getElementById("caseTypeSuggestions");
  const clientRefSuggestions = document.getElementById("clientRefSuggestions");
  if (!caseTypeSuggestions || !clientRefSuggestions) return;

  let all;
  try {
    all = await loadCases();
  } catch {
    return;
  }

  caseTypeSuggestions.innerHTML = getUniqueValues(all.map(c => c.caseType))
    .map(v => `<option value="${escapeAttribute(v)}"></option>`).join("");

  clientRefSuggestions.innerHTML = getUniqueValues(all.map(c => c.clientRef))
    .map(v => `<option value="${escapeAttribute(v)}"></option>`).join("");
}


/* ── Open / Close Diary ──────────────────────────────────────────────────── */

async function openCaseDiary(caseId) {
  let cases;
  try {
    cases = await loadCases();
  } catch {
    alert("Could not load case data.");
    return;
  }

  const selectedCase = cases.find(function (c) { return c.id === caseId; });
  if (!selectedCase) return;

  openedCaseId = caseId;

  setVisible("addCaseSection",   false);
  setVisible("caseListSection",  true);
  setVisible("filePanelSection", false);

  const user = getSessionUser();

  setText("diaryRegNo",        selectedCase.regNo);
  setText("diaryCaseNo",       selectedCase.caseNo);
  setText("diaryCaseType",     selectedCase.caseType);
  setText("diaryCourtName",    selectedCase.courtName || getCourtName());
  setText("diaryCourtFooter",  selectedCase.courtName || getCourtName());

  const parts = splitCaseTitle(selectedCase.caseTitle || "");
  setText("diaryPlaintiff", parts.plaintiff);
  setText("diaryDefendant", parts.defendant);

  if (user) {
    setText("diaryLawyerName", user.firstName + " " + user.lastName);
    setText("diaryOfficeName", user.officeName || "Advocate Office");
  }

  const diary = selectedCase.diary || {};
  setValue("diaryFilingDate",      diary.filingDate       || diary.dateFiled || "");
  setValue("diaryRegDate",         diary.registrationDate || "");
  setValue("diaryCounsel",         diary.counsel          || "");
  setValue("diaryCivilCriminal",   diary.civilCriminal    || "");
  setValue("diaryAppealGrievance", diary.appealGrievance  || "");
  setValue("diaryOppositeParty",   diary.oppositeParty    || "");
  setValue("diaryCaseResult",      diary.caseResult       || "");
  setValue("diaryDecisionDate",    diary.decisionDate     || "");
  setValue("diaryClientAddress",   diary.clientAddress    || "");

  renderProceedingRows(normalizeProceedingRows(diary.proceedings || []));

  const diarySection = document.getElementById("caseDiarySection");
  const msg          = document.getElementById("diarySaveMessage");

  if (msg) msg.textContent = "";

  if (diarySection) {
    diarySection.classList.remove("hidden");
    diarySection.scrollIntoView({ behavior: "smooth", block: "start" });
  }
}

function closeDiary() {
  setVisible("caseDiarySection", false);
  openedCaseId = null;
  showCaseList();
}


/* ── Save Diary ──────────────────────────────────────────────────────────── */

async function saveOpenedDiary(showSavedMessage) {
  if (!openedCaseId) return;

  const diary = {
    filingDate:       getValue("diaryFilingDate"),
    registrationDate: getValue("diaryRegDate"),
    counsel:          getValue("diaryCounsel"),
    civilCriminal:    getValue("diaryCivilCriminal"),
    appealGrievance:  getValue("diaryAppealGrievance"),
    oppositeParty:    getValue("diaryOppositeParty"),
    proceedings:      collectProceedingRows(),
    caseResult:       getValue("diaryCaseResult"),
    decisionDate:     getValue("diaryDecisionDate"),
    clientAddress:    getValue("diaryClientAddress")
  };

  try {
    await apiFetch("/api/cases/" + openedCaseId, {
      method: "PUT",
      body:   JSON.stringify({ diary })
    });

    invalidateCache();

    if (showSavedMessage) {
      const msg = document.getElementById("diarySaveMessage");
      if (msg) {
        msg.textContent = "Record saved successfully.";
        setTimeout(function () { if (msg) msg.textContent = ""; }, 2500);
      }
    }
  } catch (err) {
    alert("Error saving diary: " + err.message);
  }
}


/* ── Proceedings Table ───────────────────────────────────────────────────── */
/* Fixed 2-column x 12-row grid (24 entries max per case). Entries fill
   downward through column 1 (indexes 0-11) first, then column 2 (12-23). */

const PROCEEDING_ROWS_PER_COL = 12;
const PROCEEDING_MAX_ROWS     = 24;

function renderProceedingRows(rows) {
  const tbody = document.getElementById("diaryTableBody");
  if (!tbody) return;

  const padded = (rows || []).slice(0, PROCEEDING_MAX_ROWS);
  while (padded.length < PROCEEDING_MAX_ROWS) padded.push({ date: "", status: "" });

  let html = "";
  for (let r = 0; r < PROCEEDING_ROWS_PER_COL; r++) {
    const leftIdx  = r;
    const rightIdx = r + PROCEEDING_ROWS_PER_COL;
    const left     = padded[leftIdx];
    const right    = padded[rightIdx];
    html += "<tr>" +
      `<td><input type="date" data-idx="${leftIdx}" data-field="date"   value="${escapeAttribute(left.date   || "")}" /></td>` +
      `<td><input type="text" data-idx="${leftIdx}" data-field="status" value="${escapeAttribute(left.status || "")}" placeholder="Status / Proceedings" /></td>` +
      `<td><input type="date" data-idx="${rightIdx}" data-field="date"   value="${escapeAttribute(right.date   || "")}" /></td>` +
      `<td><input type="text" data-idx="${rightIdx}" data-field="status" value="${escapeAttribute(right.status || "")}" placeholder="Status / Proceedings" /></td>` +
    "</tr>";
  }

  tbody.innerHTML = html;
}

function collectProceedingRows() {
  const tbody = document.getElementById("diaryTableBody");
  if (!tbody) return [];

  const rows = [];
  for (let i = 0; i < PROCEEDING_MAX_ROWS; i++) {
    const d = tbody.querySelector("[data-idx='" + i + "'][data-field='date']");
    const s = tbody.querySelector("[data-idx='" + i + "'][data-field='status']");
    rows.push({ date: d ? d.value : "", status: s ? s.value.trim() : "" });
  }

  while (rows.length && !rows[rows.length - 1].date && !rows[rows.length - 1].status) {
    rows.pop();
  }

  return rows;
}


/* ── Password Confirmation (delete / destructive actions) ───────────────── */

function confirmWithPassword(message) {
  return new Promise(function (resolve) {
    const modal     = document.getElementById("passwordConfirmModal");
    const input     = document.getElementById("passwordConfirmInput");
    const errorEl   = document.getElementById("passwordConfirmError");
    const msgEl     = document.getElementById("passwordConfirmMessage");
    const submitBtn = document.getElementById("passwordConfirmSubmit");
    const cancelBtn = document.getElementById("passwordConfirmCancel");

    if (!modal || !input || !errorEl || !msgEl || !submitBtn || !cancelBtn) {
      alert("Could not open the password confirmation dialog. Action cancelled for safety.");
      resolve(false);
      return;
    }

    msgEl.textContent   = message || "Enter your login password to continue.";
    errorEl.textContent = "";
    input.value          = "";
    modal.classList.remove("hidden");
    input.focus();

    function cleanup(result) {
      modal.classList.add("hidden");
      submitBtn.removeEventListener("click", onSubmit);
      cancelBtn.removeEventListener("click", onCancel);
      input.removeEventListener("keydown", onKeydown);
      resolve(result);
    }

    async function onSubmit() {
      const password = input.value;
      if (!password) { errorEl.textContent = "Password is required."; return; }

      submitBtn.disabled    = true;
      submitBtn.textContent = "Checking...";
      try {
        await apiFetch("/api/auth/verify-password", {
          method: "POST",
          body:   JSON.stringify({ password })
        });
        cleanup(true);
      } catch (err) {
        errorEl.textContent = err.message || "Incorrect password.";
      } finally {
        submitBtn.disabled    = false;
        submitBtn.textContent = "Confirm";
      }
    }

    function onCancel() { cleanup(false); }

    function onKeydown(e) {
      if (e.key === "Enter")  onSubmit();
      if (e.key === "Escape") onCancel();
    }

    submitBtn.addEventListener("click", onSubmit);
    cancelBtn.addEventListener("click", onCancel);
    input.addEventListener("keydown", onKeydown);
  });
}


/* ── Utility ─────────────────────────────────────────────────────────────── */

function splitCaseTitle(title) {
  const patterns = [" vs. ", " vs ", " versus ", " VS ", " Vs "];
  for (let i = 0; i < patterns.length; i++) {
    const idx = title.toLowerCase().indexOf(patterns[i].toLowerCase());
    if (idx !== -1) {
      return {
        plaintiff: title.slice(0, idx).trim(),
        defendant: title.slice(idx + patterns[i].length).trim()
      };
    }
  }
  return { plaintiff: title, defendant: "" };
}

function normalizeProceedingRows(rows) {
  if (!rows || !rows.length) return [];
  return rows.map(function (r) {
    if ("status" in r) return { date: r.date || "", status: r.status || "" };
    let s = r.proceedings || "";
    if (r.remarks) s = s ? s + " | " + r.remarks : r.remarks;
    return { date: r.date || "", status: s };
  });
}

function getUniqueValues(arr) {
  return Array.from(new Set(arr.map(function (v) {
    return String(v || "").trim();
  }).filter(Boolean))).sort();
}

function getValue(id) {
  const el = document.getElementById(id);
  return el ? el.value.trim() : "";
}

function setValue(id, value) {
  const el = document.getElementById(id);
  if (el) el.value = value;
}

function setText(id, value) {
  const el = document.getElementById(id);
  if (el) el.textContent = value || "";
}

function formatDateTime(ds) {
  if (!ds) return "";
  const d = new Date(ds);
  if (isNaN(d)) return "";
  return d.toLocaleDateString("en-GB", { day: "2-digit", month: "short", year: "numeric" });
}

function escapeHTML(v) {
  return String(v)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#039;");
}

function escapeAttribute(v) { return escapeHTML(v); }

function clearMessages() {
  document.querySelectorAll(".error").forEach(function (el) { el.textContent = ""; });
  document.querySelectorAll(".message").forEach(function (el) {
    el.textContent = "";
    el.classList.remove("success", "error");
  });
}

function showError(id, msg) {
  const el = document.getElementById(id);
  if (el) el.textContent = msg;
}

function showMessage(id, msg, type) {
  const el = document.getElementById(id);
  if (el) { el.textContent = msg; el.classList.add(type); }
}

function hideBrokenImages() {
  document.querySelectorAll("img").forEach(function (img) {
    img.addEventListener("error", function () { img.style.display = "none"; });
  });
}


