/*
 * PROPOSED replacement for platform/app.js (Priority 1). Not integrated.
 *
 * Everything above the "Password tools" section is the existing app.js logic,
 * unchanged apart from indentation. The password section now delegates to
 * window.NexaPasswordCore (platform/password-core.js), which must be loaded
 * first: <script src="password-core.js" defer></script> before app.js.
 *
 * Review tip (indentation differs from the original, so ignore whitespace):
 *   git diff --no-index -w platform/app.js platform/app.proposed.js
 */
(() => {
  "use strict";
  const $ = (selector) => document.querySelector(selector);
  const views = ["overview", "security", "learning", "ai", "resources"];
  const labels = {overview:"Overview",security:"Security tools",learning:"Learning centre",ai:"AI lab",resources:"Resources"};

  function showView(name) {
    if (!views.includes(name)) return;
    document.querySelectorAll(".view").forEach((view) => view.classList.toggle("active", view.id === "view-" + name));
    document.querySelectorAll(".nav-link").forEach((button) => button.classList.toggle("active", button.dataset.view === name));
    $("#currentSection").textContent = labels[name];
    $("#sidebar").classList.remove("open");
    $("#mobileMenu").setAttribute("aria-expanded", "false");
    window.scrollTo({top:0,behavior:"smooth"});
  }

  document.querySelectorAll("[data-view]").forEach((button) => button.addEventListener("click", () => showView(button.dataset.view)));
  document.querySelectorAll("[data-open]").forEach((button) => button.addEventListener("click", () => showView(button.dataset.open)));

  $("#mobileMenu").addEventListener("click", () => {
    const open = $("#sidebar").classList.toggle("open");
    $("#mobileMenu").setAttribute("aria-expanded", String(open));
  });

  $("#todayDate").textContent = new Intl.DateTimeFormat(undefined,{weekday:"short",month:"short",day:"numeric"}).format(new Date());

  const lessonIds = ["passwords","phishing","updates"];
  const storageKey = "nexasecure-learning-progress-v1";

  function getProgress() {
    try {
      const saved = JSON.parse(localStorage.getItem(storageKey) || "[]");
      return Array.isArray(saved) ? saved.filter((id) => lessonIds.includes(id)) : [];
    } catch { return []; }
  }

  function updateProgress() {
    const completed = getProgress();
    const count = completed.length;
    $("#completedCount").textContent = String(count);
    $("#progressBar").style.width = (count / lessonIds.length * 100) + "%";
    $("#progressText").textContent = count + " of " + lessonIds.length + " modules completed";
    document.querySelectorAll("[data-lesson]").forEach((checkbox) => { checkbox.checked = completed.includes(checkbox.dataset.lesson); });
  }

  document.querySelectorAll("[data-lesson]").forEach((checkbox) => checkbox.addEventListener("change", () => {
    const completed = new Set(getProgress());
    checkbox.checked ? completed.add(checkbox.dataset.lesson) : completed.delete(checkbox.dataset.lesson);
    try { localStorage.setItem(storageKey, JSON.stringify([...completed])); } catch {}
    updateProgress();
  }));

  updateProgress();

  /* ==================================================================== *
   * Password tools (CHANGED)
   *
   * Privacy: nothing typed into the checker, and nothing generated, is sent
   * anywhere or written to localStorage / sessionStorage / cookies. Values
   * live only in the two input/output elements and are cleared when the page
   * is hidden or navigated away from. The learning-progress key above is the
   * only thing this page stores, and it holds lesson ids only.
   * ==================================================================== */

  const core = window.NexaPasswordCore;
  const passwordInput = $("#passwordInput");
  const toggleButton = $("#togglePassword");
  const lengthInput = $("#passwordLength");
  const generatedOutput = $("#generatedPassword");
  const generatorFeedback = $("#generatorFeedback");
  const GENERATED_PLACEHOLDER = "Select Generate password";

  function disablePasswordTools(message) {
    ["#passwordInput", "#togglePassword", "#passwordLength", "#generatePassword", "#copyPassword"].forEach((selector) => {
      const element = $(selector);
      if (element) element.disabled = true;
    });
    generatorFeedback.textContent = message;
  }

  if (!core) {
    // password-core.js failed to load (blocked, 404, offline cache): fail closed and say so.
    disablePasswordTools("Password tools could not be loaded. Please reload the page.");
  } else {
    initPasswordTools();
  }

  function initPasswordTools() {
    const checksList = $("#passwordChecks");
    const strengthBar = $("#strengthBar");
    const BAR_COLORS = ["#ff7777", "#ff7777", "#ffb86b", "#48d6a0", "#48d6a0"];

    // Hardening applied from script so the HTML needs only the extra <script> tag.
    passwordInput.maxLength = core.MAX_ANALYSIS_LENGTH;
    passwordInput.setAttribute("autocomplete", "off");
    passwordInput.setAttribute("autocapitalize", "off");
    passwordInput.setAttribute("autocorrect", "off");
    passwordInput.setAttribute("spellcheck", "false");

    // Findings text (created here so index.html does not need a new element).
    const findingsEl = document.createElement("p");
    findingsEl.className = "fine-print";
    findingsEl.id = "passwordFindings";
    findingsEl.setAttribute("aria-live", "polite");
    checksList.insertAdjacentElement("afterend", findingsEl);

    let findingsTimer = 0;
    function showFindings(findings) {
      // Debounced so screen readers are not interrupted on every keystroke.
      window.clearTimeout(findingsTimer);
      findingsTimer = window.setTimeout(() => {
        findingsEl.textContent = findings.map((finding) => finding.message).join(" ");
      }, 400);
    }

    function renderAssessment(result) {
      [...checksList.children].forEach((item, index) => item.classList.toggle("pass", Boolean(result.checks[index])));
      $("#strengthLabel").textContent = result.label;
      $("#strengthScore").textContent = result.empty ? "—" : result.passed + " / 4 checks";
      strengthBar.style.width = (result.score / 4 * 100) + "%";
      strengthBar.style.background = BAR_COLORS[result.score];
      showFindings(result.findings);
    }

    function checkPasswordInput() {
      renderAssessment(core.assessPassword(passwordInput.value));
    }

    passwordInput.addEventListener("input", checkPasswordInput);

    toggleButton.addEventListener("click", () => {
      const show = passwordInput.type === "password";
      passwordInput.type = show ? "text" : "password";
      toggleButton.textContent = show ? "Hide" : "Show";
      toggleButton.setAttribute("aria-label", show ? "Hide password" : "Show password");
    });

    lengthInput.addEventListener("input", () => { $("#lengthValue").textContent = lengthInput.value; });

    $("#generatePassword").addEventListener("click", () => {
      try {
        generatedOutput.textContent = core.generatePassword(Number(lengthInput.value));
        generatorFeedback.textContent = "New password generated on this device.";
      } catch (error) {
        // Core error messages are fixed strings and never contain password data.
        generatorFeedback.textContent = error.message;
      }
    });

    $("#copyPassword").addEventListener("click", async () => {
      const value = generatedOutput.textContent;
      if (!value || value === GENERATED_PLACEHOLDER) {
        generatorFeedback.textContent = "Generate a password first.";
        return;
      }
      try {
        await navigator.clipboard.writeText(value);
        generatorFeedback.textContent = "Copied to clipboard.";
      } catch {
        generatorFeedback.textContent = "Clipboard access was blocked. Select and copy the password manually.";
      }
    });

    // Clear sensitive values when the page is hidden or put into the back/forward cache.
    function clearSensitiveFields() {
      passwordInput.value = "";
      passwordInput.type = "password";
      toggleButton.textContent = "Show";
      toggleButton.setAttribute("aria-label", "Show password");
      generatedOutput.textContent = GENERATED_PLACEHOLDER;
      generatorFeedback.textContent = "";
      window.clearTimeout(findingsTimer);
      findingsEl.textContent = "";
      renderAssessment(core.assessPassword(""));
    }
    window.addEventListener("pagehide", clearSensitiveFields);
    document.addEventListener("visibilitychange", () => {
      if (document.hidden) clearSensitiveFields();
    });

    checkPasswordInput();
  }
})();