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

  const passwordInput = $("#passwordInput");
  const checksList = $("#passwordChecks");
  function assessPassword(value) {
    const checks = [
      value.length >= 12,
      /[a-z]/.test(value) && /[A-Z]/.test(value),
      /\d/.test(value) && /[^A-Za-z0-9]/.test(value),
      value.length > 0 && !/(.)\1{2,}/.test(value) && !/password|123456|qwerty|letmein/i.test(value)
    ];
    [...checksList.children].forEach((item,index) => item.classList.toggle("pass", checks[index]));
    const score = checks.filter(Boolean).length;
    const labels = ["Very weak","Weak","Fair","Good","Stronger"];
    $("#strengthLabel").textContent = value ? labels[score] : "Not checked";
    $("#strengthScore").textContent = value ? score + " / 4 checks" : "—";
    $("#strengthBar").style.width = value ? (score / 4 * 100) + "%" : "0%";
    $("#strengthBar").style.background = score < 2 ? "#ff7777" : score < 4 ? "#ffb86b" : "#48d6a0";
  }
  passwordInput.addEventListener("input", () => assessPassword(passwordInput.value));
  $("#togglePassword").addEventListener("click", () => {
    const show = passwordInput.type === "password";
    passwordInput.type = show ? "text" : "password";
    $("#togglePassword").textContent = show ? "Hide" : "Show";
    $("#togglePassword").setAttribute("aria-label", show ? "Hide password" : "Show password");
  });

  const lengthInput = $("#passwordLength");
  lengthInput.addEventListener("input", () => { $("#lengthValue").textContent = lengthInput.value; });
  const alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!@#$%^&*()-_=+";
  function generateSecurePassword(length) {
    if (!window.crypto || !window.crypto.getRandomValues) throw new Error("Secure random generation is not available in this browser.");
    const bytes = new Uint32Array(length);
    window.crypto.getRandomValues(bytes);
    return Array.from(bytes, (number) => alphabet[number % alphabet.length]).join("");
  }
  $("#generatePassword").addEventListener("click", () => {
    try {
      $("#generatedPassword").textContent = generateSecurePassword(Number(lengthInput.value));
      $("#generatorFeedback").textContent = "New password generated on this device.";
    } catch (error) {
      $("#generatorFeedback").textContent = error.message;
    }
  });
  $("#copyPassword").addEventListener("click", async () => {
    const value = $("#generatedPassword").textContent;
    if (!value || value === "Select Generate password") {
      $("#generatorFeedback").textContent = "Generate a password first.";
      return;
    }
    try {
      await navigator.clipboard.writeText(value);
      $("#generatorFeedback").textContent = "Copied to clipboard.";
    } catch {
      $("#generatorFeedback").textContent = "Clipboard access was blocked. Select and copy the password manually.";
    }
  });
})();