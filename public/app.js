
const $ = id => document.getElementById(id);

const authView = $("authView");
const dashboardView = $("dashboardView");
const logoutBtn = $("logoutBtn");

// ========================================
// SESSION CONFIGURATION
// ========================================

const SESSION_TIMEOUT = 15 * 60 * 1000;
const HEARTBEAT_INTERVAL = 60 * 1000;
const RECENT_ACTIVITY_WINDOW = 60 * 1000;

let sessionTimer = null;
let heartbeatTimer = null;

let lastUserActivity = Date.now();

let sessionExpired = false;
let expirationInProgress = false;

let otpSubmitting = false;
let loginSubmitting = false;
let registerSubmitting = false;

// ========================================
// MALAYSIA TIME CONVERSION
// ========================================

function formatMalaysiaTime(value) {

  if (!value) return "-";

  const normalized = String(value).includes("T")
    ? String(value)
    : String(value).replace(" ", "T");

  const hasTimezone =
    /(?:Z|[+-]\d{2}:\d{2})$/i.test(normalized);

  const date = new Date(
    hasTimezone ? normalized : normalized + "Z"
  );

  if (Number.isNaN(date.getTime())) {
    return String(value);
  }

  return date.toLocaleString("en-MY", {
    timeZone: "Asia/Kuala_Lumpur",
    dateStyle: "medium",
    timeStyle: "short"
  });

}

// ========================================
// API REQUEST FUNCTION
// ========================================

async function api(url, options = {}) {

  const response = await fetch(url, {

    ...options,

    credentials: "same-origin",

    headers: {
      "Content-Type": "application/json",
      ...(options.headers || {})
    }

  });

  const data = await response.json().catch(() => ({}));

  if (!response.ok) {

    throw new Error(
      data.error || "Something went wrong."
    );

  }

  return data;

}

// ========================================
// PASSWORD SHOW / HIDE
// ========================================

document.querySelectorAll(".password-toggle").forEach(button => {

  button.addEventListener("click", () => {

    const wrapper = button.closest(".password-wrapper");
    const passwordInput = wrapper.querySelector("input");

    const isHidden = passwordInput.type === "password";

    passwordInput.type = isHidden ? "text" : "password";

    button.textContent = isHidden ? "Hide" : "Show";

    button.setAttribute(
      "aria-label",
      isHidden ? "Hide password" : "Show password"
    );

    button.setAttribute(
      "aria-pressed",
      String(isHidden)
    );

  });

});

// ========================================
// PASSWORD CONFIRMATION
// ========================================

const registerForm = $("register");

if (registerForm) {

  const passwordInput =
    registerForm.elements.namedItem("password");

  const confirmPasswordInput =
    registerForm.elements.namedItem("confirmPassword");

  const passwordMatchMessage =
    $("passwordMatchMessage");

  function checkPasswordMatch() {

    if (!confirmPasswordInput.value) {

      confirmPasswordInput.setCustomValidity("");

      if (passwordMatchMessage) {
        passwordMatchMessage.textContent = "";
      }

      return false;

    }

    const passwordsMatch =
      passwordInput.value === confirmPasswordInput.value;

    confirmPasswordInput.setCustomValidity(
      passwordsMatch ? "" : "Passwords do not match."
    );

    if (passwordMatchMessage) {

      passwordMatchMessage.textContent =
        passwordsMatch ? "" : "Passwords do not match.";

    }

    return passwordsMatch;

  }

  passwordInput.addEventListener(
    "input",
    checkPasswordMatch
  );

  confirmPasswordInput.addEventListener(
    "input",
    checkPasswordMatch
  );

}

// ========================================
// AUTHENTICATION VIEW
// ========================================

function showAuth(which) {

  stopSessionMonitor();

  ["loginForm", "registerForm", "otpForm"].forEach(id => {

    const form = $(id);

    if (form) {
      form.classList.toggle(
        "hidden",
        id !== which
      );
    }

  });

  authView.classList.remove("hidden");

  dashboardView.classList.add("hidden");

  logoutBtn.classList.add("hidden");

}

// ========================================
// MESSAGE DISPLAY
// ========================================

function showMessage(id, message, success = false) {

  const el = $(id);

  if (!el) return;

  el.textContent = message;

  el.classList.toggle("success", success);

}

// ========================================
// SESSION MONITOR
// ========================================

function stopSessionMonitor() {

  clearTimeout(sessionTimer);

  clearInterval(heartbeatTimer);

  sessionTimer = null;

  heartbeatTimer = null;

}

// ========================================
// EXPIRE USER SESSION
// ========================================

function expireSession() {

  if (sessionExpired || expirationInProgress) {
    return;
  }

  expirationInProgress = true;

  sessionExpired = true;

  stopSessionMonitor();

  api("/api/logout", {
    method: "POST"
  }).catch(() => {});

  showAuth("loginForm");

  showMessage(
    "loginMessage",
    "Your session has expired. Please sign in again."
  );

  expirationInProgress = false;

}

// ========================================
// RESET INACTIVITY TIMER
// ========================================

function resetSessionTimer() {

  if (
    sessionExpired ||
    dashboardView.classList.contains("hidden")
  ) {
    return;
  }

  lastUserActivity = Date.now();

  clearTimeout(sessionTimer);

  sessionTimer = setTimeout(() => {

    expireSession();

  }, SESSION_TIMEOUT);

}

// ========================================
// CHECK REMAINING SESSION TIME
// ========================================

function checkSessionTime() {

  if (
    sessionExpired ||
    dashboardView.classList.contains("hidden")
  ) {
    return;
  }

  const inactiveTime = Date.now() - lastUserActivity;

  if (inactiveTime >= SESSION_TIMEOUT) {

    expireSession();

    return;

  }

  clearTimeout(sessionTimer);

  const remainingTime = SESSION_TIMEOUT - inactiveTime;

  sessionTimer = setTimeout(() => {

    expireSession();

  }, remainingTime);

}

// ========================================
// SESSION HEARTBEAT
// ========================================

async function sendHeartbeat() {

  if (
    sessionExpired ||
    dashboardView.classList.contains("hidden")
  ) {
    return;
  }

  const inactiveTime = Date.now() - lastUserActivity;

  if (inactiveTime > RECENT_ACTIVITY_WINDOW) {
    return;
  }

  try {

    await api("/api/session/activity", {
      method: "POST",
      body: JSON.stringify({})
    });

  } catch (err) {

    expireSession();

  }

}

// ========================================
// START SESSION MONITOR
// ========================================

function startSessionMonitor() {

  sessionExpired = false;

  expirationInProgress = false;

  stopSessionMonitor();

  lastUserActivity = Date.now();

  resetSessionTimer();

  heartbeatTimer = setInterval(() => {

    sendHeartbeat();

  }, HEARTBEAT_INTERVAL);

}

// ========================================
// USER ACTIVITY DETECTION
// ========================================

const activityEvents = [
  "mousemove",
  "mousedown",
  "keydown",
  "touchstart",
  "scroll",
  "click",
  "pointerdown"
];

activityEvents.forEach(eventName => {

  document.addEventListener(eventName, () => {

    if (
      !sessionExpired &&
      !dashboardView.classList.contains("hidden")
    ) {

      resetSessionTimer();

    }

  }, { passive: true });

});

// ========================================
// BROWSER TAB VISIBILITY CHECK
// ========================================

document.addEventListener("visibilitychange", () => {

  if (
    !document.hidden &&
    !dashboardView.classList.contains("hidden")
  ) {

    checkSessionTime();

  }

});

// ========================================
// AUTHENTICATION NAVIGATION
// ========================================

$("showRegister").onclick = () => {

  showAuth("registerForm");

};

$("showLogin").onclick = () => {

  showAuth("loginForm");

};

$("cancelOtp").onclick = () => {

  showAuth("loginForm");

};

// ========================================
// USER REGISTRATION
// ========================================

$("register").addEventListener("submit", async e => {

  e.preventDefault();

  if (registerSubmitting) return;

  const formElement = e.currentTarget;

  const password =
    formElement.elements.namedItem("password").value;

  const confirmPassword =
    formElement.elements.namedItem("confirmPassword").value;

  // Check whether both passwords match.
  if (password !== confirmPassword) {

    showMessage(
      "registerMessage",
      "Passwords do not match. Please try again."
    );

    formElement.elements.namedItem("confirmPassword").focus();

    return;

  }

  // Check minimum password length.
  if (password.length < 10) {

    showMessage(
      "registerMessage",
      "Password must contain at least 10 characters."
    );

    return;

  }

  registerSubmitting = true;

  const button = formElement.querySelector(
    'button[type="submit"]'
  );

  if (button) {
    button.disabled = true;
    button.textContent = "Creating Account...";
  }

  showMessage("registerMessage", "");

  try {

    // Collect registration information.
    const formData = Object.fromEntries(
      new FormData(formElement)
    );

    // Remove confirmation password.
    // Only the actual password is sent to the server.
    delete formData.confirmPassword;

    const result = await api("/api/register", {

      method: "POST",

      body: JSON.stringify(formData)

    });

    formElement.reset();

    showAuth("loginForm");

    showMessage(
      "loginMessage",
      result.message,
      true
    );

  } catch (err) {

    showMessage(
      "registerMessage",
      err.message
    );

  } finally {

    registerSubmitting = false;

    if (button) {
      button.disabled = false;
      button.textContent = "Create account →";
    }

  }

});

// ========================================
// USER LOGIN
// ========================================

$("login").addEventListener("submit", async e => {

  e.preventDefault();

  if (loginSubmitting) return;

  const formElement = e.currentTarget;

  loginSubmitting = true;

  const button = formElement.querySelector(
    'button[type="submit"]'
  );

  if (button) {
    button.disabled = true;
    button.textContent = "Signing In...";
  }

  showMessage("loginMessage", "");

  showMessage("otpMessage", "");

  try {

    const formData = Object.fromEntries(
      new FormData(formElement)
    );

    const result = await api("/api/login", {

      method: "POST",

      body: JSON.stringify(formData)

    });

    if (result.requiresOtp) {

      showAuth("otpForm");

      showMessage(
        "otpMessage",
        "New device detected. A verification code has been sent to your registered email address."
      );

    } else {

      await loadDashboard();

    }

  } catch (err) {

    showMessage(
      "loginMessage",
      err.message
    );

  } finally {

    loginSubmitting = false;

    if (button) {
      button.disabled = false;
      button.textContent = "Continue securely →";
    }

  }

});

// ========================================
// OTP VERIFICATION
// ========================================

$("verify").addEventListener("submit", async e => {

  e.preventDefault();

  if (otpSubmitting) return;

  const formElement = e.currentTarget;

  const button = formElement.querySelector(
    'button[type="submit"]'
  );

  otpSubmitting = true;

  if (button) {
    button.disabled = true;
    button.textContent = "Verifying...";
  }

  showMessage("otpMessage", "");

  try {

    const formData = new FormData(formElement);

    const otp = String(
      formData.get("otp") || ""
    ).trim();

    const trustDevice =
      formData.get("trustDevice") === "on";

    if (!/^\d{6}$/.test(otp)) {

      throw new Error(
        "Please enter a valid 6-digit verification code."
      );

    }

    await api("/api/verify-otp", {

      method: "POST",

      body: JSON.stringify({
        otp: otp,
        trustDevice: trustDevice
      })

    });

    formElement.reset();

    showMessage("otpMessage", "");

    await loadDashboard();

  } catch (err) {

    showMessage(
      "otpMessage",
      err.message
    );

  } finally {

    otpSubmitting = false;

    if (button) {
      button.disabled = false;
      button.textContent = "Verify identity →";
    }

  }

});

// ========================================
// LOAD DASHBOARD
// ========================================

async function loadDashboard() {

  try {

    const data = await api("/api/me");

    $("userName").textContent =
      data.user.name.split(" ")[0];

    $("deviceCount").textContent =
      data.devices.length;

    // TRUSTED DEVICE MANAGEMENT

    $("deviceList").innerHTML = data.devices.length

      ? data.devices.map(device => `

        <div class="device-item">

          <div class="device-info">

            <div class="device-icon">▣</div>

            <div>

              <strong>
                ${escapeHtml(device.device_name)}
              </strong>

              <small>

                Last seen

                ${escapeHtml(
                  device.last_seen_malaysia ||
                  formatMalaysiaTime(device.last_seen)
                )}

                · Added

                ${escapeHtml(
                  device.created_at_malaysia ||
                  formatMalaysiaTime(device.created_at)
                )}

              </small>

            </div>

          </div>

          <button
            class="remove-btn"
            data-remove="${device.id}"
          >
            Remove
          </button>

        </div>

      `).join("")

      : `

        <div class="empty-state">

          No trusted devices yet. Complete MFA and select
          "Trust this device" during sign-in.

        </div>

      `;

    // SECURITY ACTIVITY

    $("eventList").innerHTML = data.events.length

      ? data.events.map(event => {

        const cls = event.result === "Denied"

          ? "denied"

          : event.result === "Challenge"

            ? "challenge"

            : "";

        return `

          <tr>

            <td>
              ${escapeHtml(event.device_name)}
            </td>

            <td>

              <span class="result-pill ${cls}">

                ${escapeHtml(event.result)}

              </span>

            </td>

            <td>
              ${escapeHtml(event.reason)}
            </td>

            <td>

              ${escapeHtml(
                event.created_at_malaysia ||
                formatMalaysiaTime(event.created_at)
              )}

            </td>

          </tr>

        `;

      }).join("")

      : `

        <tr>
          <td colspan="4">No activity yet.</td>
        </tr>

      `;

    // REMOVE TRUSTED DEVICE

    document.querySelectorAll("[data-remove]").forEach(btn => {

      btn.onclick = async () => {

        if (!confirm(
          "Remove this trusted device? It will need OTP verification next time."
        )) {
          return;
        }

        try {

          await api(
            "/api/devices/" + btn.dataset.remove,
            {
              method: "DELETE"
            }
          );

          await loadDashboard();

        } catch (err) {

          if (
            err.message.toLowerCase().includes("session") ||
            err.message.toLowerCase().includes("sign in")
          ) {

            expireSession();

          } else {

            alert(err.message);

          }

        }

      };

    });

    // DISPLAY DASHBOARD

    authView.classList.add("hidden");

    dashboardView.classList.remove("hidden");

    logoutBtn.classList.remove("hidden");

    startSessionMonitor();

  } catch (err) {

    showAuth("loginForm");

    if (
      err.message.toLowerCase().includes("session") ||
      err.message.toLowerCase().includes("sign in")
    ) {

      showMessage(
        "loginMessage",
        "Your session has expired. Please sign in again."
      );

    }

  }

}

// ========================================
// HTML ESCAPING
// ========================================

function escapeHtml(value) {

  return String(value ?? "").replace(/[&<>"']/g, ch => ({

    "&": "&amp;",
    "<": "&lt;",
    ">": "&gt;",
    '"': "&quot;",
    "'": "&#39;"

  }[ch]));

}

// ========================================
// USER LOGOUT
// ========================================

logoutBtn.onclick = async () => {

  stopSessionMonitor();

  sessionExpired = true;

  try {

    await api("/api/logout", {
      method: "POST"
    });

  } catch (err) {

    console.error("Logout error:", err);

  } finally {

    showAuth("loginForm");

    showMessage(
      "loginMessage",
      "You have been signed out.",
      true
    );

  }

};

// ========================================
// INITIAL DASHBOARD CHECK
// ========================================

loadDashboard();

// ========================================
// BROWSER BACK/FORWARD CACHE PROTECTION
// ========================================

window.addEventListener("pageshow", event => {

  if (event.persisted) {

    loadDashboard();

  }

});
