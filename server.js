
console.log("CloudAuth: server.js is starting...");

process.on("uncaughtException", (error) => {
  console.error("FATAL STARTUP ERROR:", error);
  process.exit(1);
});

process.on("unhandledRejection", (reason) => {
  console.error("UNHANDLED REJECTION:", reason);
  process.exit(1);
});

require("dotenv").config();

const express = require("express");
const session = require("express-session");
const SQLiteStore = require("connect-sqlite3")(session);
const Database = require("better-sqlite3");
const bcrypt = require("bcryptjs");
const crypto = require("crypto");
const helmet = require("helmet");
const rateLimit = require("express-rate-limit");
const { Resend } = require("resend");
const path = require("path");
const fs = require("fs");

console.log("CloudAuth: dependencies loaded");

// ========================================
// CONFIGURATION
// ========================================

const app = express();

app.set("trust proxy", 1);

const PORT = Number(process.env.PORT) || 3000;
const IS_PRODUCTION = process.env.NODE_ENV === "production";
const TIME_ZONE = "Asia/Kuala_Lumpur";

const SESSION_TIMEOUT = 15 * 60 * 1000;
const OTP_TIMEOUT = 5 * 60 * 1000;
const TRUSTED_DEVICE_TIMEOUT = 90 * 24 * 60 * 60 * 1000;

const SESSION_SECRET = process.env.SESSION_SECRET;

if (
  IS_PRODUCTION &&
  (!SESSION_SECRET || SESSION_SECRET.length < 32)
) {
  throw new Error(
    "Production requires SESSION_SECRET with at least 32 characters."
  );
}

if (!SESSION_SECRET || SESSION_SECRET.length < 32) {
  console.warn(
    "WARNING: SESSION_SECRET is missing or shorter than 32 characters."
  );
}

const ACTIVE_SESSION_SECRET =
  SESSION_SECRET || "development-only-change-this-secret";

console.log("CloudAuth: NODE_ENV =", process.env.NODE_ENV || "development");
console.log("CloudAuth: PORT =", PORT);
console.log("CloudAuth: production =", IS_PRODUCTION);

// ========================================
// DATA DIRECTORY
// ========================================

const dataDir = process.env.DATA_DIR || path.join(__dirname, "data");

fs.mkdirSync(dataDir, { recursive: true });

// Check that the application can write to its data directory.
fs.accessSync(dataDir, fs.constants.R_OK | fs.constants.W_OK);

console.log("CloudAuth: data directory ready");

// ========================================
// DATABASE
// ========================================

console.log("CloudAuth: connecting to database...");

const db = new Database(
  path.join(dataDir, "cloudauth.sqlite")
);

db.pragma("foreign_keys = ON");

console.log("CloudAuth: SQLite database connected");

// ========================================
// DATABASE TABLES
// ========================================

db.exec(`
  CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    email TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
  );

  CREATE TABLE IF NOT EXISTS trusted_devices (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL,
    token_hash TEXT NOT NULL UNIQUE,
    device_name TEXT NOT NULL,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    last_seen TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
  );

  CREATE TABLE IF NOT EXISTS login_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER,
    email TEXT NOT NULL,
    device_name TEXT NOT NULL,
    result TEXT NOT NULL,
    reason TEXT NOT NULL,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE SET NULL
  );
`);

console.log("CloudAuth: database tables ready");

// ========================================
// RESEND EMAIL SERVICE
// ========================================

let resendClient = null;

function getResendClient() {
  if (!process.env.RESEND_API_KEY) {
    throw new Error("RESEND_API_KEY is not configured.");
  }

  if (!resendClient) {
    resendClient = new Resend(process.env.RESEND_API_KEY);
  }

  return resendClient;
}

async function sendOtpEmail(recipient, otp) {
  const emailFrom = process.env.EMAIL_FROM;

  if (!emailFrom) {
    throw new Error("EMAIL_FROM is not configured.");
  }

  const resend = getResendClient();

  const { data, error } = await resend.emails.send({
    from: emailFrom,
    to: [recipient],
    subject: "Your CloudAuth verification code",

    text:
      `Your CloudAuth verification code is ${otp}. ` +
      "It expires in 5 minutes. If you did not attempt to sign in, ignore this email.",

    html: `
      <div style="font-family:Arial,sans-serif;max-width:520px;margin:24px auto;padding:28px;border:1px solid #e5e7eb;border-radius:14px;color:#172033">
        <h2>CloudAuth Security</h2>

        <p>We detected a sign-in from a new or unrecognised device.</p>

        <p>Your six-digit verification code is:</p>

        <div style="margin:24px 0;padding:18px;text-align:center;background:#f3f4f6;border-radius:10px;font-size:32px;font-weight:700;letter-spacing:9px">
          ${otp}
        </div>

        <p>This code expires in <strong>5 minutes</strong>.</p>

        <p>If you did not attempt to sign in, ignore this email.</p>

        <hr style="border:0;border-top:1px solid #e5e7eb">

        <small style="color:#6b7280">
          CloudAuth - Adaptive Authentication for BYOD and Cloud Environments
        </small>
      </div>
    `
  });

  if (error) {
    throw new Error(error.message || "Resend email delivery failed.");
  }

  return data;
}

// ========================================
// TIME FORMATTER
// ========================================

function formatMalaysiaTime(value) {
  if (!value) return null;

  const normalized = String(value).includes("T")
    ? String(value)
    : String(value).replace(" ", "T");

  const hasTimezone =
    /(?:Z|[+-]\d{2}:\d{2})$/i.test(normalized);

  const date = new Date(
    hasTimezone ? normalized : normalized + "Z"
  );

  if (Number.isNaN(date.getTime())) {
    return null;
  }

  return date.toLocaleString("en-MY", {
    timeZone: TIME_ZONE,
    dateStyle: "medium",
    timeStyle: "short"
  });
}

// ========================================
// SECURITY MIDDLEWARE
// ========================================

app.use(helmet({
  contentSecurityPolicy: {
    directives: {
      defaultSrc: ["'self'"],
      styleSrc: [
        "'self'",
        "'unsafe-inline'",
        "https://fonts.googleapis.com"
      ],
      fontSrc: [
        "'self'",
        "https://fonts.gstatic.com"
      ],
      scriptSrc: ["'self'"],
      imgSrc: ["'self'", "data:"],
      connectSrc: ["'self'"]
    }
  }
}));

app.use(express.json({ limit: "20kb" }));

app.use(express.urlencoded({
  extended: false,
  limit: "20kb"
}));

// ========================================
// SESSION STORE
// ========================================

console.log("CloudAuth: configuring session store...");

app.use(session({
  store: new SQLiteStore({
    db: "sessions.sqlite",
    dir: dataDir
  }),

  secret: ACTIVE_SESSION_SECRET,
  resave: false,
  saveUninitialized: false,
  rolling: true,

  name: "cloudauth.sid",

  cookie: {
    httpOnly: true,
    secure: IS_PRODUCTION,
    sameSite: "lax",
    maxAge: SESSION_TIMEOUT,
    path: "/"
  }
}));

console.log("CloudAuth: session store configured");

// ========================================
// NO-CACHE MIDDLEWARE
// ========================================

app.use((req, res, next) => {
  res.set("Cache-Control", "no-store, no-cache, must-revalidate, private");
  res.set("Pragma", "no-cache");
  res.set("Expires", "0");
  next();
});

// ========================================
// HEALTH CHECK
// ========================================

app.get("/health", (req, res) => {
  res.status(200).json({
    status: "OK",
    application: "CloudAuth",
    port: PORT,
    timeZone: TIME_ZONE
  });
});

// ========================================
// STATIC FILES
// ========================================

app.use(express.static(path.join(__dirname, "public")));

// ========================================
// RATE LIMITER
// ========================================

const authLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 10,
  standardHeaders: "draft-7",
  legacyHeaders: false,
  message: {
    error: "Too many attempts. Please try again in 15 minutes."
  }
});

// ========================================
// HELPER FUNCTIONS
// ========================================

function hashToken(value) {
  return crypto
    .createHash("sha256")
    .update(value)
    .digest("hex");
}

function deviceLabel(req) {
  const ua = req.get("user-agent") || "";

  if (/Android/i.test(ua)) return "Android device";
  if (/iPhone|iPad/i.test(ua)) return "iOS device";
  if (/Windows/i.test(ua)) return "Windows device";
  if (/Macintosh|Mac OS/i.test(ua)) return "Mac device";
  if (/Linux/i.test(ua)) return "Linux device";

  return "Unknown device";
}

function logEvent(userId, email, device, result, reason) {
  db.prepare(`
    INSERT INTO login_events
      (user_id, email, device_name, result, reason)
    VALUES (?, ?, ?, ?, ?)
  `).run(
    userId || null,
    email || "unknown",
    device || "Unknown device",
    result,
    reason
  );
}

function clearSessionCookie(res) {
  res.clearCookie("cloudauth.sid", {
    httpOnly: true,
    secure: IS_PRODUCTION,
    sameSite: "lax",
    path: "/"
  });
}

function expireSession(req, res) {
  if (!req.session) {
    clearSessionCookie(res);

    return res.status(401).json({
      error: "Your session has expired. Please sign in again."
    });
  }

  req.session.destroy((err) => {
    if (err) console.error("Session destruction error:", err);

    clearSessionCookie(res);

    return res.status(401).json({
      error: "Your session has expired. Please sign in again."
    });
  });
}

// ========================================
// AUTHENTICATION MIDDLEWARE
// ========================================

function requireAuth(req, res, next) {
  if (!req.session || !req.session.user) {
    return res.status(401).json({
      error: "Please sign in again."
    });
  }

  const lastActivity = req.session.lastActivityAt;

  if (
    !lastActivity ||
    Date.now() - lastActivity >= SESSION_TIMEOUT
  ) {
    return expireSession(req, res);
  }

  req.session.lastActivityAt = Date.now();

  next();
}

// ========================================
// SESSION ACTIVITY
// ========================================

app.post(
  "/api/session/activity",
  requireAuth,
  (req, res) => {
    res.json({
      active: true,
      sessionExpiresInMinutes: 15
    });
  }
);

// ========================================
// REGISTRATION
// ========================================

app.post("/api/register", authLimiter, async (req, res) => {
  const name = String(req.body.name || "").trim();
  const email = String(req.body.email || "").trim().toLowerCase();
  const password = String(req.body.password || "");

  if (name.length < 2 || name.length > 60) {
    return res.status(400).json({
      error: "Name must contain 2-60 characters."
    });
  }

  if (
    !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) ||
    email.length > 150
  ) {
    return res.status(400).json({
      error: "Enter a valid email address."
    });
  }

  if (password.length < 10 || password.length > 72) {
    return res.status(400).json({
      error: "Password must contain 10-72 characters."
    });
  }

  if (!/[A-Za-z]/.test(password) || !/[0-9]/.test(password)) {
    return res.status(400).json({
      error: "Use a password containing letters and numbers."
    });
  }

  try {
    const passwordHash = await bcrypt.hash(password, 12);

    const result = db.prepare(`
      INSERT INTO users (name, email, password_hash)
      VALUES (?, ?, ?)
    `).run(name, email, passwordHash);

    return res.status(201).json({
      message: "Account created. You can now sign in.",
      userId: result.lastInsertRowid
    });

  } catch (error) {
    if (String(error.code).includes("SQLITE_CONSTRAINT")) {
      return res.status(409).json({
        error: "An account with this email already exists."
      });
    }

    console.error("Registration error:", error);

    return res.status(500).json({
      error: "Could not create account."
    });
  }
});

// ========================================
// LOGIN
// ========================================

app.post("/api/login", authLimiter, async (req, res) => {
  const email = String(req.body.email || "").trim().toLowerCase();
  const password = String(req.body.password || "");
  const device = deviceLabel(req);

  try {
    const user = db.prepare(
      "SELECT * FROM users WHERE email = ?"
    ).get(email);

    if (
      !user ||
      !(await bcrypt.compare(password, user.password_hash))
    ) {
      logEvent(
        user?.id,
        email,
        device,
        "Denied",
        "Invalid credentials"
      );

      return res.status(401).json({
        error: "Incorrect email or password."
      });
    }

    // Check trusted-device cookie.
    const cookieHeader = req.headers.cookie || "";
    const match = cookieHeader.match(
      /(?:^|;\s*)cloudauth_device=([^;]+)/
    );

    let deviceToken = "";

    try {
      deviceToken = match ? decodeURIComponent(match[1]) : "";
    } catch {
      deviceToken = "";
    }

    const tokenHash = deviceToken
      ? hashToken(deviceToken)
      : "";

    const trusted = tokenHash
      ? db.prepare(`
          SELECT id
          FROM trusted_devices
          WHERE user_id = ? AND token_hash = ?
        `).get(user.id, tokenHash)
      : null;

    // Recognised device: no OTP required.
    if (trusted) {
      db.prepare(`
        UPDATE trusted_devices
        SET last_seen = CURRENT_TIMESTAMP
        WHERE user_id = ? AND token_hash = ?
      `).run(user.id, tokenHash);

      return req.session.regenerate((err) => {
        if (err) {
          console.error("Session regeneration error:", err);

          return res.status(500).json({
            error: "Could not start secure session."
          });
        }

        req.session.user = {
          id: user.id,
          name: user.name,
          email: user.email
        };

        req.session.lastActivityAt = Date.now();

        req.session.save((saveError) => {
          if (saveError) {
            console.error("Session save error:", saveError);

            return res.status(500).json({
              error: "Could not save session."
            });
          }

          logEvent(
            user.id,
            email,
            device,
            "Allowed",
            "Recognised trusted device"
          );

          return res.json({
            authenticated: true,
            message: "Trusted device recognised."
          });
        });
      });
    }

    // New device: create OTP challenge.
    req.session.pendingUser = {
      id: user.id,
      name: user.name,
      email: user.email
    };

    req.session.pendingDevice = device;

    req.session.otp = crypto.randomInt(100000, 1000000).toString();
    req.session.otpExpires = Date.now() + OTP_TIMEOUT;
    req.session.otpAttempts = 0;

    const otp = req.session.otp;

    req.session.save(async (saveError) => {
      if (saveError) {
        console.error("OTP session save error:", saveError);

        return res.status(500).json({
          error: "Could not create verification session."
        });
      }

      try {
        await sendOtpEmail(user.email, otp);

        logEvent(
          user.id,
          email,
          device,
          "Challenge",
          "New or unrecognised device; email OTP sent"
        );

        return res.json({
          requiresOtp: true,
          message: "A verification code has been sent to your registered email address."
        });

      } catch (emailError) {
        console.error("OTP email delivery failed:", emailError);

        return req.session.destroy(() => {
          clearSessionCookie(res);

          return res.status(503).json({
            error: "We could not send the verification email. Please try again later."
          });
        });
      }
    });

  } catch (error) {
    console.error("Login error:", error);

    return res.status(500).json({
      error: "An error occurred during login."
    });
  }
});

// ========================================
// OTP VERIFICATION
// ========================================

app.post("/api/verify-otp", authLimiter, (req, res) => {
  if (
    !req.session ||
    !req.session.pendingUser ||
    !req.session.otp
  ) {
    return res.status(400).json({
      error: "No active verification. Please sign in again."
    });
  }

  const supplied = String(req.body.otp || "");

  // Check expiration.
  if (Date.now() > req.session.otpExpires) {
    delete req.session.otp;
    delete req.session.otpExpires;
    delete req.session.otpAttempts;
    delete req.session.pendingUser;
    delete req.session.pendingDevice;

    return req.session.save(() => {
      res.status(400).json({
        error: "OTP expired. Please sign in again."
      });
    });
  }

  // Check OTP.
  if (
    !/^\d{6}$/.test(supplied) ||
    supplied !== req.session.otp
  ) {
    req.session.otpAttempts =
      (req.session.otpAttempts || 0) + 1;

    logEvent(
      req.session.pendingUser.id,
      req.session.pendingUser.email,
      req.session.pendingDevice,
      "Denied",
      "Invalid OTP"
    );

    if (req.session.otpAttempts >= 5) {
      delete req.session.otp;
      delete req.session.otpExpires;
      delete req.session.otpAttempts;
      delete req.session.pendingUser;
      delete req.session.pendingDevice;

      return req.session.save(() => {
        res.status(429).json({
          error: "Too many incorrect codes. Please sign in again."
        });
      });
    }

    return req.session.save(() => {
      res.status(401).json({
        error: "Incorrect verification code. Please try again."
      });
    });
  }

  const user = req.session.pendingUser;
  const device = req.session.pendingDevice;
  const trustDevice = req.body.trustDevice === true;

  // Regenerate session after successful MFA.
  req.session.regenerate((err) => {
    if (err) {
      console.error("Session regeneration error:", err);

      return res.status(500).json({
        error: "Could not start secure session."
      });
    }

    req.session.user = user;
    req.session.lastActivityAt = Date.now();

    req.session.save((saveError) => {
      if (saveError) {
        console.error("Session save error:", saveError);

        return res.status(500).json({
          error: "Could not save session."
        });
      }

      try {
        // Register trusted device when selected.
        if (trustDevice) {
          const token = crypto.randomBytes(32).toString("hex");

          db.prepare(`
            INSERT INTO trusted_devices
              (user_id, token_hash, device_name)
            VALUES (?, ?, ?)
          `).run(
            user.id,
            hashToken(token),
            device
          );

          res.cookie("cloudauth_device", token, {
            httpOnly: true,
            secure: IS_PRODUCTION,
            sameSite: "lax",
            maxAge: TRUSTED_DEVICE_TIMEOUT,
            path: "/"
          });
        }

        logEvent(
          user.id,
          user.email,
          device,
          "Allowed",
          "MFA verification successful"
        );

        return res.json({
          authenticated: true,
          message: "Identity verified successfully."
        });

      } catch (error) {
        console.error("Trusted device registration error:", error);

        return res.status(500).json({
          error: "Could not register trusted device."
        });
      }
    });
  });
});

// ========================================
// CURRENT USER / DASHBOARD
// ========================================

app.get("/api/me", requireAuth, (req, res) => {
  try {
    const userId = req.session.user.id;

    const devices = db.prepare(`
      SELECT id, device_name, created_at, last_seen
      FROM trusted_devices
      WHERE user_id = ?
      ORDER BY last_seen DESC
    `).all(userId);

    const events = db.prepare(`
      SELECT device_name, result, reason, created_at
      FROM login_events
      WHERE user_id = ?
      ORDER BY id DESC
      LIMIT 8
    `).all(userId);

    res.json({
      user: req.session.user,

      devices: devices.map((device) => ({
        ...device,
        created_at_malaysia: formatMalaysiaTime(device.created_at),
        last_seen_malaysia: formatMalaysiaTime(device.last_seen)
      })),

      events: events.map((event) => ({
        ...event,
        created_at_malaysia: formatMalaysiaTime(event.created_at)
      })),

      sessionExpiresInMinutes: 15,
      timeZone: TIME_ZONE
    });

  } catch (error) {
    console.error("Dashboard error:", error);

    res.status(500).json({
      error: "Could not load dashboard."
    });
  }
});

// ========================================
// REMOVE TRUSTED DEVICE
// ========================================

app.delete("/api/devices/:id", requireAuth, (req, res) => {
  const deviceId = Number(req.params.id);

  if (!Number.isInteger(deviceId) || deviceId <= 0) {
    return res.status(400).json({
      error: "Invalid device ID."
    });
  }

  const result = db.prepare(`
    DELETE FROM trusted_devices
    WHERE id = ? AND user_id = ?
  `).run(deviceId, req.session.user.id);

  if (!result.changes) {
    return res.status(404).json({
      error: "Device not found."
    });
  }

  return res.json({
    message: "Trusted device removed."
  });
});

// ========================================
// LOGOUT
// ========================================

app.post("/api/logout", (req, res) => {
  if (!req.session) {
    clearSessionCookie(res);

    return res.json({
      message: "You have been signed out."
    });
  }

  req.session.destroy((err) => {
    if (err) {
      console.error("Logout error:", err);

      return res.status(500).json({
        error: "Could not sign out."
      });
    }

    clearSessionCookie(res);

    return res.json({
      message: "You have been signed out."
    });
  });
});

// ========================================
// API 404 HANDLER
// ========================================

app.use("/api", (req, res) => {
  res.status(404).json({
    error: "API endpoint not found."
  });
});

// ========================================
// FRONTEND FALLBACK
// ========================================

app.get("*", (req, res) => {
  res.sendFile(
    path.join(__dirname, "public", "index.html"),
    (error) => {
      if (error) {
        console.error("Frontend file error:", error);

        if (!res.headersSent) {
          res.status(500).send("CloudAuth frontend could not be loaded.");
        }
      }
    }
  );
});

// ========================================
// ERROR HANDLER
// ========================================

app.use((error, req, res, next) => {
  console.error("Express error:", error);

  if (res.headersSent) {
    return next(error);
  }

  res.status(500).json({
    error: "Internal server error."
  });
});

// ========================================
// START SERVER
// ========================================

console.log("CloudAuth: all routes registered");
console.log("CloudAuth: starting HTTP server...");
console.log("CloudAuth: listening address = 0.0.0.0");
console.log("CloudAuth: requested port =", PORT);

const server = app.listen(PORT, "0.0.0.0", () => {
  console.log("----------------------------------------");
  console.log("CloudAuth successfully started!");
  console.log("Port:", PORT);
  console.log("Timezone:", TIME_ZONE);
  console.log("Session timeout: 15 minutes");
  console.log("Health endpoint: /health");
  console.log("----------------------------------------");
});

server.on("error", (error) => {
  console.error("HTTP SERVER ERROR:", error);
  process.exit(1);
});

// ========================================
// GRACEFUL SHUTDOWN
// ========================================

function shutdown(signal) {
  console.log(`CloudAuth: received ${signal}; shutting down...`);

  server.close(() => {
    try {
      db.close();
      console.log("CloudAuth: database closed");
      process.exit(0);
    } catch (error) {
      console.error("Shutdown error:", error);
      process.exit(1);
    }
  });

  setTimeout(() => {
    console.error("CloudAuth: forced shutdown");
    process.exit(1);
  }, 10000).unref();
}

process.on("SIGTERM", () => shutdown("SIGTERM"));
process.on("SIGINT", () => shutdown("SIGINT"));
