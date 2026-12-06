
console.log("CloudAuth: server.js is starting...");

process.on("uncaughtException", (error) => {
  console.error("FATAL STARTUP ERROR:", error);
  process.exit(1);
});

process.on("unhandledRejection", (reason) => {
  console.error("UNHANDLED REJECTION:", reason);
});

require("dotenv").config();

console.log("CloudAuth: environment loaded");
console.log("CloudAuth: NODE_ENV =", process.env.NODE_ENV);
console.log("CloudAuth: PORT =", process.env.PORT || "(platform default)");
console.log(
  "CloudAuth: SESSION_SECRET length =",
  process.env.SESSION_SECRET?.length || 0
);

// ========================================
// IMPORT DEPENDENCIES
// ========================================

const express = require("express");
const session = require("express-session");
const SQLiteStoreFactory = require("connect-sqlite3")(session);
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
// APPLICATION CONFIGURATION
// ========================================

const app = express();

app.set("trust proxy", 1);

const PORT = Number(process.env.PORT) || 3000;
const isProduction = process.env.NODE_ENV === "production";

const TIME_ZONE = "Asia/Kuala_Lumpur";

const SESSION_TIMEOUT = 15 * 60 * 1000;
const OTP_TIMEOUT = 5 * 60 * 1000;

const SESSION_SECRET =
  process.env.SESSION_SECRET ||
  "development-only-change-this-secret";

if (
  isProduction &&
  (!process.env.SESSION_SECRET ||
    process.env.SESSION_SECRET.length < 32)
) {
  throw new Error(
    "Production requires a SESSION_SECRET of at least 32 characters."
  );
}

if (
  !isProduction &&
  (!process.env.SESSION_SECRET ||
    process.env.SESSION_SECRET.length < 32)
) {
  console.warn(
    "WARNING: Set SESSION_SECRET to a random value of at least 32 characters."
  );
}

console.log("CloudAuth: application configuration loaded");

// ========================================
// DATA DIRECTORY
// ========================================

const dataDir = path.join(__dirname, "data");

fs.mkdirSync(dataDir, { recursive: true });

console.log("CloudAuth: data directory ready:", dataDir);

// ========================================
// RESEND API / OTP EMAIL
// ========================================

let resendClient;

function getResendClient() {
  const apiKey = process.env.RESEND_API_KEY;

  if (!apiKey) {
    throw new Error("RESEND_API_KEY is missing.");
  }

  if (!resendClient) {
    resendClient = new Resend(apiKey);
  }

  return resendClient;
}

async function sendOtpEmail(recipient, otp) {
  const emailFrom = process.env.EMAIL_FROM;

  if (!emailFrom) {
    throw new Error("EMAIL_FROM is missing.");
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

        <h2 style="margin-top:0">CloudAuth Security</h2>

        <p>We detected a sign-in from a new or unrecognised device.</p>

        <p>Your six-digit verification code is:</p>

        <div style="margin:24px 0;padding:18px;text-align:center;background:#f3f4f6;border-radius:10px;font-size:32px;font-weight:700;letter-spacing:9px">
          ${otp}
        </div>

        <p>This code expires in <strong>5 minutes</strong>.</p>

        <p>If you did not attempt to sign in, you can ignore this email.</p>

        <hr style="border:0;border-top:1px solid #e5e7eb">

        <small style="color:#6b7280">
          CloudAuth · Adaptive Authentication for BYOD &amp; Cloud Environments
        </small>

      </div>
    `
  });

  if (error) {
    throw new Error(
      error.message || "Resend could not send the OTP email."
    );
  }

  return data;
}

// ========================================
// DATABASE CONNECTION
// ========================================

console.log("CloudAuth: connecting to SQLite database...");

const db = new Database(
  path.join(dataDir, "cloudauth.sqlite")
);

db.pragma("journal_mode = WAL");
db.pragma("foreign_keys = ON");

console.log("CloudAuth: SQLite database connected");

// ========================================
// DATABASE TABLES
// ========================================

console.log("CloudAuth: creating database tables...");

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
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
  );
`);

console.log("CloudAuth: database tables ready");

// ========================================
// MALAYSIA TIME FORMATTER
// ========================================

function formatMalaysiaTime(value) {
  if (!value) return null;

  const normalized = String(value).includes("T")
    ? String(value)
    : String(value).replace(" ", "T");

  const hasTimezone = /(?:Z|[+-]\d{2}:\d{2})$/i.test(normalized);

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

console.log("CloudAuth: security middleware configured");

// ========================================
// SESSION CONFIGURATION
// ========================================

console.log("CloudAuth: configuring session store...");

app.use(session({
  store: new SQLiteStoreFactory({
    db: "sessions.sqlite",
    dir: dataDir
  }),

  secret: SESSION_SECRET,

  resave: false,
  saveUninitialized: false,
  rolling: true,

  name: "cloudauth.sid",

  cookie: {
    httpOnly: true,
    secure: isProduction,
    sameSite: "lax",
    maxAge: SESSION_TIMEOUT,
    path: "/"
  }
}));

console.log("CloudAuth: session middleware configured");

// ========================================
// DISABLE PAGE CACHING
// ========================================

app.use((req, res, next) => {
  res.set(
    "Cache-Control",
    "no-store, no-cache, must-revalidate, private"
  );

  res.set("Pragma", "no-cache");
  res.set("Expires", "0");

  next();
});

// ========================================
// STATIC FILES
// ========================================

app.use(express.static(
  path.join(__dirname, "public")
));

console.log("CloudAuth: static files configured");

// ========================================
// LOGIN RATE LIMITER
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

const hashToken = value => {
  return crypto.createHash("sha256")
    .update(value)
    .digest("hex");
};

const deviceLabel = req => {
  const ua = req.get("user-agent") || "Unknown browser";

  if (/Android/i.test(ua)) return "Android device";
  if (/iPhone|iPad/i.test(ua)) return "iOS device";
  if (/Windows/i.test(ua)) return "Windows device";
  if (/Macintosh|Mac OS/i.test(ua)) return "Mac device";
  if (/Linux/i.test(ua)) return "Linux device";

  return "Unknown device";
};

// ========================================
// LOGIN ACTIVITY LOGGER
// ========================================

const logEvent = (
  userId,
  email,
  device,
  result,
  reason
) => {
  db.prepare(`
    INSERT INTO login_events
    (user_id, email, device_name, result, reason)
    VALUES (?, ?, ?, ?, ?)
  `).run(
    userId || null,
    email,
    device,
    result,
    reason
  );
};

// ========================================
// SESSION COOKIE CLEARING
// ========================================

function clearSessionCookie(res) {
  res.clearCookie("cloudauth.sid", {
    httpOnly: true,
    secure: isProduction,
    sameSite: "lax",
    path: "/"
  });
}

// ========================================
// SESSION EXPIRATION HANDLER
// ========================================

function expireSession(req, res) {
  if (!req.session) {
    clearSessionCookie(res);

    return res.status(401).json({
      error: "Your session has expired. Please sign in again."
    });
  }

  req.session.destroy(err => {
    if (err) {
      console.error("Session destruction error:", err);
    }

    clearSessionCookie(res);

    return res.status(401).json({
      error: "Your session has expired. Please sign in again."
    });
  });
}

// ========================================
// AUTHENTICATION MIDDLEWARE
// ========================================

const requireAuth = (req, res, next) => {
  if (!req.session || !req.session.user) {
    return res.status(401).json({
      error: "Please sign in again."
    });
  }

  const now = Date.now();
  const lastActivity = req.session.lastActivityAt;

  if (
    !lastActivity ||
    now - lastActivity >= SESSION_TIMEOUT
  ) {
    return expireSession(req, res);
  }

  req.session.lastActivityAt = now;

  next();
};

// ========================================
// SESSION ACTIVITY ENDPOINT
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
// USER REGISTRATION
// ========================================

app.post("/api/register", authLimiter, async (req, res) => {
  const name = String(req.body.name || "").trim();

  const email = String(req.body.email || "")
    .trim()
    .toLowerCase();

  const password = String(req.body.password || "");

  if (name.length < 2 || name.length > 60) {
    return res.status(400).json({
      error: "Name must contain 2–60 characters."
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
      error: "Password must contain 10–72 characters."
    });
  }

  if (
    !/[A-Za-z]/.test(password) ||
    !/[0-9]/.test(password)
  ) {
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

    res.status(201).json({
      message: "Account created. You can now sign in.",
      userId: result.lastInsertRowid
    });

  } catch (err) {
    if (String(err.code).includes("SQLITE_CONSTRAINT")) {
      return res.status(409).json({
        error: "An account with this email already exists."
      });
    }

    console.error(err);

    res.status(500).json({
      error: "Could not create account."
    });
  }
});

// ========================================
// USER LOGIN
// ========================================

app.post("/api/login", authLimiter, async (req, res) => {
  const email = String(req.body.email || "")
    .trim()
    .toLowerCase();

  const password = String(req.body.password || "");

  const device = deviceLabel(req);

  const user = db.prepare(
    "SELECT * FROM users WHERE email = ?"
  ).get(email);

  if (
    !user ||
    !(await bcrypt.compare(password, user.password_hash))
  ) {
    logEvent(
      user?.id,
      email || "unknown",
      device,
      "Denied",
      "Invalid credentials"
    );

    return res.status(401).json({
      error: "Incorrect email or password."
    });
  }

  // CHECK TRUSTED DEVICE

  const cookieHeader = req.headers.cookie || "";

  const match = cookieHeader.match(
    /(?:^|;\s*)cloudauth_device=([^;]+)/
  );

  let deviceToken = "";

  try {
    deviceToken = match
      ? decodeURIComponent(match[1])
      : "";
  } catch {
    deviceToken = "";
  }

  const trusted = deviceToken &&
    db.prepare(`
      SELECT id
      FROM trusted_devices
      WHERE user_id = ? AND token_hash = ?
    `).get(
      user.id,
      hashToken(deviceToken)
    );

  // RECOGNISED TRUSTED DEVICE

  if (trusted) {
    db.prepare(`
      UPDATE trusted_devices
      SET last_seen = CURRENT_TIMESTAMP
      WHERE user_id = ? AND token_hash = ?
    `).run(
      user.id,
      hashToken(deviceToken)
    );

    return req.session.regenerate(err => {
      if (err) {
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

      req.session.save(saveError => {
        if (saveError) {
          console.error(saveError);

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

  // NEW DEVICE: CREATE OTP SESSION

  req.session.pendingUser = {
    id: user.id,
    name: user.name,
    email: user.email
  };

  req.session.pendingDevice = device;

  req.session.otp = crypto.randomInt(
    100000,
    1000000
  ).toString();

  req.session.otpExpires = Date.now() + OTP_TIMEOUT;

  req.session.otpAttempts = 0;

  req.session.save(async saveError => {
    if (saveError) {
      console.error("OTP session save error:", saveError);

      return res.status(500).json({
        error: "Could not create verification session. Please sign in again."
      });
    }

    try {
      await sendOtpEmail(user.email, req.session.otp);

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
      console.error(
        "CloudAuth OTP email delivery failed:",
        emailError.message
      );

      return req.session.destroy(() => {
        res.clearCookie("cloudauth.sid", {
          httpOnly: true,
          secure: isProduction,
          sameSite: "lax",
          path: "/"
        });

        return res.status(503).json({
          error: "We could not send the verification email. Check the email service configuration and try again."
        });
      });
    }
  });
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

  // CHECK OTP EXPIRATION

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

  // CHECK OTP FORMAT AND VALUE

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

  // REGENERATE SESSION AFTER MFA

  req.session.regenerate(err => {
    if (err) {
      return res.status(500).json({
        error: "Could not start secure session."
      });
    }

    req.session.user = user;
    req.session.lastActivityAt = Date.now();

    req.session.save(saveError => {
      if (saveError) {
        console.error(saveError);

        return res.status(500).json({
          error: "Could not save session."
        });
      }

      // REGISTER TRUSTED DEVICE

      try {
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
            secure: isProduction,
            sameSite: "lax",
            maxAge: 90 * 24 * 60 * 60 * 1000,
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

      } catch (dbError) {
        console.error(dbError);

        return res.status(500).json({
          error: "Could not register trusted device."
        });
      }
    });
  });
});

// ========================================
// CURRENT USER DASHBOARD
// ========================================

app.get("/api/me", requireAuth, (req, res) => {
  const devices = db.prepare(`
    SELECT
      id,
      device_name,
      created_at,
      last_seen
    FROM trusted_devices
    WHERE user_id = ?
    ORDER BY last_seen DESC
  `).all(req.session.user.id);

  const events = db.prepare(`
    SELECT
      device_name,
      result,
      reason,
      created_at
    FROM login_events
    WHERE user_id = ?
    ORDER BY id DESC
    LIMIT 8
  `).all(req.session.user.id);

  const formattedDevices = devices.map(device => ({
    ...device,
    created_at_malaysia: formatMalaysiaTime(device.created_at),
    last_seen_malaysia: formatMalaysiaTime(device.last_seen)
  }));

  const formattedEvents = events.map(event => ({
    ...event,
    created_at_malaysia: formatMalaysiaTime(event.created_at)
  }));

  res.json({
    user: req.session.user,
    devices: formattedDevices,
    events: formattedEvents,
    sessionExpiresInMinutes: 15,
    timeZone: TIME_ZONE
  });
});

// ========================================
// REMOVE TRUSTED DEVICE
// ========================================

app.delete(
  "/api/devices/:id",
  requireAuth,
  (req, res) => {
    const result = db.prepare(`
      DELETE FROM trusted_devices
      WHERE id = ? AND user_id = ?
    `).run(
      Number(req.params.id),
      req.session.user.id
    );

    if (!result.changes) {
      return res.status(404).json({
        error: "Device not found."
      });
    }

    res.json({
      message: "Trusted device removed."
    });
  }
);

// ========================================
// USER LOGOUT
// ========================================

app.post("/api/logout", (req, res) => {
  if (!req.session) {
    clearSessionCookie(res);

    return res.json({
      message: "You have been signed out."
    });
  }

  req.session.destroy(err => {
    if (err) {
      console.error("Logout error:", err);

      return res.status(500).json({
        error: "Could not sign out."
      });
    }

    clearSessionCookie(res);

    res.json({
      message: "You have been signed out."
    });
  });
});

// ========================================
// DEFAULT ROUTE
// ========================================

app.get("*", (req, res) => {
  res.sendFile(
    path.join(__dirname, "public", "index.html")
  );
});

// ========================================
// START SERVER
// ========================================

console.log("CloudAuth: registering routes complete");
console.log("CloudAuth: attempting to start HTTP server...");
console.log("CloudAuth: requested port =", PORT);

const server = app.listen(PORT, "0.0.0.0", () => {
  console.log("========================================");
  console.log("CloudAuth successfully started!");
  console.log("Listening on port:", PORT);
  console.log("Display timezone:", TIME_ZONE);
  console.log("Session inactivity timeout: 15 minutes");
  console.log("========================================");
});

server.on("error", (error) => {
  console.error("HTTP SERVER ERROR:", error);
  process.exit(1);
});
