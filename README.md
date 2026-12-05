# CloudAuth — Adaptive Authentication for BYOD & Cloud

A small Node.js + SQLite web application for the BIT35103 Cloud Computing project.

## Features
- User registration with bcrypt password hashing
- Password-based sign-in
- Adaptive MFA: new/unrecognised devices are challenged with a one-time password
- Optional trusted-device registration using a random, HttpOnly device token (only its SHA-256 hash is stored)
- Dashboard with trusted-device management and recent authentication events
- Server-side sessions stored in SQLite
- Login rate limiting, Helmet security headers, and secure cookie settings in production

## Requirements
- Node.js 20 or newer
- npm

## Run locally
1. Extract the ZIP.
2. Open a terminal in the project folder.
3. Install dependencies:
   ```bash
   npm install
   ```
4. Copy `.env.example` to `.env`.
5. Set `SESSION_SECRET` to a long random secret (at least 32 characters).
6. Start:
   ```bash
   npm start
   ```
7. Open `http://localhost:3000`.

## Demo MFA flow
1. Register an account.
2. Sign in using the account.
3. For a new device, the six-digit OTP is printed in the terminal running the server.
4. Enter the OTP in the browser.
5. Optionally tick “Trust this device”. On later sign-ins from the same browser, the device token is recognised and the OTP challenge is skipped.
6. Use the dashboard to remove a trusted device and inspect recent events.

**Important:** This project prints OTPs to the server terminal as a demonstration instead of sending email/SMS. A production deployment should integrate an email/SMS provider or, preferably, TOTP/WebAuthn/passkeys. Do not use demo OTP delivery for real accounts.

## Cloud deployment
The app can be deployed to a Node.js hosting platform such as Render, Railway, or an equivalent cloud platform. For a classroom demonstration:
- Build command: `npm install`
- Start command: `npm start`
- Set `NODE_ENV=production`
- Set `SESSION_SECRET` to a strong random value
- Ensure the platform provides persistent disk storage mounted for the `data/` directory, because SQLite stores users, devices and sessions there.

If the selected platform does not provide persistent local storage, replace SQLite with a managed cloud database before deployment. Use HTTPS; production cookies are marked Secure when `NODE_ENV=production`.

## Technical specifications
| Item | Specification |
|---|---|
| Application | CloudAuth |
| Front end | HTML5, CSS3, JavaScript |
| Back end | Node.js, Express.js |
| DBMS | SQLite |
| Password storage | bcrypt hash (cost factor 12) |
| Session storage | SQLite-backed server-side sessions |
| MFA demonstration | Six-digit, five-minute OTP printed in server terminal |
| Device trust | Random 256-bit token; SHA-256 hash stored in database |
| Security controls | Rate limiting, Helmet, HttpOnly/SameSite cookies, session regeneration |
| Local URL | `http://localhost:3000` |
| Cloud URL | Add the URL after deployment |

## Scope and limitations
This is an educational prototype. The device recognition is based on a persistent browser cookie and is not a hardware-backed device identity or full risk engine. The application does not currently implement email delivery, authenticator-app TOTP, WebAuthn/passkeys, geolocation risk scoring, administrator roles, or account recovery. Add these before any real-world use.

## Suggested demonstration
Register → sign in on a new browser → show MFA challenge → enter terminal OTP → trust device → sign out → sign in again to show trusted-device recognition → remove trusted device → sign in to show MFA is required again.


## Gmail OTP email setup

CloudAuth sends one-time verification codes through Gmail SMTP using Nodemailer.

1. Enable Google 2-Step Verification on the Gmail account used by CloudAuth.
2. Create a Google App Password at https://myaccount.google.com/apppasswords.
3. Copy `.env.example` to `.env` and set:
   - `GMAIL_USER=yourgmail@gmail.com`
   - `GMAIL_APP_PASSWORD=your16characterapppassword`
4. Keep `.env` private. It is excluded by `.gitignore`; never commit it.
5. Install dependencies with `npm install` (or `npm install nodemailer`).
6. Start locally with `npm start`.

For Railway, add `GMAIL_USER` and `GMAIL_APP_PASSWORD` under the service's Variables. Keep `SESSION_SECRET` configured as well. Redeploy after saving variables.

The OTP is sent to the email address associated with the account, expires after five minutes, and the verification challenge is blocked after five incorrect codes. The OTP is not printed in server logs.

Note: This archive retains the page structure that was in the uploaded project. Its login, OTP, and dashboard are sections within `public/index.html`, not three separate HTML pages.
