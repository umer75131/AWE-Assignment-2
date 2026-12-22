# CampusConnect Security (Assignment 2, CLO-2)

A small Node.js, Express.js and SQLite student portal with security controls applied to login and profile picture upload. The repository holds an insecure version for comparison and a secure version.

## Run it

Requires Node.js 22 or newer.

```bash
npm install
npm start           # secure version:   http://localhost:3000
npm run insecure    # insecure version: http://localhost:3001 (use a second terminal)
npm test            # automated security tests
```

Demo logins: `ali.khan` / `Ali@12345` and `sara.ahmed` / `Sara@12345`.

The insecure version is for local demonstration only. It listens on 127.0.0.1 and must never be deployed.

## Security controls

| Risk | Control | Code |
|---|---|---|
| SQL injection | Prepared query with `?` placeholder | `src/app.js` |
| Password guessing | `express-rate-limit`: 5 failed logins per 15 minutes | `src/app.js` |
| Stolen password database | bcrypt hashes | `src/db.js` |
| Session theft and CSRF | HttpOnly, SameSite cookie; new session ID at login | `src/app.js` |
| XSS and clickjacking | Helmet headers with a Content Security Policy | `src/app.js` |
| Malicious uploads | Multer type filter, file signature check, 2 MB limit | `src/upload.js` |
| Exposed uploads | Random filenames, private folder, login-protected route | `src/upload.js`, `src/app.js` |

## Try the tests by hand

Sample files are in `test/files`.

| Test | Insecure version | Secure version |
|---|---|---|
| Username `' OR '1'='1' --`, any password | Logs in as Ali Khan | Invalid username or password |
| Normal login | Works | Works |
| `ali-photo.jpg` | Accepted | Accepted, stored under a random name |
| `notes.html` | Accepted and public | Rejected, wrong type |
| `fake-image.png` (HTML renamed) | Accepted and public | Rejected, wrong content |
| `large-photo.jpg` (over 2 MB) | Accepted | Rejected, too large |

After 5 failed logins the secure version blocks further attempts for 15 minutes. Restart the server to reset this during a demo.

Screenshots are in `docs/screenshots`.

## Scope

Only login, profile and picture upload are built, because these are the features the assignment asks to secure. Course registration is not included. A real deployment would also need HTTPS, `NODE_ENV=production`, a fixed `SESSION_SECRET` and a persistent session store.
