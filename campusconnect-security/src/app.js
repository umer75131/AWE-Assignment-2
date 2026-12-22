// CampusConnect: secure version.
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const bcrypt = require('bcryptjs');
const express = require('express');
const { rateLimit } = require('express-rate-limit');
const session = require('express-session');
const helmet = require('helmet');
const multer = require('multer');
const { upload, hasImageSignature, UPLOAD_DIR } = require('./upload');

function createApp(db) {
  const app = express();
  app.set('view engine', 'ejs');
  app.set('views', path.join(__dirname, '..', 'views'));

  // Security headers (CSP, X-Frame-Options, nosniff and others).
  app.use(helmet({
    contentSecurityPolicy: {
      directives: {
        defaultSrc: ["'self'"],
        frameAncestors: ["'none'"],
        // The local demo runs on plain HTTP. Remove this line when using HTTPS.
        upgradeInsecureRequests: null,
      },
    },
  }));

  app.use(express.static(path.join(__dirname, '..', 'public')));
  app.use(express.urlencoded({ extended: false, limit: '10kb' }));
  app.use(session({
    name: 'campusconnect.sid',
    secret: process.env.SESSION_SECRET || crypto.randomBytes(32).toString('hex'),
    resave: false,
    saveUninitialized: false,
    cookie: {
      httpOnly: true,       // JavaScript cannot read the cookie
      sameSite: 'strict',   // not sent on requests from other sites (CSRF)
      secure: process.env.NODE_ENV === 'production', // HTTPS only when deployed
      maxAge: 30 * 60 * 1000,
    },
  }));

  // Brute-force protection: 5 failed logins per IP address in 15 minutes.
  const loginLimiter = rateLimit({
    windowMs: 15 * 60 * 1000,
    limit: 5,
    skipSuccessfulRequests: true,
    standardHeaders: true,
    legacyHeaders: false,
    handler: (req, res) => res.status(429).render('login', {
      error: 'Too many failed login attempts. Try again in 15 minutes.',
    }),
  });

  // Prepared once. The ? marks are filled with data, never with SQL.
  const findByUsername = db.prepare('SELECT * FROM students WHERE username = ?');
  const findById = db.prepare('SELECT * FROM students WHERE id = ?');
  const setPicture = db.prepare('UPDATE students SET picture = ? WHERE id = ?');
  // Compared when the username is unknown, so both cases take similar time.
  const dummyHash = bcrypt.hashSync(crypto.randomUUID(), 10);

  function requireLogin(req, res, next) {
    req.student = req.session.studentId && findById.get(req.session.studentId);
    if (!req.student) return res.redirect('/');
    next();
  }

  app.get('/', (req, res) => {
    if (req.session.studentId) return res.redirect('/profile');
    res.render('login', { error: null });
  });

  app.post('/login', loginLimiter, async (req, res, next) => {
    const { username, password } = req.body || {};
    if (typeof username !== 'string' || typeof password !== 'string') {
      return res.status(400).render('login', { error: 'Enter a username and password.' });
    }

    const student = findByUsername.get(username);
    const passwordOk = await bcrypt.compare(password, student ? student.password_hash : dummyHash);
    if (!student || !passwordOk) {
      return res.status(401).render('login', { error: 'Invalid username or password.' });
    }

    // New session ID after login (prevents session fixation).
    req.session.regenerate((err) => {
      if (err) return next(err);
      req.session.studentId = student.id;
      res.redirect('/profile');
    });
  });

  app.post('/logout', (req, res, next) => {
    req.session.destroy((err) => (err ? next(err) : res.redirect('/')));
  });

  app.get('/profile', requireLogin, (req, res) => {
    res.render('profile', { student: req.student, error: null, saved: 'saved' in req.query });
  });

  // requireLogin runs first, so a guest cannot write any file.
  app.post('/profile/picture', requireLogin, upload.single('picture'), (req, res) => {
    if (!req.file) {
      return res.status(400).render('profile',
        { student: req.student, error: 'Choose a file first.', saved: false });
    }
    if (!hasImageSignature(req.file)) {
      fs.unlinkSync(req.file.path);
      return res.status(415).render('profile', {
        student: req.student, saved: false,
        error: 'The file content is not a real JPG or PNG image.',
      });
    }
    setPicture.run(req.file.filename, req.student.id);
    if (req.student.picture) {
      fs.rmSync(path.join(UPLOAD_DIR, req.student.picture), { force: true });
    }
    res.redirect('/profile?saved');
  });

  // The only way to read a picture: logged in, and only your own.
  app.get('/profile/picture', requireLogin, (req, res) => {
    if (!req.student.picture) return res.sendStatus(404);
    res.set('Cache-Control', 'private, no-store');
    res.sendFile(req.student.picture, { root: UPLOAD_DIR });
  });

  app.use((req, res) => res.status(404).send('Page not found'));

  app.use((err, req, res, next) => {
    let status = err.status;
    let message = err.message;
    if (err instanceof multer.MulterError) {
      const tooLarge = err.code === 'LIMIT_FILE_SIZE';
      status = tooLarge ? 413 : 400;
      message = tooLarge ? 'File is too large. The maximum size is 2 MB.' : 'Invalid upload.';
    }
    if (req.student && status) {
      return res.status(status).render('profile', { student: req.student, error: message, saved: false });
    }
    // Details go to the server log, never to the browser.
    console.error(err);
    res.status(status || 500).send('Something went wrong.');
  });

  return app;
}

module.exports = { createApp };
