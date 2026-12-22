// CampusConnect: INSECURE version, for the local demonstration only.
// It listens on 127.0.0.1, so other computers cannot reach it. Never deploy it.
const fs = require('fs');
const path = require('path');
const Database = require('better-sqlite3');
const express = require('express');
const multer = require('multer');

const db = new Database(':memory:');
db.exec(`
  CREATE TABLE students (id INTEGER PRIMARY KEY, username TEXT, password TEXT, full_name TEXT, program TEXT);
  INSERT INTO students VALUES (1, 'ali.khan', 'Ali@12345', 'Ali Khan', 'BS Computer Science');
  INSERT INTO students VALUES (2, 'sara.ahmed', 'Sara@12345', 'Sara Ahmed', 'BS Software Engineering');
`);

const app = express();
app.set('view engine', 'ejs');
app.set('views', path.join(__dirname, 'views'));
app.use(express.static(path.join(__dirname, '..', 'public'))); // shared stylesheet
app.use(express.static(path.join(__dirname, 'public')));
app.use(express.urlencoded({ extended: false }));

const page = (res, data = {}) =>
  res.render('index', { sql: null, student: null, error: null, uploaded: null, ...data });

app.get('/', (req, res) => page(res));

app.post('/login', (req, res) => {
  const { username, password } = req.body;

  // VULNERABLE: user input becomes part of the SQL command.
  const sql = "SELECT * FROM students WHERE username = '" + username +
              "' AND password = '" + password + "'";
  try {
    const student = db.prepare(sql).get();
    page(res, { sql, student, error: student ? null : 'Invalid username or password.' });
  } catch (err) {
    page(res, { sql, error: err.message });
  }
});

// VULNERABLE: any type, any size, original filename, public folder, no login.
const dir = path.join(__dirname, 'public', 'uploads');
fs.mkdirSync(dir, { recursive: true });
const upload = multer({
  storage: multer.diskStorage({
    destination: dir,
    filename: (req, file, cb) => cb(null, file.originalname),
  }),
});
app.post('/upload', upload.single('picture'), (req, res) =>
  page(res, req.file ? { uploaded: req.file } : { error: 'Choose a file first.' }));

const PORT = process.env.INSECURE_PORT || 3001;
app.listen(PORT, '127.0.0.1', () => console.log(`INSECURE demo: http://localhost:${PORT}`));
