// Creates the SQLite database and adds two demo students.
const fs = require('fs');
const path = require('path');
const bcrypt = require('bcryptjs');
const Database = require('better-sqlite3');

function openDatabase(file = path.join(__dirname, '..', 'data', 'campusconnect.db')) {
  if (file !== ':memory:') fs.mkdirSync(path.dirname(file), { recursive: true });
  const db = new Database(file);

  db.exec(`CREATE TABLE IF NOT EXISTS students (
    id INTEGER PRIMARY KEY,
    username TEXT UNIQUE NOT NULL,
    password_hash TEXT NOT NULL,
    full_name TEXT NOT NULL,
    program TEXT NOT NULL,
    picture TEXT
  )`);

  const add = db.prepare(`INSERT OR IGNORE INTO students
    (username, password_hash, full_name, program) VALUES (?, ?, ?, ?)`);
  add.run('ali.khan', bcrypt.hashSync('Ali@12345', 10), 'Ali Khan', 'BS Computer Science');
  add.run('sara.ahmed', bcrypt.hashSync('Sara@12345', 10), 'Sara Ahmed', 'BS Software Engineering');
  return db;
}

module.exports = { openDatabase };
