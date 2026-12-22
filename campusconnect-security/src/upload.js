// Security controls for profile picture uploads.
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const multer = require('multer');

// Outside "public", so Express never serves this folder directly.
const UPLOAD_DIR = path.join(__dirname, '..', 'storage', 'profile-pictures');
fs.mkdirSync(UPLOAD_DIR, { recursive: true });

const MAX_SIZE = 2 * 1024 * 1024; // 2 MB

// Allowed extension -> MIME type
const ALLOWED = { '.jpg': 'image/jpeg', '.jpeg': 'image/jpeg', '.png': 'image/png' };

const storage = multer.diskStorage({
  destination: UPLOAD_DIR,
  // The user's filename is not used. Only the checked extension is kept.
  filename: (req, file, cb) => {
    const ext = path.extname(file.originalname).toLowerCase();
    cb(null, crypto.randomUUID() + ext);
  },
});

// Check 1: the extension and the declared MIME type must be allowed and must match.
function fileFilter(req, file, cb) {
  const ext = path.extname(file.originalname).toLowerCase();
  if (ALLOWED[ext] && ALLOWED[ext] === file.mimetype) return cb(null, true);
  const err = new Error('Only JPG and PNG images are allowed.');
  err.status = 415;
  cb(err);
}

const upload = multer({ storage, fileFilter, limits: { fileSize: MAX_SIZE, files: 1 } });

// Check 2: name and MIME type can be faked, so read the first bytes of the file.
const PNG_SIGNATURE = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);
const JPG_SIGNATURE = Buffer.from([0xff, 0xd8, 0xff]);

function hasImageSignature(file) {
  const start = Buffer.alloc(8);
  const fd = fs.openSync(file.path, 'r');
  fs.readSync(fd, start, 0, 8, 0);
  fs.closeSync(fd);
  const expected = file.mimetype === 'image/png' ? PNG_SIGNATURE : JPG_SIGNATURE;
  return start.subarray(0, expected.length).equals(expected);
}

module.exports = { upload, hasImageSignature, UPLOAD_DIR, MAX_SIZE };
