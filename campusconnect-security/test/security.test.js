// Run with: npm test
const { test, before, after } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const path = require('path');
const { createApp } = require('../src/app');
const { openDatabase } = require('../src/db');
const { UPLOAD_DIR, MAX_SIZE } = require('../src/upload');

const PNG = Buffer.from('iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg==', 'base64');
const filesAtStart = fs.readdirSync(UPLOAD_DIR);
const newFiles = () => fs.readdirSync(UPLOAD_DIR).filter((f) => !filesAtStart.includes(f));
let server, base, cookie;

before(async () => {
  server = createApp(openDatabase(':memory:')).listen(0, '127.0.0.1');
  await new Promise((r) => server.once('listening', r));
  base = `http://127.0.0.1:${server.address().port}`;
});
after(() => {
  newFiles().forEach((f) => fs.rmSync(path.join(UPLOAD_DIR, f)));
  server.closeAllConnections();
  server.close();
});

const login = (username, password) => fetch(base + '/login', {
  method: 'POST', redirect: 'manual', body: new URLSearchParams({ username, password }),
});
const send = (data, name, type, headers = { cookie }) => {
  const body = new FormData();
  body.append('picture', new Blob([data], { type }), name);
  return fetch(base + '/profile/picture', { method: 'POST', redirect: 'manual', headers, body });
};

test('normal login works', async () => {
  const res = await login('ali.khan', 'Ali@12345');
  assert.equal(res.status, 302);
  assert.equal(res.headers.get('location'), '/profile');
  cookie = res.headers.get('set-cookie').split(';')[0];
  const profile = await fetch(base + '/profile', { headers: { cookie } });
  assert.match(await profile.text(), /Welcome, Ali Khan/);
});

test('SQL injection login is rejected', async () => {
  assert.equal((await login("' OR '1'='1' --", 'x')).status, 401);
  assert.equal((await login("ali.khan' --", 'x')).status, 401);
});

test('Helmet headers are present', async () => {
  const { headers } = await fetch(base + '/');
  assert.match(headers.get('content-security-policy'), /default-src 'self'/);
  assert.equal(headers.get('x-content-type-options'), 'nosniff');
  assert.equal(headers.get('x-powered-by'), null);
});

test('unsupported file type is rejected', async () => {
  assert.equal((await send('hello', 'notes.txt', 'text/plain')).status, 415);
  assert.deepEqual(newFiles(), []);
});

test('HTML file renamed to .png is rejected and removed', async () => {
  assert.equal((await send('<h1>not an image</h1>', 'photo.png', 'image/png')).status, 415);
  assert.deepEqual(newFiles(), []);
});

test('oversized image is rejected and not kept', async () => {
  const big = Buffer.concat([PNG, Buffer.alloc(MAX_SIZE)]);
  assert.equal((await send(big, 'big.png', 'image/png')).status, 413);
  assert.deepEqual(newFiles(), []);
});

test('upload without login is refused', async () => {
  assert.equal((await send(PNG, 'me.png', 'image/png', {})).headers.get('location'), '/');
  assert.deepEqual(newFiles(), []);
});

test('valid image is stored under a random name and is private', async () => {
  const res = await send(PNG, 'my photo.png', 'image/png');
  assert.equal(res.headers.get('location'), '/profile?saved');
  const [name] = newFiles();
  assert.match(name, /^[0-9a-f-]{36}\.png$/);

  const own = await fetch(base + '/profile/picture', { headers: { cookie } });
  assert.equal(own.headers.get('content-type'), 'image/png');
  const guest = await fetch(base + '/profile/picture', { redirect: 'manual' });
  assert.equal(guest.status, 302);
  assert.equal((await fetch(`${base}/storage/profile-pictures/${name}`)).status, 404);
});

test('login is blocked after 5 failed attempts', async () => {
  // Two failed attempts were already made in the SQL injection test.
  for (let i = 0; i < 3; i++) assert.equal((await login('ali.khan', 'wrong')).status, 401);
  assert.equal((await login('ali.khan', 'wrong')).status, 429);
});
