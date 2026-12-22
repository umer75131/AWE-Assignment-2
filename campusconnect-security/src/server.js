const { createApp } = require('./app');
const { openDatabase } = require('./db');

const PORT = process.env.PORT || 3000;
createApp(openDatabase()).listen(PORT, '127.0.0.1', () => {
  console.log(`Secure CampusConnect: http://localhost:${PORT}`);
});
