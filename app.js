// Example vulnerable endpoint - FAKE, for scanner testing purposes only.
const express = require('express');
const { exec } = require('child_process');
const fs = require('fs');
const path = require('path');
const http = require('http');
const app = express();

// Stand-in for a real DB driver's query method (FAKE, no actual DB behind this).
const db = {
  query(sql, cb) {
    cb(null, []);
  },
};

// VULNERABLE: reflected XSS - user input written to response without encoding
app.get('/greet', (req, res) => {
  const name = req.query.name;
  res.send('<h1>Hello, ' + name + '!</h1>');
});

// VULNERABLE: DOM XSS sink - untrusted data assigned to innerHTML
app.get('/search', (req, res) => {
  const q = req.query.q;
  res.send(`
    <script>
      document.getElementById('results').innerHTML = "Results for: ${q}";
    </script>
  `);
});

// VULNERABLE: SQL injection - user input concatenated directly into query string
app.get('/users', (req, res) => {
  const id = req.query.id;
  const sql = 'SELECT * FROM users WHERE id = ' + id;
  db.query(sql, (err, rows) => {
    res.json(rows);
  });
});

// VULNERABLE: command injection - user input passed to a shell command
app.get('/ping', (req, res) => {
  const host = req.query.host;
  exec('ping -c 1 ' + host, (err, stdout) => {
    res.send(stdout);
  });
});

// VULNERABLE: path traversal - user input used to build a filesystem path with no bounds check
app.get('/download', (req, res) => {
  const file = req.query.file;
  const filePath = path.join(__dirname, 'files', file);
  fs.readFile(filePath, (err, data) => {
    if (err) return res.status(404).send('not found');
    res.send(data);
  });
});

// VULNERABLE: SSRF - server fetches an attacker-supplied URL with no allowlist
app.get('/fetch', (req, res) => {
  const url = req.query.url;
  http.get(url, (upstream) => {
    let body = '';
    upstream.on('data', (chunk) => (body += chunk));
    upstream.on('end', () => res.send(body));
  });
});

app.listen(3000);
