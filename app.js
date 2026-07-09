// Example vulnerable endpoint - FAKE, for scanner testing purposes only.
const express = require('express');
const { execFile } = require('child_process');
const fs = require('fs');
const path = require('path');
const http = require('http');
const app = express();

// Stand-in for a real DB driver's query method (FAKE, no actual DB behind this).
// Accepts a parameterized SQL string plus a values array, mirroring node drivers
// (e.g. pg / mysql2) so user input is bound as data, never concatenated into SQL.
const db = {
  query(sql, params, cb) {
    cb(null, []);
  },
};

// Escape the five HTML-significant characters so untrusted input cannot break
// out of text context into markup.
function escapeHtml(value) {
  return String(value).replace(/[&<>"']/g, (ch) => ({
    '&': '&amp;',
    '<': '&lt;',
    '>': '&gt;',
    '"': '&quot;',
    "'": '&#39;',
  }[ch]));
}

// FIXED: reflected XSS - user input HTML-escaped before being written to response
app.get('/greet', (req, res) => {
  const name = req.query.name;
  res.send('<h1>Hello, ' + escapeHtml(name) + '!</h1>');
});

// FIXED: DOM XSS - value is JSON-encoded into a JS string literal and assigned
// via textContent, so it is treated as data and never parsed as HTML/markup.
app.get('/search', (req, res) => {
  const q = String(req.query.q == null ? '' : req.query.q);
  // JSON.stringify yields a safe JS string literal; escape "<" so the payload
  // cannot close the <script> element early.
  const encoded = JSON.stringify(q).replace(/</g, '\\u003c');
  res.send(`
    <script>
      document.getElementById('results').textContent = "Results for: " + ${encoded};
    </script>
  `);
});

// FIXED: SQL injection - id is bound as a query parameter, not concatenated
app.get('/users', (req, res) => {
  const id = req.query.id;
  const sql = 'SELECT * FROM users WHERE id = ?';
  db.query(sql, [id], (err, rows) => {
    res.json(rows);
  });
});

// FIXED: command injection - execFile runs ping directly (no shell), and host is
// validated against an allowlist pattern so shell metacharacters/flags are rejected.
app.get('/ping', (req, res) => {
  const host = String(req.query.host == null ? '' : req.query.host);
  if (!/^[a-zA-Z0-9.-]{1,253}$/.test(host) || host.startsWith('-')) {
    return res.status(400).send('invalid host');
  }
  execFile('ping', ['-c', '1', '--', host], (err, stdout) => {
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
