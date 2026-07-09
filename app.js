// Example vulnerable endpoint - FAKE, for scanner testing purposes only.
const express = require('express');
const app = express();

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

app.listen(3000);
