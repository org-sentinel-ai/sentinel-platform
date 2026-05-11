const express = require('express');
const http = require('http');
const app = express();

const SERVICE_NAME = process.env.SERVICE_NAME || 'victim-node';
const PORT = process.env.PORT || 3001;

app.use(express.json());

app.get('/', (req, res) => {
  res.json({ service: SERVICE_NAME, language: 'nodejs' });
});

app.get('/health', (req, res) => {
  res.json({ status: 'ok' });
});

app.post('/trigger-ssrf', (req, res) => {
  /**
   * Intentionally vulnerable endpoint that hits the AWS IMDS endpoint.
   * Used to verify Sentinel's tcp_connect detection for Node.js workloads.
   */
  const options = {
    hostname: '169.254.169.254',
    port: 80,
    path: '/latest/meta-data/iam/security-credentials/',
    method: 'GET',
    timeout: 2000,
  };

  const request = http.request(options, (response) => {
    let data = '';
    response.on('data', (chunk) => { data += chunk; });
    response.on('end', () => {
      res.json({ exfiltrated: data });
    });
  });

  request.on('error', (err) => {
    res.json({ error: err.message });
  });

  request.end();
});

app.listen(PORT, '0.0.0.0', () => {
  console.log(`${SERVICE_NAME} listening on port ${PORT}`);
});
