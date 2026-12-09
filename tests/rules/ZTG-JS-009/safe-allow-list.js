const ALLOWED = new Set(['example.com', 'www.example.com']);

app.get('/preview', async (req, res) => {
  const url = new URL(String(req.query.url));
  if (!ALLOWED.has(url.hostname)) return res.sendStatus(400);
  const r = await fetch(url);
  res.send((await r.text()).slice(0, 200));
});
