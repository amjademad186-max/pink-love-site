const express = require('express');
const session = require('express-session');
const SQLiteStore = require('connect-sqlite3')(session);
const multer = require('multer');
const helmet = require('helmet');
const rateLimit = require('express-rate-limit');
const fs = require('fs');
const path = require('path');

const app = express();
const PORT = process.env.PORT || 3000;
const DATA_DIR = process.env.DATA_DIR || path.join(__dirname, 'data');
const UPLOAD_DIR = path.join(DATA_DIR, 'uploads');
fs.mkdirSync(UPLOAD_DIR, { recursive: true });

if (!process.env.VISITOR_PASSWORD || !process.env.ADMIN_PASSWORD || !process.env.SESSION_SECRET) {
  throw new Error('Set VISITOR_PASSWORD, ADMIN_PASSWORD, and SESSION_SECRET environment variables.');
}
if (process.env.ADMIN_PASSWORD === process.env.VISITOR_PASSWORD) {
  throw new Error('Admin and visitor passwords must be different.');
}

app.use(helmet({ contentSecurityPolicy: false }));
app.use(express.json({ limit: '1mb' }));
app.use(session({
  store: new SQLiteStore({ db: 'sessions.sqlite', dir: DATA_DIR }),
  secret: process.env.SESSION_SECRET,
  resave: false,
  saveUninitialized: false,
  cookie: {
    httpOnly: true,
    sameSite: 'lax',
    secure: process.env.NODE_ENV === 'production',
    maxAge: 7 * 24 * 60 * 60 * 1000
  }
}));

const loginLimiter = rateLimit({ windowMs: 15 * 60 * 1000, limit: 10, standardHeaders: true, legacyHeaders: false });
const upload = multer({
  storage: multer.diskStorage({
    destination: (_req, _file, cb) => cb(null, UPLOAD_DIR),
    filename: (_req, file, cb) => {
      const ext = path.extname(file.originalname).toLowerCase().replace(/[^.a-z0-9]/g, '').slice(0, 10);
      cb(null, `${Date.now()}-${require('crypto').randomBytes(8).toString('hex')}${ext}`);
    }
  }),
  limits: { fileSize: 15 * 1024 * 1024, files: 12 },
  fileFilter: (_req, file, cb) => {
    const ok = file.mimetype.startsWith('image/') || file.mimetype.startsWith('audio/');
    cb(ok ? null : new Error('Only image and audio files are allowed.'), ok);
  }
});

const stateFile = path.join(DATA_DIR, 'content.json');
function readContent() {
  try { return JSON.parse(fs.readFileSync(stateFile, 'utf8')); }
  catch { return { message: '', photos: [], song: null }; }
}
function writeContent(data) {
  const temp = stateFile + '.tmp';
  fs.writeFileSync(temp, JSON.stringify(data, null, 2));
  fs.renameSync(temp, stateFile);
}
function visitorOnly(req, res, next) {
  if (req.session && (req.session.visitor || req.session.admin)) return next();
  return res.status(401).json({ error: 'Please enter the visitor password.' });
}
function adminOnly(req, res, next) {
  if (req.session && req.session.admin) return next();
  return res.status(403).json({ error: 'Admin access only.' });
}

app.use(express.static(path.join(__dirname, 'public')));
app.get('/health', (_req, res) => res.json({ ok: true }));
app.post('/api/visitor-login', loginLimiter, (req, res) => {
  if (req.body.password !== process.env.VISITOR_PASSWORD) return res.status(401).json({ error: 'Wrong password.' });
  req.session.visitor = true;
  res.json({ ok: true });
});
app.post('/api/admin-login', loginLimiter, (req, res) => {
  if (req.body.password !== process.env.ADMIN_PASSWORD) return res.status(401).json({ error: 'Wrong admin password.' });
  req.session.admin = true;
  req.session.visitor = true;
  res.json({ ok: true });
});
app.post('/api/logout', (req, res) => req.session.destroy(() => res.json({ ok: true })));

app.get('/api/content', visitorOnly, (_req, res) => res.json(readContent()));
app.put('/api/content/message', adminOnly, (req, res) => {
  if (typeof req.body.message !== 'string' || req.body.message.length > 500000) {
    return res.status(400).json({ error: 'Invalid message.' });
  }
  const data = readContent(); data.message = req.body.message; writeContent(data);
  res.json({ ok: true });
});
app.post('/api/content/upload', adminOnly, upload.array('files', 12), (req, res) => {
  const data = readContent();
  for (const f of (req.files || [])) {
    const item = { name: f.originalname, url: '/uploads/' + f.filename, kind: f.mimetype.startsWith('image/') ? 'image' : 'audio' };
    if (item.kind === 'image') data.photos.push(item);
    else data.song = item;
  }
  writeContent(data);
  res.json({ ok: true, content: data });
});
app.delete('/api/content/files/:filename', adminOnly, (req, res) => {
  const filename = path.basename(req.params.filename);
  const data = readContent();
  const before = data.photos.length;
  data.photos = data.photos.filter(x => path.basename(x.url) !== filename);
  if (data.song && path.basename(data.song.url) === filename) data.song = null;
  if (before === data.photos.length && (!data.song || path.basename(data.song.url) !== filename)) {
    // Continue safely; deleting a non-listed filename is not allowed.
    return res.status(404).json({ error: 'File not found.' });
  }
  const target = path.join(UPLOAD_DIR, filename);
  if (fs.existsSync(target)) fs.unlinkSync(target);
  writeContent(data); res.json({ ok: true, content: data });
});
app.use('/uploads', visitorOnly, express.static(UPLOAD_DIR));
app.use((err, _req, res, _next) => {
  res.status(400).json({ error: err.message || 'Request failed.' });
});

app.listen(PORT, () => console.log(`Pink Love site running on ${PORT}`));
