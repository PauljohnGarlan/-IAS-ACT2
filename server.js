const express = require('express');
const mysql = require('mysql2');
const session = require('express-session');
const cookieParser = require('cookie-parser');
const cors = require('cors');
const multer = require('multer');
const axios = require('axios');
const fs = require('fs');
const path = require('path');
const rateLimit = require('express-rate-limit');
require('dotenv').config();

const app = express();
const port = process.env.PORT || 3000;

// [VULNERABILITY FOUND] - Insecure CORS configuration
// This allowed any domain to access API. I fixed it by restricting to specific domains.
app.use(cors({ 
    origin: ['http://localhost:3000', 'http://127.0.0.1:3000'],
    credentials: true
}));

app.use(cookieParser());

// [VULNERABILITY FOUND] - Insecure Cookie settings
// This allowed session theft via XSS and network interception. I fixed it by adding security flags.
app.use(session({
    secret: process.env.SESSION_SECRET || 'super_secret',
    resave: false,
    saveUninitialized: false,
    cookie: {
        secure: process.env.NODE_ENV === 'production',
        httpOnly: true,
        maxAge: 24 * 60 * 60 * 1000 // 24 hours
    }
}));

app.use(express.json());
app.use(express.urlencoded({ extended: true }));
app.use(express.static('public'));

// [VULNERABILITY FOUND] - Unrestricted File Upload
// This allowed attackers to upload malicious executable files. I fixed it by validating file types and using safe filenames.
const upload = multer({
    dest: 'public/uploads/',
    fileFilter: (req, file, cb) => {
        const allowedTypes = /\.(pdf|doc|docx|txt|jpg|jpeg|png)$/i;
        const extname = allowedTypes.test(file.originalname.toLowerCase());
        const mimetype = allowedTypes.test(file.mimetype);
        
        if (mimetype && extname) {
            return cb(null, true);
        } else {
            cb(new Error('Invalid file type. Only PDF, DOC, DOCX, TXT, JPG, JPEG, PNG files are allowed.'));
        }
    },
    limits: { fileSize: 5 * 1024 * 1024 } // 5MB limit
});

// Database Connection
const db = mysql.createPool({
    host: process.env.DB_HOST || '127.0.0.1',
    user: process.env.DB_USER || 'root',
    password: process.env.DB_PASSWORD || '',
    database: process.env.DB_NAME || 'infosec_grading'
});

// Middleware to expose session to templates (simulated)
app.use((req, res, next) => {
    res.locals.user = req.session.user || null;
    next();
});

// ----------------------------------------------------------------------
// ENDPOINTS
// ----------------------------------------------------------------------



// [VULNERABILITY FOUND] - Missing Rate Limiting & SQL Injection & Information Exposure
// This allowed brute force attacks, SQL injection bypass, and exposed database structure. I fixed it by adding rate limiting, parameterizing queries, and sanitizing errors.
const loginLimiter = rateLimit({
    windowMs: 15 * 60 * 1000, // 15 minutes
    max: 5, // limit each IP to 5 requests per windowMs
    message: 'Too many login attempts, please try again later',
    standardHeaders: true,
    legacyHeaders: false,
});

app.post('/api/login', loginLimiter, (req, res) => {
    const { username, password } = req.body;

    const query = 'SELECT * FROM users WHERE username = ? AND password = ?';

    db.query(query, [username, password], (err, results) => {
        
        if (err) {
            return res.status(500).send('Login system error');
        }

        if (results.length > 0) {
            req.session.user = {
                id: results[0].id,
                username: results[0].username,
                role: results[0].role
            };
            res.json({ success: true, message: 'Logged in successfully', role: results[0].role });
        } else {
            res.status(401).json({ success: false, message: 'Invalid credentials' });
        }
    });
});

app.post('/api/logout', (req, res) => {
    req.session.destroy();
    res.json({ success: true });
});

// [VULNERABILITY FOUND] - SQL Injection & Reflected XSS
// This allowed attackers to inject SQL using UNION attacks and XSS through search query. I fixed it by parameterizing query and sanitizing output.
app.get('/api/courses/search', (req, res) => {
    const searchQuery = req.query.q;
    const sql = 'SELECT DISTINCT course_name FROM grades WHERE course_name LIKE ?';

    db.query(sql, [`%${searchQuery}%`], (err, results) => {
        if (err) return res.status(500).send('Database error');

        if (req.headers.accept && req.headers.accept.includes('text/html')) {
            const sanitizedQuery = searchQuery.replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;').replace(/'/g, '&#x27;');
            return res.send(`<h3>Search Results for Course: ${sanitizedQuery}</h3> <ul>${results.map(r => `<li>${r.course_name}</li>`).join('')}</ul>`);
        }

        res.json({ query: searchQuery, results });
    });
});

// [VULNERABILITY FOUND] - SQL Injection & IDOR & Broken Authentication
// This allowed attackers to inject SQL, view any student's data, and access without proper session validation. I fixed it by parameterizing, adding session check, and ensuring user can only access own data.
app.get('/api/transcript', (req, res) => {
    if (!req.session.user) return res.status(401).json({ error: 'Not logged in' });
    
    const studentId = req.session.user.id;
    const requestedStudentId = req.query.student_id;
    
    if (requestedStudentId && req.session.user.role !== 'professor') {
        return res.status(403).json({ error: 'Access denied' });
    }
    
    const finalStudentId = (requestedStudentId && req.session.user.role === 'professor') ? requestedStudentId : studentId;

    db.query('SELECT course_name, grade, comments FROM grades WHERE student_id = ?', [finalStudentId], (err, results) => {
        if (err) return res.status(500).send('Database error');
        res.json(results);
    });
});

// [VULNERABILITY FOUND] - Privilege Escalation & SQL Injection
// This allowed attackers to escalate privileges by updating role field and SQL injection. I fixed it by allowing only profile_bio updates and parameterizing queries.
app.post('/api/profile/update', (req, res) => {
    if (!req.session.user) return res.status(401).json({ error: 'Unauthorized' });

    const userId = req.session.user.id;
    const { profile_bio } = req.body;

    const sql = 'UPDATE users SET profile_bio = ? WHERE id = ?';
    
    db.query(sql, [profile_bio, userId], (err, result) => {
        if (err) return res.status(500).send('Update failed');
        res.json({ success: true, message: 'Profile updated successfully' });
    });
});

// [VULNERABILITY FOUND] - Stored XSS & Broken Authentication & SQL Injection
// This allowed anonymous users to submit malicious JavaScript and SQL injection. I fixed it by requiring authentication, parameterizing queries, and sanitizing input.
app.post('/api/feedback', (req, res) => {
    if (!req.session.user) return res.status(401).json({ error: 'Authentication required' });
    
    const username = req.session.user.username;
    const { course_name, comment } = req.body;
    
    const sanitizedComment = comment.replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;').replace(/'/g, '&#x27;');
    const sanitizedCourseName = course_name.replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;').replace(/'/g, '&#x27;');
    
    const sql = 'INSERT INTO feedback (username, course_name, comment) VALUES (?, ?, ?)';

    db.query(sql, [username, sanitizedCourseName, sanitizedComment], (err) => {
        if (err) return res.status(500).send('Database error');
        res.json({ success: true, message: 'Feedback submitted!' });
    });
});

app.get('/api/feedback', (req, res) => {
    db.query('SELECT * FROM feedback ORDER BY created_at DESC', (err, results) => {
        if (err) return res.status(500).send(err.message);
        res.json(results);
    });
});

// [VULNERABILITY FOUND] - Command Injection
// This allowed attackers to execute arbitrary system commands. I fixed it by validating input and using a safe approach.
app.post('/api/system/diagnostics', (req, res) => {
    if (!req.session.user || req.session.user.role !== 'professor') {
        return res.status(403).json({ error: 'Access denied' });
    }
    
    const host = req.body.host;
    
    const hostnameRegex = /^[a-zA-Z0-9.-]+$/;
    if (!hostnameRegex.test(host)) {
        return res.status(400).json({ error: 'Invalid hostname' });
    }
    
    exec(`ping -n 1 ${host}`, { timeout: 5000 }, (error, stdout, stderr) => {
        if (error) {
            return res.json({ success: false, output: 'Ping failed' });
        }
        res.json({ success: true, output: stdout });
    });
});

// [VULNERABILITY FOUND] - Unrestricted File Upload
// This allowed attackers to upload malicious executable files. I fixed it by validating file types and using safe filenames.
app.post('/api/upload-submission', upload.single('document'), (req, res) => {
    if (!req.file) return res.status(400).json({ error: 'No file uploaded' });

    if (!req.session.user) return res.status(401).json({ error: 'Authentication required' });

    const timestamp = Date.now();
    const ext = path.extname(req.file.originalname);
    const safeFilename = `${req.session.user.id}_${timestamp}${ext}`;
    const newPath = path.join(__dirname, 'public/uploads', safeFilename);
    
    fs.renameSync(req.file.path, newPath);

    res.json({ success: true, message: 'Submission uploaded successfully.', path: `/uploads/${safeFilename}` });
});

// [VULNERABILITY FOUND] - Path Traversal
// This allowed attackers to access files outside uploads directory. I fixed it by validating filename and preventing directory traversal.
app.get('/api/download-syllabus', (req, res) => {
    const filename = req.query.file;
    
    if (!filename || filename.includes('..') || filename.includes('/') || filename.includes('\\')) {
        return res.status(400).json({ error: 'Invalid filename' });
    }
    
    const filePath = path.join(__dirname, 'public/uploads', filename);

    if (!fs.existsSync(filePath)) {
        return res.status(404).json({ error: 'File not found' });
    }

    res.download(filePath, (err) => {
        if (err) res.status(500).send('File access error');
    });
});

// [VULNERABILITY FOUND] - SSRF
// This allowed attackers to fetch internal network resources. I fixed it by validating URLs and blocking internal networks.
app.post('/api/curriculum/fetch', async (req, res) => {
    if (!req.session.user || req.session.user.role !== 'professor') {
        return res.status(403).json({ error: 'Access denied' });
    }
    
    const targetUrl = req.body.url;
    
    try {
        const url = new URL(targetUrl);
        const hostname = url.hostname;
        
        // Block private/internal IPs and localhost
        const blockedHosts = ['localhost', '127.0.0.1', '0.0.0.0', '::1'];
        const isPrivateIP = /^10\.|^172\.(1[6-9]|2[0-9]|3[0-1])\.|^192\.168\.|^169\.254\./.test(hostname);
        
        if (blockedHosts.includes(hostname) || isPrivateIP) {
            return res.status(400).json({ error: 'Access to internal resources is not allowed' });
        }
        
        if (!['http:', 'https:'].includes(url.protocol)) {
            return res.status(400).json({ error: 'Only HTTP and HTTPS URLs are allowed' });
        }
        
        const response = await axios.get(targetUrl, { 
            timeout: 10000,
            maxRedirects: 3
        });
        res.send(response.data);
    } catch (error) {
        res.status(500).send('Error fetching remote curriculum');
    }
});

// [VULNERABILITY FOUND] - Unvalidated Redirect
// This allowed attackers to execute phishing attacks. I fixed it by validating redirect URLs.
app.get('/api/redirect', (req, res) => {
    const targetUrl = req.query.continue;
    
    if (!targetUrl) {
        return res.redirect('/');
    }
    
    try {
        const url = new URL(targetUrl);
        const allowedDomains = ['localhost:3000', '127.0.0.1:3000'];
        
        if (allowedDomains.includes(url.host) && url.protocol === 'http:') {
            return res.redirect(targetUrl);
        }
        
        res.redirect('/');
    } catch (error) {
        res.redirect('/');
    }
});

// [VULNERABILITY FOUND] - Direct Data Exposure & Information Exposure
// This exposed all user data including passwords and database errors. I fixed it by restricting fields and sanitizing errors.
app.get('/api/users/directory', (req, res) => {
    if (!req.session.user || req.session.user.role !== 'professor') {
        return res.status(403).json({ error: 'Access denied' });
    }
    
    db.query('SELECT id, username, fullname, role, created_at FROM users', (err, results) => {
        if (err) return res.status(500).send('Database error');
        res.json(results);
    });
});

app.listen(port, () => {
    console.log(`[!] Grading Management System starting on http://localhost:${port}`);
    console.log('Ensure your XAMPP Apache and MySQL are running, and database is imported!');
});