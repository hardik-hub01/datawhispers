const express = require('express');
const mysql = require('mysql2');
const bcrypt = require('bcryptjs');
const bodyParser = require('body-parser');
const cors = require('cors');

const app = express();
app.use(cors());
app.use(bodyParser.json());

const db = mysql.createConnection({
    host: 'localhost',
    user: 'root',
    password: '',
    database: 'datawhispers_db'
});

db.connect(err => {
    if (err) throw err;
    console.log('MySQL Connected');
});

// Signup Endpoint
app.post('/api/signup', async (req, res) => {
    const { fullName, email, password } = req.body;
    const hashed = await bcrypt.hash(password, 10);
    const sql = 'INSERT INTO users (full_name, email, password) VALUES (?, ?, ?)';
    db.query(sql, [fullName, email, hashed], (err) => {
        if (err) return res.status(500).json({ error: err });
        res.json({ message: 'User registered successfully' });
    });
});

// Login Endpoint
app.post('/api/login', (req, res) => {
    const { email, password } = req.body;
    db.query('SELECT * FROM users WHERE email = ?', [email], async (err, results) => {
        if (err) return res.status(500).json({ error: err });
        if (!results.length) return res.status(401).json({ error: 'Invalid credentials' });

        const valid = await bcrypt.compare(password, results[0].password);
        if (!valid) return res.status(401).json({ error: 'Invalid credentials' });
        
        res.json({ message: 'Login successful', user: results[0].full_name });
    });
});

// Forgot Password Placeholder (extend via email service later)
app.post('/api/forgot', (req, res) => {
    const { email } = req.body;
    res.json({ message: `Reset link sent to ${email}` });
});

app.listen(5000, () => console.log('Server running on port 5000'));
