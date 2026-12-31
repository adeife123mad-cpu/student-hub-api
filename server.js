const express = require('express');
const cors = require('cors');
const dotenv = require('dotenv');
const bcrypt = require('bcryptjs');

dotenv.config();

const db = require('./database');
const app = express();

app.use(cors());
app.use(express.json());

app.get('/', (req, res) => {
    res.json({
        message: 'STUDENT HUB API is running successfully'
    });
});

// STUDENT REGISTRATION
app.post('/register', async (req, res) => {
    const { fullName, email, phone, studentId, password } = req.body;

    if (!fullName || !email || !phone || !studentId || !password) {
        return res.status(400).json({
            message: 'Please fill in all fields'
        });
    }

    if (password.length < 8) {
        return res.status(400).json({
            message: 'Password must be at least 8 characters'
        });
    }

    try {
        const passwordHash = await bcrypt.hash(password, 12);

        await db.query(
            `INSERT INTO students
            (full_name, email, phone, student_id, password)
            VALUES ($1, $2, $3, $4, $5)`,
            [
                fullName.trim(),
                email.trim().toLowerCase(),
                phone.trim(),
                studentId.trim(),
                passwordHash
            ]
        );

        res.status(201).json({
            message: 'Registration successful'
        });

    } catch (error) {
        if (error.code === '23505') {
            return res.status(409).json({
                message: 'Email or Student ID already exists'
            });
        }

        console.error('Registration error:', error.message);

        res.status(500).json({
            message: 'Registration failed'
        });
    }
});

// STUDENT LOGIN
app.post('/login', async (req, res) => {
    const { email, password } = req.body;

    if (!email || !password) {
        return res.status(400).json({
            message: 'Email and password are required'
        });
    }

    try {
        const result = await db.query(
            'SELECT * FROM students WHERE email = $1',
            [email.trim().toLowerCase()]
        );

        const student = result.rows[0];

        if (!student) {
            return res.status(401).json({
                message: 'Invalid email or password'
            });
        }

        const passwordMatch = await bcrypt.compare(
            password,
            student.password
        );

        if (!passwordMatch) {
            return res.status(401).json({
                message: 'Invalid email or password'
            });
        }

        res.json({
            message: 'Login successful',
            student: {
                id: student.id,
                fullName: student.full_name,
                email: student.email,
                phone: student.phone,
                studentId: student.student_id
            }
        });

    } catch (error) {
        console.error('Login error:', error.message);

        res.status(500).json({
            message: 'Login failed'
        });
    }
});

const PORT = process.env.PORT || 5000;

app.listen(PORT, '0.0.0.0', () => {
    console.log(`STUDENT HUB API running on port ${PORT}`);
});
