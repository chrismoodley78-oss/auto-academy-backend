import express from 'express';
import cors from 'cors';
import pkg from 'pg';
import bcrypt from 'bcrypt';
import jwt from 'jsonwebtoken';
import dotenv from 'dotenv';
import helmet from 'helmet';
import compression from 'compression';

dotenv.config();

const { Pool } = pkg;
const app = express();
const PORT = process.env.PORT || 5000;

// Database connection
const pool = new Pool({
    connectionString: process.env.DATABASE_URL,
    ssl: {
        rejectUnauthorized: false
    }
});

// Middleware
app.use(helmet());
app.use(compression());
app.use(cors());
app.use(express.json());

// Health check endpoint
app.get('/health', (req, res) => {
    res.status(200).json({ 
        status: 'healthy', 
        timestamp: new Date().toISOString(),
        message: 'Auto Academy API is running'
    });
});

// Root endpoint
app.get('/', (req, res) => {
    res.json({ 
        message: 'Auto Academy API Server',
        version: '1.0.0',
        endpoints: ['/health', '/api/auth/register', '/api/auth/login', '/api/user/modules']
    });
});

// ==================== AUTHENTICATION ROUTES ====================

// Register new user
app.post('/api/auth/register', async (req, res) => {
    const { email, password, full_name, role } = req.body;
    
    if (!email || !password || !full_name || !role) {
        return res.status(400).json({ error: 'All fields are required' });
    }
    
    try {
        const hashedPassword = await bcrypt.hash(password, 10);
        
        const result = await pool.query(
            'INSERT INTO users (email, password_hash, full_name, role, is_admin) VALUES ($1, $2, $3, $4, $5) RETURNING id, email, full_name, role, is_admin',
            [email, hashedPassword, full_name, role, false]
        );
        
        const user = result.rows[0];
        const token = jwt.sign(
            { id: user.id, email: user.email, role: user.role, is_admin: user.is_admin },
            process.env.JWT_SECRET,
            { expiresIn: '7d' }
        );
        
        res.status(201).json({ user, token });
    } catch (error) {
        console.error('Registration error:', error);
        if (error.code === '23505') {
            res.status(400).json({ error: 'Email already exists' });
        } else {
            res.status(500).json({ error: 'Registration failed' });
        }
    }
});

// Login user
app.post('/api/auth/login', async (req, res) => {
    const { email, password } = req.body;
    
    if (!email || !password) {
        return res.status(400).json({ error: 'Email and password required' });
    }
    
    try {
        const result = await pool.query(
            'SELECT id, email, password_hash, full_name, role, is_admin FROM users WHERE email = $1',
            [email]
        );
        
        if (result.rows.length === 0) {
            return res.status(401).json({ error: 'Invalid credentials' });
        }
        
        const user = result.rows[0];
        const validPassword = await bcrypt.compare(password, user.password_hash);
        
        if (!validPassword) {
            return res.status(401).json({ error: 'Invalid credentials' });
        }
        
        const token = jwt.sign(
            { id: user.id, email: user.email, role: user.role, is_admin: user.is_admin },
            process.env.JWT_SECRET,
            { expiresIn: '7d' }
        );
        
        const { password_hash, ...userWithoutPassword } = user;
        res.json({ user: userWithoutPassword, token });
    } catch (error) {
        console.error('Login error:', error);
        res.status(500).json({ error: 'Login failed' });
    }
});

// Authentication middleware
const authenticateToken = (req, res, next) => {
    const authHeader = req.headers['authorization'];
    const token = authHeader && authHeader.split(' ')[1];
    
    if (!token) {
        return res.status(401).json({ error: 'Access token required' });
    }
    
    jwt.verify(token, process.env.JWT_SECRET, (err, user) => {
        if (err) {
            return res.status(403).json({ error: 'Invalid or expired token' });
        }
        req.user = user;
        next();
    });
};

// Get user modules with progress
app.get('/api/user/modules', authenticateToken, async (req, res) => {
    try {
        const modulesResult = await pool.query(
            'SELECT * FROM modules WHERE role_name = $1 AND is_active = true ORDER BY level_order',
            [req.user.role]
        );
        
        const progressResult = await pool.query(
            'SELECT module_name, score, passed FROM user_progress WHERE user_id = $1',
            [req.user.id]
        );
        
        const progressMap = new Map();
        progressResult.rows.forEach(p => {
            progressMap.set(p.module_name, { score: p.score, passed: p.passed });
        });
        
        const certResult = await pool.query(
            'SELECT module_name FROM certifications WHERE user_id = $1',
            [req.user.id]
        );
        
        const certifications = certResult.rows.map(c => c.module_name);
        
        let previousPassed = true;
        const enhancedModules = modulesResult.rows.map((module, index) => {
            const progress = progressMap.get(module.module_name);
            const completed = progress?.passed || false;
            const score = progress?.score || null;
            const unlocked = index === 0 || previousPassed;
            if (completed) previousPassed = true;
            
            return {
                id: module.id,
                name: module.module_name,
                level_order: module.level_order,
                completed,
                score,
                unlocked
            };
        });
        
        const totalModules = enhancedModules.length;
        const completedModules = enhancedModules.filter(m => m.completed).length;
        const overallProgress = totalModules > 0 ? Math.round((completedModules / totalModules) * 100) : 0;
        
        res.json({
            modules: enhancedModules,
            certifications,
            overall_progress: overallProgress,
            role: req.user.role,
            user_name: req.user.full_name
        });
    } catch (error) {
        console.error('Error fetching modules:', error);
        res.status(500).json({ error: 'Failed to fetch modules' });
    }
});

// Get questions for a module
app.get('/api/modules/:moduleId/questions', authenticateToken, async (req, res) => {
    const { moduleId } = req.params;
    
    try {
        const moduleCheck = await pool.query(
            'SELECT * FROM modules WHERE id = $1',
            [moduleId]
        );
        
        if (moduleCheck.rows.length === 0) {
            return res.status(404).json({ error: 'Module not found' });
        }
        
        const questionsResult = await pool.query(
            'SELECT id, scenario, option_a, option_b, option_c, option_d, best_index, weight_a, weight_b, weight_c, weight_d, explanation_a, explanation_b, explanation_c, explanation_d FROM questions WHERE module_id = $1',
            [moduleId]
        );
        
        const questions = questionsResult.rows.map(q => ({
            id: q.id,
            scenario: q.scenario,
            options: [q.option_a, q.option_b, q.option_c, q.option_d],
            bestIndex: q.best_index,
            weights: [q.weight_a, q.weight_b, q.weight_c, q.weight_d],
            explanations: [q.explanation_a, q.explanation_b, q.explanation_c, q.explanation_d]
        }));
        
        res.json({ questions, module_name: moduleCheck.rows[0].module_name });
    } catch (error) {
        console.error('Error fetching questions:', error);
        res.status(500).json({ error: 'Failed to fetch questions' });
    }
});

// Submit quiz answers
app.post('/api/modules/:moduleId/submit', authenticateToken, async (req, res) => {
    const { moduleId } = req.params;
    const { answers } = req.body;
    
    try {
        const moduleResult = await pool.query(
            'SELECT * FROM modules WHERE id = $1',
            [moduleId]
        );
        
        if (moduleResult.rows.length === 0) {
            return res.status(404).json({ error: 'Module not found' });
        }
        
        const questionsResult = await pool.query(
            'SELECT best_index, weight_a, weight_b, weight_c, weight_d FROM questions WHERE module_id = $1',
            [moduleId]
        );
        
        let totalWeighted = 0;
        let maxWeight = 0;
        
        for (let i = 0; i < questionsResult.rows.length; i++) {
            const q = questionsResult.rows[i];
            const weights = [q.weight_a, q.weight_b, q.weight_c, q.weight_d];
            const bestWeight = weights[q.best_index];
            const selectedIdx = answers[i] !== undefined ? answers[i] : -1;
            const earned = (selectedIdx >= 0 && selectedIdx < 4) ? weights[selectedIdx] : 0;
            
            totalWeighted += earned;
            maxWeight += bestWeight;
        }
        
        const percentage = maxWeight > 0 ? Math.round((totalWeighted / maxWeight) * 100) : 0;
        const passed = percentage >= 80;
        const moduleName = moduleResult.rows[0].module_name;
        
        await pool.query(
            `INSERT INTO user_progress (user_id, module_name, score, passed, completed_at) 
             VALUES ($1, $2, $3, $4, CURRENT_TIMESTAMP)
             ON CONFLICT (user_id, module_name) 
             DO UPDATE SET score = $3, passed = $4, completed_at = CURRENT_TIMESTAMP`,
            [req.user.id, moduleName, percentage, passed]
        );
        
        if (passed) {
            await pool.query(
                `INSERT INTO certifications (user_id, module_name, earned_at) 
                 VALUES ($1, $2, CURRENT_TIMESTAMP)
                 ON CONFLICT (user_id, module_name) DO NOTHING`,
                [req.user.id, moduleName]
            );
        }
        
        res.json({ 
            percentage, 
            passed, 
            module_name: moduleName,
            message: passed ? 'Congratulations! Module completed!' : 'Keep trying!'
        });
    } catch (error) {
        console.error('Quiz submission error:', error);
        res.status(500).json({ error: 'Failed to submit quiz' });
    }
});

// Start server
app.listen(PORT, () => {
    console.log(`Server running on port ${PORT}`);
});
