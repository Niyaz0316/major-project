require('dotenv').config()
const express = require('express')
const mongoose = require('mongoose')
const session = require('express-session')
const bcrypt = require('bcrypt')
const jwt = require('jsonwebtoken')
const crypto = require('crypto')
const helmet = require('helmet')
const cors = require('cors')
const cookieParser = require('cookie-parser')
const csurf = require('csurf')
const { body, validationResult } = require('express-validator')
const rateLimit = require('express-rate-limit')
const transporter = require('./config/email')
const User = require('./models/User')
const Token = require('./models/Token')

const app = express()

// Connect to MongoDB
mongoose.connect(process.env.MONGO_URI, {
  useNewUrlParser: true,
  useUnifiedTopology: true,
})
.then(() => console.log('✅ MongoDB connected'))
.catch(err => console.error('❌ MongoDB error:', err))

// Middleware setup
app.use(helmet({
  contentSecurityPolicy: {
    directives: {
      defaultSrc: ["'self'"],
      scriptSrc: ["'self'", 'https://cdn.jsdelivr.net', 'https://unpkg.com'],
      styleSrc: ["'self'", 'https://cdn.jsdelivr.net', 'https://fonts.googleapis.com'],
      fontSrc: ["'self'", 'https://fonts.gstatic.com'],
      imgSrc: ["'self'", 'data:'],
      connectSrc: ["'self'"],
      objectSrc: ["'none'"]
    }
  }
}))

app.use(cors({
  origin: 'https://your-frontend.netlify.app', // change to your Netlify frontend
  credentials: true
}))
app.use(express.urlencoded({ extended: true }))
app.use(express.json())
app.use(cookieParser())
app.use(session({
  secret: process.env.SESSION_SECRET,
  resave: false,
  saveUninitialized: false,
  cookie: { httpOnly: true, secure: false, maxAge: 3600000 }
}))

// CSRF protection
const csrfProtection = csurf({ cookie: true })
app.use(csrfProtection)

// Rate limiters
const createAccountLimiter = rateLimit({
  windowMs: 60 * 60 * 1000,
  max: 3,
  message: 'Too many signup attempts, try again later.'
})
const loginLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 5,
  message: 'Too many login attempts, please try later.'
})
const passwordLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 5,
  message: 'Too many password reset attempts, try later.'
})

// Get CSRF token (for frontend JS)
app.get('/csrf-token', (req, res) => {
  res.json({ csrfToken: req.csrfToken() })
})

// Homepage redirect to signup
app.get('/', (req, res) => {
  res.redirect('/signup')
})

// Register
app.post('/register', createAccountLimiter,
  body('username').isLength({ min: 4 }).trim().escape(),
  body('email').isEmail().normalizeEmail(),
  body('password').isLength({ min: 6 }).escape(),
  async (req, res) => {
    const errs = validationResult(req)
    if (!errs.isEmpty()) return res.json({ errors: errs.array() })

    const { username, email, password } = req.body
    const hashed = await bcrypt.hash(password, 10)
    try {
      let existing = await User.findOne({ email })
      if (existing) return res.status(400).json({ error: 'Email already used.' })

      let u = await User.create({ username, email, password: hashed })
      const vToken = jwt.sign({ id: u._id }, process.env.JWT_SECRET, { expiresIn: '1h' })
      const verifyLink = `${req.protocol}://${req.get('host')}/verify-email?token=${vToken}`

      await transporter.sendMail({
        from: process.env.EMAIL_USER,
        to: email,
        subject: 'Verify Your Email',
        html: `<p>Click <a href="${verifyLink}">here</a> to verify your account.</p>`
      })

      return res.json({ message: 'Signup successful! Check your email to verify.' })
    } catch (err) {
      return res.status(400).json({ error: 'Something went wrong.' })
    }
})

// Email verification
app.get('/verify-email', async (req, res) => {
  try {
    const decoded = jwt.verify(req.query.token, process.env.JWT_SECRET)
    const user = await User.findById(decoded.id)
    if (!user) throw new Error()
    user.isVerified = true
    await user.save()
    res.send('Email verified. You can now log in.')
  } catch {
    res.status(400).send('Invalid or expired token.')
  }
})

// Login
app.post('/login', loginLimiter,
  body('username').trim().escape(),
  body('password').trim().escape(),
  async (req, res) => {
    const { username, password } = req.body
    const user = await User.findOne({ username })
    if (!user || !user.isVerified) {
      return res.status(400).send('Invalid credentials or email not verified.')
    }
    const ok = await bcrypt.compare(password, user.password)
    if (!ok) return res.status(400).send('Invalid credentials.')

    req.session.userId = user._id
    req.session.username = user.username
    res.send('Logged in successfully.')
})

// Forgot password
app.post('/forgot-password', passwordLimiter,
  body('email').isEmail().normalizeEmail(),
  async (req, res) => {
    const { email } = req.body
    const user = await User.findOne({ email })
    if (user) {
      await Token.deleteMany({ userId: user._id })
      const resetToken = crypto.randomBytes(32).toString('hex') + user._id
      const hashed = crypto.createHash('sha256').update(resetToken).digest('hex')

      await Token.create({ userId: user._id, token: hashed, expiresAt: Date.now() + 15 * 60 * 1000 })
      const resetLink = `${req.protocol}://${req.get('host')}/reset-password?token=${resetToken}`

      await transporter.sendMail({
        from: process.env.EMAIL_USER,
        to: email,
        subject: 'Reset your password',
        html: `<p>Click <a href="${resetLink}">here</a> to reset your password (valid 15 minutes)</p>`
      })
    }
    res.json({ message: 'If that email exists, you will receive a reset link.' })
})

// Reset password
app.post('/reset-password',
  body('token').exists(),
  body('password').isLength({ min: 6 }).escape(),
  async (req, res) => {
    const { token, password } = req.body
    const hashedToken = crypto.createHash('sha256').update(token).digest('hex')
    const tokenRec = await Token.findOne({ token: hashedToken, expiresAt: { $gt: Date.now() } })

    if (!tokenRec) return res.status(400).json({ error: 'Invalid or expired token.' })

    const user = await User.findById(tokenRec.userId)
    user.password = await bcrypt.hash(password, 10)
    await user.save()
    await Token.deleteMany({ userId: user._id })
    res.send('Password reset successful! You can now log in.')
  }
)

const PORT = process.env.PORT || 3000
app.listen(PORT, () => console.log(`🚀 Listening on http://localhost:${PORT}`))
