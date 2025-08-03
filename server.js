require('dotenv').config()
const express = require('express')
const mongoose = require('mongoose')
const session = require('express-session')
const bcrypt = require('bcrypt')
const jwt = require('jsonwebtoken')
const crypto = require('crypto')
const { body, validationResult } = require('express-validator')
const rateLimit = require('express-rate-limit')
const path = require('path')

const transporter = require('./config/email')
const User = require('./models/User')
const Token = require('./models/Token')

const app = express()

function redirectWithError(res, errorMsg) {
  return res.redirect('/signup?error=' + encodeURIComponent(errorMsg));
}

// MongoDB connection
mongoose.connect(process.env.MONGO_URI)
  .then(() => console.log('✅ MongoDB connected'))
  .catch(err => console.error('❌ MongoDB error:', err))

// Middleware
app.use(express.urlencoded({ extended: true }))
app.use(express.json())
app.use(express.static(path.join(__dirname, 'public')))
app.use(session({
  secret: process.env.SESSION_SECRET,
  resave: false,
  saveUninitialized: false,
  cookie: { httpOnly: true, secure: false, maxAge: 3600000 }
}))

// ✅ Redirect root to /signup
app.get('/', (req, res) => {
  res.redirect('/signup')
})

// Rate Limiters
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

// Serve HTML pages
app.get('/signup', (req, res) => {
  res.sendFile(path.join(__dirname, 'views', 'signup.html'))
})
app.get('/login', (req, res) => {
  res.sendFile(path.join(__dirname, 'views', 'login.html'))
})
app.get('/forgot-password', (req, res) => {
  res.sendFile(path.join(__dirname, 'views', 'forgot-password.html'))
})
app.get('/reset-password', (req, res) => {
  res.sendFile(path.join(__dirname, 'views', 'reset-password.html'))
})
app.get('/dashboard', (req, res) => {
  res.sendFile(path.join(__dirname, 'views', 'dashboard.html'))
})



// Updated /register route
app.post('/register', createAccountLimiter,
  body('username').isLength({ min: 4 }).trim().escape(),
  body('email').isEmail().normalizeEmail(),
  body('password').isLength({ min: 6 }).escape(),
  async (req, res) => {
    const errs = validationResult(req)
    if (!errs.isEmpty()) {
      return redirectWithError(res, errs.array()[0].msg);
    }
    const { username, email, password } = req.body
    const hashed = await bcrypt.hash(password, 10)
    try {
      let u = await User.create({ username, email, password: hashed })
      const vToken = jwt.sign({ id: u._id }, process.env.JWT_SECRET, { expiresIn: '1h' })
      const verifyLink = `${req.protocol}://${req.get('host')}/verify-email?token=${vToken}`
      await transporter.sendMail({
        from: process.env.EMAIL_USER,
        to: email,
        subject: 'Verify Your Email',
        html: `<p>Click <a href="${verifyLink}">here</a> to verify your account.</p>`
      })
      return res.redirect('/login?msg=' + encodeURIComponent('Signup successful! Check your email to verify.'))
    } catch (err) {
      return redirectWithError(res, 'Email or username already exists.');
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
    res.send('✅ Email verified. You can now log in.')
  } catch {
    res.status(400).send('❌ Invalid or expired token.')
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
      return res.status(400).send('❌ Invalid credentials or email not verified.')
    }
    const ok = await bcrypt.compare(password, user.password)
    if (!ok) return res.status(400).send('❌ Invalid credentials.')
    req.session.userId = user._id
    req.session.username = user.username
    res.send('✅ Logged in successfully.')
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
      await Token.create({
        userId: user._id,
        token: hashed,
        expiresAt: Date.now() + 15 * 60 * 1000
      })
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
    res.send('✅ Password reset successful! You can now log in.')
  })

// Start server
const PORT = process.env.PORT || 3000
app.listen(PORT, () => console.log(`🚀 Listening on http://localhost:${PORT}`))
