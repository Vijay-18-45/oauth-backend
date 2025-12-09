
require('dotenv').config();
const express = require('express');
const passport = require('passport');
const session = require('express-session');
const cors = require('cors');
const GoogleStrategy = require('passport-google-oauth20').Strategy;

const app = express();

const FRONTEND_URL = process.env.FRONTEND_URL || 'http://localhost:5173';

const BACKEND_URL = process.env.BACKEND_URL || 'http://localhost:3000';

// CORS so React can talk to backend and send cookies
app.use(
  cors({
    origin: FRONTEND_URL,
    credentials: true,
  })
);

// Session middleware
app.use(
  session({
    secret: process.env.SESSION_SECRET || 'secret',
    resave: false,
    saveUninitialized: false,
    cookie: {
      // For dev: not HTTPS
      secure: false,
      httpOnly: true,
      sameSite: 'lax',
    },
  })
);

app.use(passport.initialize());
app.use(passport.session());

// Google OAuth strategy
passport.use(
  new GoogleStrategy(
    {
      clientID: process.env.GOOGLE_CLIENT_ID,
      clientSecret: process.env.GOOGLE_CLIENT_SECRET,
      callbackURL: `${BACKEND_URL}/auth/google/callback`,
    },
    (accessToken, refreshToken, profile, done) => {
      // Here you would normally create/find user in DB.
      // For now, just pass the profile through.
      return done(null, profile);
    }
  )
);

// Serialize user to session
passport.serializeUser((user, done) => {
  done(null, user);
});
passport.deserializeUser((user, done) => {
  done(null, user);
});

// Helper middleware to protect routes
function ensureAuth(req, res, next) {
  if (req.isAuthenticated && req.isAuthenticated()) {
    return next();
  }
  return res.status(401).json({ message: 'Not authenticated' });
}

// Routes

// 1) Start Google login
app.get(
  '/auth/google',
  passport.authenticate('google', {
    scope: ['profile', 'email'],
    prompt: 'select_account',
  })
);

// 2) Google callback
app.get(
  '/auth/google/callback',
  passport.authenticate('google', {
    failureRedirect: `${FRONTEND_URL}/login?error=oauth_failed`,
    session: true,
  }),
  (req, res) => {
    // On success, redirect back to frontend
    res.redirect(`${FRONTEND_URL}/profile`);
  }
);

// 3) Current logged-in user info (for React)
app.get('/api/me', (req, res) => {
  if (!req.user) {
    return res.status(200).json({ user: null });
  }

  // Send only needed fields
  const profile = {
    id: req.user.id,
    displayName: req.user.displayName,
    emails: req.user.emails,
    photos: req.user.photos,
  };

  res.json({ user: profile });
});

// 4) Protected example
app.get('/api/protected', ensureAuth, (req, res) => {
  res.json({ message: 'You are authenticated', user: req.user.displayName });
});

// 5) Logout
app.get('/logout', (req, res, next) => {
  req.logout(err => {
    if (err) return next(err);

    req.session.destroy(err2 => {
      if (err2) return next(err2);

      res.clearCookie('connect.sid');
      res.redirect(`${FRONTEND_URL}/`);
    });
  });
});

// Start server
const PORT = 3000;
app.listen(PORT, () => {
  console.log(`Backend running on port ${PORT}`);
});









