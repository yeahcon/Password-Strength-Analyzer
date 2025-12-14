# Password Strength Analyzer

Lightweight client-side web app that scores passwords with zxcvbn, estimates entropy, checks Have I Been Pwned (k-anonymity), and surfaces policy guidance for stronger credentials.

## Features
- Real-time strength meter with entropy bits and guess estimates
- zxcvbn feedback for common patterns
- Policy guidance: length, upper/lower mix, symbol presence
- Breach lookup via HIBP range API (hash never fully sent)

## Quick start
1) Clone or download this repo.
2) Open `index.html` in your browser (or use a simple static server).

## Deploy to GitHub Pages
1) `git init`
2) `git add . && git commit -m "Add password strength analyzer"`
3) Create a GitHub repo and add it as origin:
   - `git remote add origin https://github.com/<your-username>/<repo>.git`
   - `git push -u origin main` (create `main` if needed: `git branch -M main`)
4) Enable GitHub Pages (Settings → Pages → Source: Deploy from a branch → Branch: `main` → `/root`).
5) Your app will be served at `https://<your-username>.github.io/<repo>/` once Pages finishes building.

## Notes
- Requires internet for zxcvbn CDN and HIBP API.
- All checks run client-side; only the first 5 chars of the SHA-1 hash are sent to HIBP (k-anonymity).
