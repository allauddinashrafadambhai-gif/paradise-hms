# Paradise HMS: deploy guide

Netlify only hosts static files, so this app needs a Node host plus PostgreSQL. Render + Neon (both have free tiers) works well.

1. Create a free PostgreSQL database at neon.tech (or on Render). Copy its connection string.
2. Upload this folder to a new GitHub repository.
3. On render.com choose New > Web Service, pick the repository, then set:
   Build command `npm install`, Start command `npm start`.
4. Add these environment variables (see .env.example):
   DATABASE_URL, JWT_SECRET (random, 32+ characters), ADMIN_EMAIL, ADMIN_PASSWORD (10+ characters), SEED_DEMO=false, NODE_ENV=production
5. Deploy, open your Render link and sign in with the admin email and password.
6. Use the Team button (top bar) to add receptionists, managers and housekeeping staff.

Roles: admin (everything, plus team management), staff (all hotel data), housekeeping (room status only).
Set SEED_DEMO=true only for a first look with sample data; keep it false for real use.

Run locally: copy .env.example to .env, export those variables, run `npm install` then `npm start`.
