# VAMPIRE Num2Info educational demo

This project is for synthetic or consent-based records you own or are authorized to use. It must not be used to identify private people from phone numbers or retrieve Aadhaar, telecom subscriber, residential-address, or other sensitive personal data.

## Admin-managed external databases
Open `/admin`, authenticate with `ADMIN_PASSWORD`, then use **External database manager** to add a connection by selecting a database type and entering its configuration JSON. Connections are encrypted with AES-256-GCM before being stored in Firestore. Select one connection as active; the API queries that source.

Supported adapters: MongoDB, MySQL/MariaDB, PostgreSQL, Supabase, Redis/Upstash, HTTPS REST API, Turso/libSQL, SQLite and JSON file. SQLite and JSON files are for local testing only; Vercel has an ephemeral filesystem.

## Firebase setup
1. Create a Firebase project and enable Firestore.
2. Create a service account in Project Settings → Service Accounts.
3. Configure `FIREBASE_PROJECT_ID`, `FIREBASE_CLIENT_EMAIL`, and `FIREBASE_PRIVATE_KEY`.
4. Generate a 32-byte encryption key:
   `node -e "console.log(require('crypto').randomBytes(32).toString('base64'))"`
5. Set the output as `DB_CONFIG_ENCRYPTION_KEY`.
6. Set a strong `ADMIN_PASSWORD`.

## Local run
Copy `.env.example` to `.env`, fill the values, then:
`npm install`
`npm start`
Open `http://localhost:3000/admin`.

## Vercel deploy
1. Push all project files to a private GitHub repository.
2. Import the repository in Vercel.
3. Add all required Firebase variables, `DB_CONFIG_ENCRYPTION_KEY`, and `ADMIN_PASSWORD` in Vercel → Project Settings → Environment Variables.
4. Deploy and open `https://YOUR-PROJECT.vercel.app/admin`.
5. Add your external database from the dashboard.

## Record schema
Each source must support a record with `num`, and optionally `name`, `fname`, `address`, `circle`, `email`. SQL tables must use those columns. Redis stores a JSON object at `demo_record:<num>`. REST endpoint accepts `?num=...` and returns a record or `{ "result": [...] }`.

## Security notes
- The Firebase service-account and external database credentials are never sent to browser code.
- API keys are shown once; only SHA-256 hashes are stored.
- Firestore transactions enforce request limits atomically.
- Admin API uses an `x-admin-password` header; use a long random password and do not share it.
- Database credentials are encrypted at rest in Firestore. Keep `DB_CONFIG_ENCRYPTION_KEY` private and back it up securely; losing it makes stored connection configs unreadable.
- Restrict database network access. For production, add rate limiting and stronger admin identity.
