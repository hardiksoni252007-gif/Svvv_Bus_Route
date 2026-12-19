# College Bus Routes (final)

Students can sign up with email + password or Google to view bus routes. Only ONE admin exists (ADMIN_EMAIL). The admin edits routes daily; students see changes live.
MongoDB stores student accounts in the `users` collection and routes in `buses`; the admin dashboard lists all student names and emails.
The app requires Node.js 20 or newer.

## Run locally
    npm install

Set `MONGODB_URI`, `JWT_SECRET`, `ADMIN_EMAIL`, `ADMIN_PASSWORD`, `GOOGLE_CLIENT_ID`, and SMTP settings in `.env`, then run:

    npm start

`MONGODB_DB` is optional and defaults to `bus_routes`. For local development, set `APP_URL=http://localhost:3000`. Configure an SMTP sender with `SMTP_HOST`, `SMTP_PORT`, `SMTP_SECURE`, `SMTP_USER`, `SMTP_PASSWORD`, and optionally `EMAIL_FROM`. Gmail SMTP requires a Google App Password (with 2-Step Verification enabled); do not use your regular Gmail password.

Create a Google OAuth client ID for a Web application in Google Cloud Console and add the app's origin (for example, `http://localhost:3000`) to its authorized JavaScript origins. Set the resulting client ID as `GOOGLE_CLIENT_ID`. Google sign-in verifies both the identity and Google's `email_verified` claim; the app cannot determine whether an arbitrary typed address exists in Gmail without the user signing in.

Students who sign up with email and password must open a verification link sent by SMTP before logging in. Links expire after 24 hours. Google sign-in verifies the address directly and does not require the separate email link.
Open http://localhost:3000 and log in with ADMIN_EMAIL / ADMIN_PASSWORD to manage buses.

## Deploy (Render example)
1. Push this folder to GitHub.
2. Render > New > Web Service > your repo. Build: `npm install`. Start: `npm start`.
3. Set `MONGODB_URI` to your MongoDB connection string and `MONGODB_DB` to `bus_routes` (optional).
4. Set `JWT_SECRET`, `ADMIN_EMAIL`, `ADMIN_PASSWORD`, `GOOGLE_CLIENT_ID`, the SMTP settings, and `APP_URL` to the deployed HTTPS origin in the Render environment. Add that same origin to the Google OAuth client's authorized JavaScript origins.
5. Open the URL and log in as admin.

## Notes
- Make sure your MongoDB network access rules allow connections from Render. Use HTTPS (Render does this automatically).
- Existing records in the old SQLite database are not imported automatically.
- No "forgot password" email yet. Passwords are stored hashed.
