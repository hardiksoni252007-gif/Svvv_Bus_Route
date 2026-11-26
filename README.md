# College Bus Routes (final)

Students create an account (email + password), pay Rs 250 once by UPI (QR code), enter the 12-digit UTR, and then see the bus list.
Only ONE admin exists (ADMIN_EMAIL). The admin edits routes daily; students see changes live.

## Run locally
    npm install
    JWT_SECRET=some-long-random-text ADMIN_EMAIL=you@example.com ADMIN_PASSWORD=your-password npm start
Open http://localhost:3000 and log in with ADMIN_EMAIL / ADMIN_PASSWORD to manage buses.

## Deploy (Render example)
1. Push this folder to GitHub.
2. Render > New > Web Service > your repo. Build: `npm install`. Start: `npm start`.
3. Add a Disk mounted at `/data` and set `DB_PATH=/data/data.db` (otherwise data is lost on redeploy).
4. Set JWT_SECRET, ADMIN_EMAIL, ADMIN_PASSWORD (see .env.example).
5. Open the URL and log in as admin.

## Payments
Students pay to the UPI ID in the QR (public/upi-qr.jpg). To change it, replace that image and set UPI_ID / UPI_NAME.
There is no payment gateway, so the app cannot confirm money arrived. Each UTR can be used only once; check the Students list
against your bank/UPI statement and press Revoke on any that don't match.

## Notes
- Back up data.db regularly. Use HTTPS (Render does this automatically).
- No "forgot password" email yet. Passwords are stored hashed.
