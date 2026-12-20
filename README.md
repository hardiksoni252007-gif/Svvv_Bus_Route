# College Bus Routes (final)

Students can sign up with Firebase email/password or Google Authentication to view bus routes. MongoDB stores user profiles and roles; Firebase handles sign-in and email verification. Only ONE admin exists (ADMIN_EMAIL). The admin edits routes daily; students see changes live.
MongoDB stores student accounts in `users`, admin-only predefined route names in `route_presets`, first-shift allocations in `first_shift_buses`, and second-shift allocations in `second_shift_buses`. Bus allocations can include optional student-visible details and are stored by date. When an admin changes a shift date, the current buses are copied to the new date without removing the old date's entries; buses already allocated on the destination date are preserved. On startup, the app creates the shift collections, migrates existing route records from `buses` once, and seeds the admin route-name list from those allocations. This runs against whichever MongoDB database is configured, both locally and when deployed. New accounts are saved with `email_verified: false` and cannot access the app until Firebase verifies their email; verified sessions update the record to `true`.
The app requires Node.js 20.19 or newer.

## Firebase setup
1. Create a Firebase project and register a Web app.
2. In Authentication, enable Email/Password and Google sign-in providers.
3. Add your local and deployed app hostnames under Authentication > Settings > Authorized domains.
4. In Project settings, copy the Web app config values.
5. Configure Firebase's email verification template and sender in the Firebase console.

## Run locally
    npm install

Set `MONGODB_URI`, `ADMIN_EMAIL`, and the Firebase settings below in `.env`, then run:

    npm start

Required Firebase variables: `FIREBASE_API_KEY`, `FIREBASE_PROJECT_ID`, `FIREBASE_APP_ID`, and `FIREBASE_MESSAGING_SENDER_ID`. `FIREBASE_AUTH_DOMAIN` is optional and defaults to `<project-id>.firebaseapp.com`. The backend verifies Firebase ID tokens against Google's public signing keys; no Firebase service-account key or `JWT_SECRET` is needed. The app cookie expires with the short-lived Firebase ID token and renews when Firebase refreshes that token. Disabling an account takes effect for this app when its current ID token expires (typically within an hour). The Firebase web config is public and served to the browser by `/api/config`.

Firebase sends verification emails for email/password accounts. Users must verify their address before accessing the app; Google sign-in uses Firebase Authentication.
Create and verify the Firebase account whose email matches `ADMIN_EMAIL`, then sign in at http://localhost:3000 to manage buses.

## Deploy (Render example)
1. Push this folder to GitHub.
2. Render > New > Web Service > your repo. Build: `npm install`. Start: `npm start`.
3. Set `MONGODB_URI` to your MongoDB connection string and `MONGODB_DB` to `bus_routes` (optional). The app creates and migrates the shift collections in this database on startup.
4. Set `ADMIN_EMAIL` and all required Firebase web config values in the Render environment. Set `FIREBASE_AUTH_DOMAIN` only if you use a custom auth domain. Add the exact deployed hostname (for example, `svvv-bus-route.onrender.com`) to Firebase's authorized domains.
5. Open the URL and log in as admin.

## Notes
- Make sure your MongoDB network access rules allow connections from Render. Use HTTPS (Render does this automatically).
- Create and verify the admin account in Firebase using `ADMIN_EMAIL`; its MongoDB role is assigned as `admin`.
- Existing email/password accounts must be created or linked in Firebase with the same verified email address. Their MongoDB profiles and roles remain in place.
- Existing records in the old SQLite database are not imported automatically.
- Passwords are managed by Firebase Authentication. Password reset UI is not included yet.
