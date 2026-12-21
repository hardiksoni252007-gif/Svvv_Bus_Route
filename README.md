# College Bus Routes (final)

Students can sign up with Firebase email/password or Google Authentication to view bus routes. MongoDB stores user profiles and roles; Firebase handles sign-in and email verification. Only ONE admin exists (ADMIN_EMAIL). The admin edits routes daily; students see changes live.
MongoDB stores student accounts in the `users` collection and routes in `buses`; the admin dashboard lists all student names and emails.
The app requires Node.js 20 or newer.

## Firebase setup
1. Create a Firebase project and register a Web app.
2. In Authentication, enable Email/Password and Google sign-in providers.
3. Add your local and deployed app hostnames under Authentication > Settings > Authorized domains.
4. In Project settings, copy the Web app config values and generate a service-account private key for the server.
5. Configure Firebase's email verification template and sender in the Firebase console.

## Run locally
    npm install

Set `MONGODB_URI`, `JWT_SECRET`, `ADMIN_EMAIL`, and the Firebase settings below in `.env`, then run:

    npm start

Required Firebase variables: `FIREBASE_API_KEY`, `FIREBASE_PROJECT_ID`, `FIREBASE_APP_ID`, `FIREBASE_MESSAGING_SENDER_ID`, and `FIREBASE_SERVICE_ACCOUNT`. `FIREBASE_AUTH_DOMAIN` is optional and defaults to `<project-id>.firebaseapp.com`. Put the full service-account JSON in `FIREBASE_SERVICE_ACCOUNT`; keep it secret and never commit it. The Firebase web config is public and served to the browser by `/api/config`.

Firebase sends verification emails for email/password accounts. Users must verify their address before accessing the app; Google sign-in uses Firebase Authentication.
Create and verify the Firebase account whose email matches `ADMIN_EMAIL`, then sign in at http://localhost:3000 to manage buses.

## Deploy (Render example)
1. Push this folder to GitHub.
2. Render > New > Web Service > your repo. Build: `npm install`. Start: `npm start`.
3. Set `MONGODB_URI` to your MongoDB connection string and `MONGODB_DB` to `bus_routes` (optional).
4. Set `JWT_SECRET`, `ADMIN_EMAIL`, all required Firebase web config values, and `FIREBASE_SERVICE_ACCOUNT` in the Render environment. Set `FIREBASE_AUTH_DOMAIN` only if you use a custom auth domain. Add the deployed `*.onrender.com` hostname to Firebase's authorized domains.
5. Open the URL and log in as admin.

## Notes
- Make sure your MongoDB network access rules allow connections from Render. Use HTTPS (Render does this automatically).
- Create and verify the admin account in Firebase using `ADMIN_EMAIL`; its MongoDB role is assigned as `admin`.
- Existing email/password accounts must be created or linked in Firebase with the same verified email address. Their MongoDB profiles and roles remain in place.
- Existing records in the old SQLite database are not imported automatically.
- Passwords are managed by Firebase Authentication. Password reset UI is not included yet.
