# College Bus Routes (final)

Students create a free account (email + password) to view bus routes. Only ONE admin exists (ADMIN_EMAIL). The admin edits routes daily; students see changes live.
MongoDB stores student accounts in the `users` collection and routes in `buses`; the admin dashboard lists all student names and emails.

## Run locally
    npm install

Set `MONGODB_URI`, `JWT_SECRET`, `ADMIN_EMAIL`, and `ADMIN_PASSWORD` in `.env`, then run:

    npm start

`MONGODB_DB` is optional and defaults to `bus_routes`.
Open http://localhost:3000 and log in with ADMIN_EMAIL / ADMIN_PASSWORD to manage buses.

## Deploy (Render example)
1. Push this folder to GitHub.
2. Render > New > Web Service > your repo. Build: `npm install`. Start: `npm start`.
3. Set `MONGODB_URI` to your MongoDB connection string and `MONGODB_DB` to `bus_routes` (optional).
4. Set `JWT_SECRET`, `ADMIN_EMAIL`, and `ADMIN_PASSWORD` in the Render environment.
5. Open the URL and log in as admin.

## Notes
- Make sure your MongoDB network access rules allow connections from Render. Use HTTPS (Render does this automatically).
- Existing records in the old SQLite database are not imported automatically.
- No "forgot password" email yet. Passwords are stored hashed.
