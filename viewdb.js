app.get('/admin/db/users', auth, admin, (req, res) => {
  res.json(
    db.prepare('SELECT * FROM users').all()
  );
});