create table if not exists users(id integer primary key, name text, email text unique, hash text,
  role text default 'student', paid integer default 0, payment_id text, paid_at integer, created_at integer);
create table if not exists buses(id integer primary key, number text unique, route text, timing text, updated_at integer);
