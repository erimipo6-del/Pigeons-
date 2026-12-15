const express = require("express");
const http = require("http");
const crypto = require("crypto");
const { Pool } = require("pg");
const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");
const webpush = require("web-push");
const { Server } = require("socket.io");

if (!process.env.DATABASE_URL) {
  console.error("Missing DATABASE_URL. Add it in Render > Environment.");
  process.exit(1);
}

const pool = new Pool({ connectionString: process.env.DATABASE_URL, ssl: { rejectUnauthorized: false } });
const q = (sql, params) => pool.query(sql, params).then((r) => r.rows);

const app = express();
app.set("trust proxy", 1);
const server = http.createServer(app);
const io = new Server(server);
app.use(express.json());
app.use(express.static("public"));

let SECRET, VAPID_PUBLIC;

// Reads a saved setting, or creates it once (so you never have to set secrets by hand).
async function setting(key, make) {
  await q("insert into settings(key,value) values($1,$2) on conflict do nothing", [key, make()]);
  return (await q("select value from settings where key=$1", [key]))[0].value;
}

async function init() {
  await pool.query(`
    create table if not exists users(id serial primary key, username text unique not null, hash text not null);
    create table if not exists chats(id serial primary key, name text, is_group boolean not null default false);
    create table if not exists members(
      chat_id int references chats(id) on delete cascade,
      user_id int references users(id) on delete cascade,
      last_read int not null default 0,
      primary key(chat_id, user_id));
    create table if not exists messages(
      id serial primary key,
      chat_id int references chats(id) on delete cascade,
      user_id int references users(id),
      text text not null,
      ts timestamptz not null default now());
    create table if not exists push_subs(
      endpoint text primary key,
      user_id int references users(id) on delete cascade,
      sub jsonb not null);
    create table if not exists settings(key text primary key, value text not null);
  `);
  SECRET = await setting("secret", () => crypto.randomBytes(32).toString("hex"));
  const v = JSON.parse(await setting("vapid", () => JSON.stringify(webpush.generateVAPIDKeys())));
  VAPID_PUBLIC = v.publicKey;
  webpush.setVapidDetails("mailto:pigeon@example.com", v.publicKey, v.privateKey);
}

// ---------- Sign up / log in ----------
const fails = new Map();
app.post("/api/auth", async (req, res) => {
  try {
    const username = String(req.body.username || "").trim().toLowerCase();
    const password = String(req.body.password || "");
    if (!/^[a-z0-9._-]{2,20}$/.test(username)) {
      return res.status(400).json({ error: "Username: 2–20 letters, numbers, dots, dashes or underscores." });
    }
    if (password.length < 6 || password.length > 100) {
      return res.status(400).json({ error: "Password must be 6–100 characters." });
    }
    const key = req.ip + username;
    const f = fails.get(key) || { n: 0, t: 0 };
    if (Date.now() - f.t > 15 * 60 * 1000) f.n = 0;
    if (f.n >= 5) return res.status(429).json({ error: "Too many tries. Wait 15 minutes." });

    let user;
    if (req.body.mode === "register") {
      const hash = await bcrypt.hash(password, 10);
      user = (await q("insert into users(username,hash) values($1,$2) on conflict do nothing returning id,username", [username, hash]))[0];
      if (!user) return res.status(409).json({ error: "That username is taken." });
    } else {
      user = (await q("select id,username,hash from users where username=$1", [username]))[0];
      if (!user || !(await bcrypt.compare(password, user.hash))) {
        f.n++; f.t = Date.now(); fails.set(key, f);
        return res.status(401).json({ error: "Wrong username or password." });
      }
    }
    fails.delete(key);
    const token = jwt.sign({ id: user.id, username: user.username }, SECRET, { expiresIn: "30d" });
    res.json({ token, username: user.username });
  } catch (e) {
    console.error(e);
    res.status(500).json({ error: "Server error. Try again." });
  }
});
app.get("/api/vapid", (req, res) => res.json({ key: VAPID_PUBLIC }));

// ---------- Helpers ----------
const online = new Map(); // userId -> { name, n }
const pushOnline = () => io.emit("online", [...online.values()].map((u) => u.name));
const refresh = (ids) => ids.forEach((id) => io.to("u:" + id).emit("chats:changed"));
const isMember = async (chatId, userId) =>
  (await q("select 1 from members where chat_id=$1 and user_id=$2", [chatId, userId])).length > 0;
const markRead = (chatId, userId) =>
  q(`update members set last_read=(select coalesce(max(id),0) from messages where chat_id=$1)
     where chat_id=$1 and user_id=$2`, [chatId, userId]);

const chatsFor = (userId) =>
  q(`select c.id, c.is_group,
       case when c.is_group then c.name else
         (select u.username from members m2 join users u on u.id=m2.user_id
          where m2.chat_id=c.id and m2.user_id<>$1 limit 1) end as name,
       (select text from messages where chat_id=c.id order by id desc limit 1) as last_text,
       (select ts from messages where chat_id=c.id order by id desc limit 1) as last_ts,
       (select count(*)::int from messages where chat_id=c.id and id>m.last_read and user_id<>$1) as unread
     from chats c join members m on m.chat_id=c.id and m.user_id=$1
     where c.is_group or exists (select 1 from messages x where x.chat_id=c.id)
     order by last_ts desc nulls last, c.id desc`, [userId]);

async function notify(userIds, msg) {
  if (!userIds.length) return;
  const chat = (await q("select is_group, name from chats where id=$1", [msg.chatId]))[0];
  const body = msg.text.slice(0, 120);
  const payload = JSON.stringify({
    title: chat.is_group ? chat.name : msg.from,
    body: chat.is_group ? `${msg.from}: ${body}` : body,
    tag: "chat-" + msg.chatId,
  });
  const subs = await q("select endpoint, sub from push_subs where user_id = any($1)", [userIds]);
  await Promise.all(
    subs.map((s) =>
      webpush.sendNotification(s.sub, payload).catch((e) => {
        if (e.statusCode === 404 || e.statusCode === 410) return q("delete from push_subs where endpoint=$1", [s.endpoint]);
        console.error("push failed", e.statusCode);
      })
    )
  );
}

// ---------- Real-time ----------
io.use((socket, next) => {
  try {
    socket.data.user = jwt.verify(socket.handshake.auth.token, SECRET);
    next();
  } catch {
    next(new Error("auth"));
  }
});

io.on("connection", (socket) => {
  const me = socket.data.user;
  socket.join("u:" + me.id);
  const o = online.get(me.id) || { name: me.username, n: 0 };
  o.n++;
  online.set(me.id, o);
  pushOnline();

  // Every event is (payload, callback). Errors never crash the server.
  const on = (ev, fn) =>
    socket.on(ev, async (data, cb) => {
      cb = typeof cb === "function" ? cb : () => {};
      try { await fn(data, cb); } catch (e) { console.error(e); cb({ error: "Something went wrong." }); }
    });

  on("chats", async (_, cb) => cb({ chats: await chatsFor(me.id) }));

  on("users", async (_, cb) =>
    cb({ users: (await q("select username from users where id<>$1 order by username", [me.id])).map((r) => r.username) }));

  on("dm", async (username, cb) => {
    const other = (await q("select id from users where username=$1", [String(username)]))[0];
    if (!other || other.id === me.id) return cb({ error: "No such user." });
    let chat = (await q(
      `select c.id from chats c
       join members a on a.chat_id=c.id and a.user_id=$1
       join members b on b.chat_id=c.id and b.user_id=$2
       where not c.is_group limit 1`, [me.id, other.id]))[0];
    if (!chat) {
      chat = (await q("insert into chats(is_group) values(false) returning id"))[0];
      await q("insert into members(chat_id,user_id) values($1,$2),($1,$3)", [chat.id, me.id, other.id]);
    }
    cb({ id: chat.id });
  });

  on("group", async ({ name, members }, cb) => {
    name = String(name || "").trim().slice(0, 40);
    const names = [...new Set((members || []).map(String))];
    const rows = names.length ? await q("select id from users where username = any($1)", [names]) : [];
    const ids = [...new Set([me.id, ...rows.map((r) => r.id)])];
    if (!name || ids.length < 3) return cb({ error: "Add a name and at least two other people." });
    const chat = (await q("insert into chats(name,is_group) values($1,true) returning id", [name]))[0];
    await q("insert into members(chat_id,user_id) select $1::int, unnest($2::int[])", [chat.id, ids]);
    refresh(ids);
    cb({ id: chat.id });
  });

  on("history", async (chatId, cb) => {
    if (!(await isMember(chatId, me.id))) return cb({ error: "Not allowed." });
    const messages = await q(
      `select * from (
         select m.id, m.chat_id as "chatId", u.username as "from", m.text, m.ts
         from messages m join users u on u.id=m.user_id
         where m.chat_id=$1 order by m.id desc limit 200) t
       order by id`, [chatId]);
    await markRead(chatId, me.id);
    cb({ messages });
  });

  on("read", async (chatId, cb) => { await markRead(chatId, me.id); cb({ ok: true }); });

  on("message", async ({ chatId, text }, cb) => {
    text = String(text || "").trim().slice(0, 2000);
    if (!text || !(await isMember(chatId, me.id))) return cb({ error: "Not sent." });
    const ins = (await q("insert into messages(chat_id,user_id,text) values($1,$2,$3) returning id, ts", [chatId, me.id, text]))[0];
    const msg = { id: ins.id, chatId, from: me.username, text, ts: ins.ts };
    const ids = (await q("select user_id from members where chat_id=$1", [chatId])).map((r) => r.user_id);
    ids.forEach((id) => io.to("u:" + id).emit("message", msg));
    notify(ids.filter((id) => id !== me.id), msg).catch(console.error);
    cb({ ok: true });
  });

  on("subscribe", async (sub, cb) => {
    if (!sub || !sub.endpoint) return cb({ error: "Bad subscription." });
    await q(
      `insert into push_subs(endpoint,user_id,sub) values($1,$2,$3)
       on conflict (endpoint) do update set user_id=$2, sub=$3`, [sub.endpoint, me.id, sub]);
    cb({ ok: true });
  });

  on("unsubscribe", async (endpoint, cb) => {
    await q("delete from push_subs where endpoint=$1 and user_id=$2", [String(endpoint), me.id]);
    cb({ ok: true });
  });

  socket.on("disconnect", () => {
    const u = online.get(me.id);
    if (u && --u.n <= 0) online.delete(me.id);
    pushOnline();
  });
});

const PORT = process.env.PORT || 3000;
init()
  .then(() => server.listen(PORT, () => console.log("Pigeon running on port " + PORT)))
  .catch((e) => { console.error(e); process.exit(1); });
      
