const express = require("express");
const http = require("http");
const fs = require("fs");
const { Server } = require("socket.io");

const app = express();
const server = http.createServer(app);
const io = new Server(server);
app.use(express.static("public"));

// --- Storage: a simple JSON file. Swap for PostgreSQL when you grow. ---
const DB_FILE = process.env.DB_FILE || "data.json";
const db = fs.existsSync(DB_FILE)
  ? JSON.parse(fs.readFileSync(DB_FILE, "utf8"))
  : { users: [], messages: [] };
const save = () => fs.writeFileSync(DB_FILE, JSON.stringify(db));

const online = new Map(); // username -> socket id
const userList = () => db.users.map((name) => ({ name, online: online.has(name) }));
const pushUsers = () => io.emit("users", userList());

io.on("connection", (socket) => {
  socket.on("login", (name, cb) => {
    name = String(name || "").trim();
    if (!/^[\w.-]{2,20}$/.test(name)) {
      return cb({ error: "Use 2–20 letters, numbers, dots, dashes or underscores." });
    }
    const oldId = online.get(name);
    if (oldId && oldId !== socket.id) io.sockets.sockets.get(oldId)?.disconnect(true);

    socket.data.name = name;
    online.set(name, socket.id);
    if (!db.users.includes(name)) {
      db.users.push(name);
      save();
    }
    cb({ ok: true });
    pushUsers();
  });

  socket.on("history", (other, cb) => {
    const me = socket.data.name;
    if (!me) return;
    cb(
      db.messages
        .filter((m) => (m.from === me && m.to === other) || (m.from === other && m.to === me))
        .slice(-200)
    );
  });

  socket.on("message", (data, cb) => {
    const from = socket.data.name;
    const to = data && data.to;
    const text = String((data && data.text) || "").trim().slice(0, 2000);
    if (!from || !text || !db.users.includes(to)) return cb && cb({ error: "Not sent" });

    const msg = { from, to, text, ts: Date.now() };
    db.messages.push(msg);
    save();
    new Set([from, to]).forEach((n) => {
      const id = online.get(n);
      if (id) io.to(id).emit("message", msg);
    });
    cb && cb({ ok: true });
  });

  socket.on("disconnect", () => {
    const name = socket.data.name;
    if (name && online.get(name) === socket.id) {
      online.delete(name);
      pushUsers();
    }
  });
});

const PORT = process.env.PORT || 3000;
server.listen(PORT, () => console.log(`Pigeon running on http://localhost:${PORT}`));
  
