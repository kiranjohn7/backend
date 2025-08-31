import express from "express";
import cors from "cors";
import bcrypt from "bcryptjs";
import { nanoid } from "nanoid";

const app = express();

const ALLOWED_ORIGINS = ["http://localhost:5173", "https://euphonious-biscotti-b7af5c.netlify.app"];

const corsOptions = {
  origin: ALLOWED_ORIGINS,
  methods: ["GET", "POST", "PUT", "DELETE", "OPTIONS"],
  allowedHeaders: ["Content-Type", "Authorization", "x-session-id"],
  credentials: false, 
};

app.use(cors(corsOptions));
app.options("*", cors(corsOptions));

app.use(express.json());

const users = [
  {
    id: "u_1",
    name: "Jane Developer",
    email: "user@example.com",
    passwordHash: bcrypt.hashSync("password123", 10),
  },
];

const sessions = new Map(); 

const sanitizeUser = (u) => ({ id: u.id, name: u.name, email: u.email });

const authMiddleware = (req, res, next) => {
  const sid = req.header("x-session-id");
  if (!sid) return res.status(401).json({ message: "Unauthorized" });

  const userId = sessions.get(sid);
  if (!userId) return res.status(401).json({ message: "Unauthorized" });

  const user = users.find((u) => u.id === userId);
  if (!user) return res.status(401).json({ message: "Unauthorized" });

  req.user = user;
  req.sessionId = sid;
  next();
};

app.post("/api/auth/register", async (req, res) => {
  const { name, email, password } = req.body || {};
  if (!name || !email || !password) {
    return res
      .status(400)
      .json({ message: "Name, email and password are required." });
  }

  const exists = users.find(
    (u) => u.email.toLowerCase() === email.toLowerCase()
  );
  if (exists) return res.status(409).json({ message: "Email already in use." });

  const passwordHash = await bcrypt.hash(password, 10);
  const user = { id: nanoid(), name, email, passwordHash };
  users.push(user);

  const sessionId = nanoid();
  sessions.set(sessionId, user.id);

  return res.status(201).json({ sessionId, user: sanitizeUser(user) });
});

app.post("/api/auth/login", async (req, res) => {
  const { email, password } = req.body || {};
  if (!email || !password) {
    return res
      .status(400)
      .json({ message: "Email and password are required." });
  }

  const user = users.find(
    (u) => u.email.toLowerCase() === email.toLowerCase()
  );
  if (!user) return res.status(401).json({ message: "Invalid credentials." });

  const ok = await bcrypt.compare(password, user.passwordHash);
  if (!ok) return res.status(401).json({ message: "Invalid credentials." });

  const sessionId = nanoid();
  sessions.set(sessionId, user.id);

  return res.json({ sessionId, user: sanitizeUser(user) });
});

app.post("/api/auth/logout", authMiddleware, (req, res) => {
  sessions.delete(req.sessionId);
  return res.json({ ok: true });
});

app.get("/api/auth/me", authMiddleware, (req, res) => {
  return res.json({ user: sanitizeUser(req.user) });
});

const PORT = process.env.PORT || 5001;
app.listen(PORT, () =>
  console.log(`Auth API running at http://localhost:${PORT}`)
);