import express from "express";
import helmet from "helmet";
import { rateLimit } from "express-rate-limit";
import bcrypt from "bcryptjs";
import { randomBytes, randomUUID, createHash } from "node:crypto";
import jwt from "jsonwebtoken";

const randomToken = () => randomBytes(32).toString("hex");
const digest = (value) => createHash("sha256").update(value).digest("hex");
const scope = { issuer: "auth-demo", audience: "auth-api" };
const unauthorized = (res) =>
  res.status(401).json({ error: "Invalid credentials or session" });

export async function createApp(db, secret) {
  if (!/^[a-f0-9]{64}$/.test(secret))
    throw Error("Generate a 32-byte hex JWT_SECRET");
  const users = db.collection("users");
  const sessions = db.collection("sessions");
  await users.createIndex({ email: 1 }, { unique: true });
  await sessions.createIndex({ refreshHash: 1 }, { unique: true });
  await sessions.createIndex({ expiresAt: 1 }, { expireAfterSeconds: 0 });
  const dummy = await bcrypt.hash(randomToken(), 12);
  const app = express();
  app.use(
    helmet(),
    (req, res, next) => {
      res.set("Cache-Control", "no-store");
      next();
    },
    rateLimit({ windowMs: 60000, limit: 100 }),
    express.json({ limit: "4kb" }),
  );

  function credentials(req, res, next) {
    const { email, password } = req.body ?? {};
    if (
      typeof email !== "string" ||
      email.length > 254 ||
      !/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(email.trim()) ||
      typeof password !== "string" ||
      Array.from(password).length < 12 ||
      Buffer.byteLength(password) > 72
    )
      return res
        .status(400)
        .json({
          error:
            "Provide an email and a password of at least 12 characters and at most 72 bytes",
        });
    req.credentials = { email: email.trim().toLowerCase(), password };
    next();
  }
  const limit = rateLimit({ windowMs: 60000, limit: 10 });
  app.post("/register", limit, credentials, async (req, res) => {
    const { email, password } = req.credentials;
    try {
      await users.insertOne({
        _id: randomUUID(),
        email,
        passwordHash: await bcrypt.hash(password, 12),
      });
      res.status(201).json({ email });
    } catch (error) {
      if (error.code === 11000)
        return res.status(409).json({ error: "Email already registered" });
      throw error;
    }
  });

  function tokens(session, refreshToken) {
    const accessToken = jwt.sign({ sid: session._id }, secret, {
      ...scope,
      algorithm: "HS256",
      subject: session.userId,
      expiresIn: "15m",
      jwtid: randomUUID(),
    });
    return { accessToken, refreshToken };
  }
  app.post("/login", limit, credentials, async (req, res) => {
    const { email, password } = req.credentials;
    const user = await users.findOne({ email });
    const match = await bcrypt.compare(password, user?.passwordHash ?? dummy);
    if (!match || !user) return unauthorized(res);
    const refreshToken = randomToken();
    const session = {
      _id: randomUUID(),
      userId: user._id,
      refreshHash: digest(refreshToken),
      expiresAt: new Date(Date.now() + 7 * 86400000),
    };
    await sessions.insertOne(session);
    res.json(tokens(session, refreshToken));
  });

  app.post("/refresh", async (req, res) => {
    const previous = req.body?.refreshToken;
    if (typeof previous !== "string" || !/^[a-f0-9]{64}$/.test(previous))
      return unauthorized(res);
    const next = randomToken();
    // Only one concurrent request can consume this token.
    const session = await sessions.findOneAndUpdate(
      { refreshHash: digest(previous), expiresAt: { $gt: new Date() } },
      { $set: { refreshHash: digest(next) } },
    );
    if (!session) return unauthorized(res);
    res.json(tokens(session, next));
  });

  async function authenticate(req, res, next) {
    const token = req.get("authorization")?.match(/^Bearer (\S+)$/i)?.[1];
    let claims;
    try {
      claims = jwt.verify(token, secret, { ...scope, algorithms: ["HS256"] });
    } catch {
      return unauthorized(res);
    }
    if (
      typeof claims.sid !== "string" ||
      typeof claims.sub !== "string" ||
      typeof claims.exp !== "number"
    )
      return unauthorized(res);
    req.session = await sessions.findOne({
      _id: claims.sid,
      userId: claims.sub,
      expiresAt: { $gt: new Date() },
    });
    if (!req.session) return unauthorized(res);
    next();
  }
  app.get("/me", authenticate, async (req, res) => {
    const user = await users.findOne(
      { _id: req.session.userId },
      { projection: { email: 1 } },
    );
    if (!user) return unauthorized(res);
    res.json(user);
  });
  app.post("/logout", authenticate, async (req, res) => {
    await sessions.deleteOne({ _id: req.session._id });
    res.sendStatus(204);
  });
  app.use((error, req, res, next) => {
    const status = [400, 413, 415].includes(error.status) ? error.status : 500;
    res
      .status(status)
      .json({
        error:
          status === 500 ? "Internal server error" : "Invalid request body",
      });
  });
  return app;
}
