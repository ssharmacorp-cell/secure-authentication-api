import test from "node:test";
import assert from "node:assert/strict";
import { randomBytes, randomUUID } from "node:crypto";
import { MongoClient } from "mongodb";
import { once } from "node:events";
import { createApp } from "../app.js";

test("Authentication lifecycle", async (t) => {
  const client = new MongoClient(
    process.env.TEST_MONGODB_URI || "mongodb://127.0.0.1:27017",
    { serverSelectionTimeoutMS: 3000 },
  );
  const db = client.db("auth_test_" + randomUUID());
  t.after(async () => {
    try {
      await db.dropDatabase();
    } finally {
      await client.close();
    }
  });
  const app = await createApp(db, randomBytes(32).toString("hex"));
  const server = app.listen(0, "127.0.0.1");
  await once(server, "listening");
  t.after(() => server.close());
  async function call(path, body, token) {
    return fetch("http://127.0.0.1:" + server.address().port + path, {
      method: body ? "POST" : "GET",
      headers: {
        "Content-Type": "application/json",
        ...(token ? { Authorization: "Bearer " + token } : {}),
      },
      body: JSON.stringify(body),
    });
  }
  const input = {
    email: "Demo@example.com",
    password: randomBytes(18).toString("hex"),
  };
  await t.test(
    "register validates length, hashes passwords and enforces uniqueness",
    async () => {
      assert.equal(
        (await call("/register", { ...input, password: "é".repeat(37) }))
          .status,
        400,
      );
      assert.equal((await call("/register", input)).status, 201);
      assert.equal((await call("/register", input)).status, 409);
      const user = await db.collection("users").findOne();
      assert.match(user.passwordHash, /^\$2/);
      assert.equal(user.password, undefined);
    },
  );
  await t.test(
    "reject bad credentials and missing or malformed access tokens",
    async () => {
      assert.equal(
        (await call("/login", { ...input, password: "incorrect-password" }))
          .status,
        401,
      );
      for (const token of [undefined, "invalid"])
        assert.equal((await call("/me", undefined, token)).status, 401);
    },
  );
  const login = await call("/login", input);
  assert.equal(login.status, 200);
  const { accessToken, refreshToken } = await login.json();
  const me = await call("/me", undefined, accessToken);
  assert.equal(me.status, 200);
  assert.deepEqual(Object.keys(await me.json()).sort(), ["_id", "email"]);
  await t.test(
    "refresh is single-use even under concurrent requests",
    async () => {
      const refresh = () => call("/refresh", { refreshToken });
      const results = await Promise.all([refresh(), refresh()]);
      assert.deepEqual(results.map((r) => r.status).sort(), [200, 401]);
      const rotated = await results.find((r) => r.ok).json();
      assert.notEqual(rotated.refreshToken, refreshToken);
      assert.equal(
        (await call("/logout", {}, rotated.accessToken)).status,
        204,
      );
      assert.equal((await call("/me", undefined, accessToken)).status, 401);
      assert.equal(
        (await call("/refresh", { refreshToken: rotated.refreshToken })).status,
        401,
      );
    },
  );
  await t.test("expired sessions fail before MongoDB cleanup", async () => {
    const pair = await (await call("/login", input)).json();
    await db
      .collection("sessions")
      .updateMany({}, { $set: { expiresAt: new Date(0) } });
    assert.equal((await call("/me", undefined, pair.accessToken)).status, 401);
    assert.equal(
      (await call("/refresh", { refreshToken: pair.refreshToken })).status,
      401,
    );
  });
});
