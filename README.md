# Secure Authentication API

A local Node.js and Express demo of password login, short-lived JWTs and revocable MongoDB sessions. Each login gets its own session, so logging out on one device leaves other devices signed in.

## Run locally

Use Node.js 24 and a running local MongoDB instance (tested with MongoDB 7). From the cloned repository, run these commands in Bash.

```bash
npm ci
node -e "const fs=require('node:fs'); fs.writeFileSync('.env',fs.readFileSync('.env.example','utf8').replace('JWT_SECRET=', 'JWT_SECRET='+require('node:crypto').randomBytes(32).toString('hex')), {flag:'wx',mode:0o600})"
npm test
npm start
```

The setup command creates a private .env file once and refuses to overwrite it. Edit MONGODB_URI there if needed. Keep that file out of Git. [Integration tests](tests/auth.test.js) use a randomly named temporary database on localhost and drop it on completion. Set TEST_MONGODB_URI in your shell to use another disposable test server.

## Try a session

In another Bash terminal with curl and jq installed, use a throwaway password of at least 12 characters and at most 72 UTF-8 bytes.

```bash
api=http://127.0.0.1:3000
read -rs -p 'Demo password: ' password
echo
credentials=$(printf '%s' "$password" | jq -Rs '{email:"demo@example.com",password:.}')
unset password
post() { curl -fsS --json @- "$api/$1"; }
post register <<< "$credentials"
pair=$(post login <<< "$credentials")
unset credentials
pair=$(jq '{refreshToken}' <<< "$pair" | post refresh)
access=$(jq -r .accessToken <<< "$pair")
curl -fsS -H "Authorization: Bearer $access" "$api/me"
curl -fsS -X POST -H "Authorization: Bearer $access" "$api/logout"
unset access pair
```

Skip registration if you already created the account. Logout returns an empty successful response.

## How requests work

[server.js](server.js) connects to MongoDB and binds to localhost. [app.js](app.js) builds the indexes, applies Helmet headers, disables caching, limits JSON to 4 KB and caps requests per IP at 100 per minute. Registration and login share a tighter limit of 10 per minute.

| Route | Input | Result |
| --- | --- | --- |
| POST /register | JSON email and password | 201 with normalized email, 409 for duplicates |
| POST /login | Same credentials | 200 with accessToken and refreshToken |
| GET /me | Bearer access token | 200 with user ID and email |
| POST /refresh | JSON refreshToken | 200 with a replacement pair |
| POST /logout | Bearer access token | 204 and session deletion |

1. Registration normalizes email and stores a salted bcrypt hash at cost 12. The byte limit prevents silent bcrypt truncation. Login uses bcrypt.compare and returns the same 401 for an unknown email or incorrect password.
2. Login signs a 15-minute HS256 access JWT with JWT_SECRET. Its readable payload includes user and session IDs. The server stores only a SHA-256 digest of the separate random 32-byte refresh token.
3. The authenticate middleware verifies the signature, algorithm, issuer, audience and expiration. It checks the matching live session on each protected request. A missing or expired session returns 401 even before MongoDB removes expired records.
4. Refresh atomically replaces the digest. Discard the previous refresh token immediately. The session expires seven days after login regardless of refreshes. Earlier access tokens remain usable until expiry or logout.
5. Logout deletes the session, invalidating both token types for future requests. If the access JWT has expired, refresh first.

## Deployment considerations

This example returns bearer credentials in JSON for API clients. Keep them out of logs and URLs. Use HTTPS outside localhost. Before deploying, configure trusted proxies, shared rate limits, database access controls and secret rotation. For browser clients, design secure cookie storage and CSRF protection. Registration currently reveals whether an email exists.

[MIT license](LICENSE)
