# NestJS JWT authentication

Sign-up, login, token refresh and logout with NestJS, Prisma and PostgreSQL. Built in 2023, tests added in 2027.

## How it works

- **Two tokens.** The access token lasts 15 minutes and is sent with every request. The refresh token lasts 7 days and is only used to get a new pair. Each one is signed with its own secret, so one can't be used in place of the other.
- **Refresh tokens are replaced on every use.** The server stores a hash of the latest one, so an older token stops working as soon as it has been used.
- **Logout ends the session.** It deletes the stored hash, so the refresh token can't be used again. An access token that was already issued works until it expires, at most 15 minutes later.
- **Nothing sensitive is stored as plain text.** Passwords and refresh tokens are hashed with Argon2.
- **Routes are private by default.** A global guard protects every route, and public ones are marked with `@Public()`.

## Endpoints

| Method | Path | Send | Returns |
| --- | --- | --- | --- |
| POST | `/auth/signup` | `email`, `password`, optional `firstName` and `lastName` | access and refresh tokens |
| POST | `/auth/login` | `email`, `password` | access and refresh tokens |
| POST | `/auth/refresh` | refresh token as `Authorization: Bearer <token>` | a new pair of tokens |
| POST | `/auth/logout` | access token as `Authorization: Bearer <token>` | a confirmation message |

## Run it

You need Node.js and Docker.

```bash
npm install
cp .env.example .env        # then set your own secrets
docker compose up -d        # PostgreSQL on port 5434
npx prisma migrate deploy
npx prisma generate
npm run start:dev           # http://localhost:3000
```

Try it:

```bash
curl -X POST http://localhost:3000/auth/signup \
  -H "Content-Type: application/json" \
  -d '{"email":"me@example.com","password":"a-long-password"}'
```

## Tests

```bash
npx prisma generate
npm run test:e2e
```

The tests send real HTTP requests to the app and use an in-memory store, so they don't need a database. They cover sign-up, wrong passwords, token replacement and logout.

## Known limits

- One session per user: logging in on a second device replaces the first device's refresh token.
- There is no rate limit on login yet.
