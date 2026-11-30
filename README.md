# Neighborly

A friends-only social network: accounts, friend requests, a chronological feed, photo posts, events with RSVPs,
likes, comments, profiles (photo, cover, bio, personal details, work), groups, "keep me signed in", and password reset with a one-time recovery code.
Node + Express + SQLite on the back end, one static HTML file on the front end. MIT licensed.

## Run it
```
npm install
npm start        # http://localhost:3000
```
Environment variables: `SECRET` (token signing key, set a long random string), `PORT`, `DB` (SQLite file path).

## Deploy on Render
1. Push this folder to GitHub.
2. New > Web Service > pick the repo. Build command `npm install`, start command `npm start`.
3. Add `SECRET` with a long random value.
4. SQLite lives in a file, and Render's default disk is erased on each deploy. Attach a persistent disk
   (mounted at `/data`) and set `DB=/data/neighborly.db`, or move to Postgres.

## Layout
- `server.js`: schema, auth (scrypt + signed tokens), and the JSON API
- `public/index.html`: the whole UI (vanilla JS). Photos are shrunk in the browser and stored as small JPEGs.

## Ideas for next steps
Notifications, pagination, rate limiting, deleting posts, other people's profile pages, Postgres.
