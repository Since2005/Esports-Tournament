# E-Sports Tournament Website

A tournament management site with **player registration**, **team registration**, **scheduled matches**, **rules**, **leaderboard**, and **admin controls**. Room details (Room ID, Room Pass, Wi-Fi Pass) are shown to players only when a match is live.

## Features

### Players
- **Register** with email (and optional password), then **register a team** (team name, captain, game UID).
- **Player dashboard**: Scheduled tab (my matches), Rules tab (tournament format), Leaderboard.
- **Room details** (Room ID, Room Pass, Wi-Fi Pass) appear only when the match status is set to **Live** by admin—not before.

### Admins
- **Staff access** at `/admin` (no credentials shown on the public site).
- **Analytics**: players count, teams count, matches count.
- **Schedule matches** between teams, set round and datetime.
- **Add/update** Room ID, Room Pass, Wi-Fi Pass and **status** (Scheduled / Live / Ended) per match.
- **Modify leaderboard** (update points by team).

### Tournament rules (as implemented)
1. **Battle Royale** among 12 teams → 8 shortlisted.
2. **Clash Royale** among those 8 → 4 shortlisted.
3. From 4 → 2.
4. From 2 → 1 winner.

## Run locally

```bash
npm install
npm start
```

Open **http://localhost:3000**.

## Admin login

- URL: **http://localhost:3000/admin**
- Username: `admin`
- Password: `admin@xianze`

Credentials exist only in server config; they are not displayed anywhere on the site.

## Tech

- **Backend**: Node.js, Express.
- **Storage**: JSON files in `./data/` (players, teams, matches, leaderboard).
- **Frontend**: HTML, CSS, vanilla JS.
