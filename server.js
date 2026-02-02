const express = require('express');
const path = require('path');
const fs = require('fs');
const bodyParser = require('body-parser');
const bcrypt = require('bcryptjs');
const cors = require('cors');

const app = express();
const PORT = process.env.PORT || 3000;

// Enable CORS for all origins
app.use(cors());

// Serve static files from public directory
app.use(express.static(path.join(__dirname, 'public')));

// Admin credentials - stored server-side only, never exposed to client
const ADMIN_USERNAME = 'admin';
const ADMIN_PASSWORD_HASH = bcrypt.hashSync('admin@xianze', 10);

// Admin auth middleware
const adminAuth = (req, res, next) => {
  const token = req.headers.authorization || req.body?.token || req.query.token;
  if (!token || !token.startsWith('admin-')) {
    return res.status(401).json({ success: false, message: 'Unauthorized' });
  }
  next();
};

// Config helper functions
function getConfig() {
  try {
    return JSON.parse(fs.readFileSync(CONFIG_FILE, 'utf8'));
  } catch { return { tournamentLocked: false }; }
}

function setConfig(config) {
  fs.writeFileSync(CONFIG_FILE, JSON.stringify(config, null, 2));
}

function isTournamentLocked() {
  return getConfig().tournamentLocked === true;
}

const DATA_DIR = path.join(__dirname, 'data');
const PLAYERS_FILE = path.join(DATA_DIR, 'players.json');
const TEAMS_FILE = path.join(DATA_DIR, 'teams.json');
const MATCHES_FILE = path.join(DATA_DIR, 'matches.json');
const LEADERBOARD_FILE = path.join(DATA_DIR, 'leaderboard.json');
const PASSWORD_RESET_FILE = path.join(DATA_DIR, 'password-reset-requests.json');
const CONFIG_FILE = path.join(DATA_DIR, 'config.json');

function ensureDataDir() {
  if (!fs.existsSync(DATA_DIR)) fs.mkdirSync(DATA_DIR, { recursive: true });
  const defaults = { [PLAYERS_FILE]: [], [TEAMS_FILE]: [], [MATCHES_FILE]: [], [LEADERBOARD_FILE]: [], [PASSWORD_RESET_FILE]: [], [CONFIG_FILE]: { tournamentLocked: false } };
  Object.entries(defaults).forEach(([f, v]) => { if (!fs.existsSync(f)) fs.writeFileSync(f, JSON.stringify(v)); });
}

function readJson(file, defaultVal = []) {
  try {
    return JSON.parse(fs.readFileSync(file, 'utf8'));
  } catch { return defaultVal; }
}

function writeJson(file, data) {
  fs.writeFileSync(file, JSON.stringify(data, null, 2));
}

ensureDataDir();

app.use(bodyParser.json());
app.use(bodyParser.urlencoded({ extended: true }));

// ========== AUTH & PAGES ==========

// Admin login — credentials never sent to client
app.post('/api/admin/login', (req, res) => {
  const { username, password } = req.body || {};
  if (!username || !password) {
    return res.status(400).json({ success: false, message: 'Username and password required' });
  }
  if (username !== ADMIN_USERNAME) {
    return res.status(401).json({ success: false, message: 'Invalid credentials' });
  }
  if (!bcrypt.compareSync(password, ADMIN_PASSWORD_HASH)) {
    return res.status(401).json({ success: false, message: 'Invalid credentials' });
  }
  res.json({ success: true, token: 'admin-' + Date.now() });
});

// Admin logout (client-side, but endpoint for consistency)
app.post('/api/admin/logout', adminAuth, (req, res) => {
  res.json({ success: true });
});

// Player register with email
app.post('/api/player/register', (req, res) => {
  const { email, name, password } = req.body || {};
  if (!email) return res.status(400).json({ success: false, message: 'Email required' });
  const players = readJson(PLAYERS_FILE);
  if (players.some(p => p.email.toLowerCase() === email.toLowerCase())) {
    return res.status(400).json({ success: false, message: 'Email already registered' });
  }
  const id = 'p' + Date.now();
  const hash = password ? bcrypt.hashSync(password, 10) : '';
  players.push({ id, email: email.toLowerCase(), name: name || '', passwordHash: hash });
  writeJson(PLAYERS_FILE, players);
  res.json({ success: true, playerId: id, email });
});

// Player login (email-based) — verifies credentials, returns only that account's data
app.post('/api/player/login', (req, res) => {
  const { email, password } = req.body || {};
  if (!email) return res.status(400).json({ success: false, message: 'Email required' });
  const players = readJson(PLAYERS_FILE);
  const p = players.find(x => x.email.toLowerCase() === email.toLowerCase());
  if (!p) return res.status(401).json({ success: false, message: 'Email not registered' });
  if (p.passwordHash && !bcrypt.compareSync(password || '', p.passwordHash)) {
    return res.status(401).json({ success: false, message: 'Invalid password' });
  }
  res.json({ success: true, playerId: p.id, email: p.email });
});

// Verify stored session — returns valid+email only if playerId belongs to an existing player
app.get('/api/player/verify', (req, res) => {
  const playerId = req.query.playerId || req.body?.playerId;
  if (!playerId) return res.status(400).json({ valid: false });
  const players = readJson(PLAYERS_FILE);
  const p = players.find(x => x.id === playerId);
  if (!p) return res.json({ valid: false });
  res.json({ valid: true, email: p.email });
});

// ========== PASSWORD RESET (request → admin approve → user reset) ==========
// User requests reset; request appears in admin
app.post('/api/player/forgot-password', (req, res) => {
  const { email } = req.body || {};
  if (!email) return res.status(400).json({ success: false, message: 'Email required' });
  const players = readJson(PLAYERS_FILE);
  const p = players.find(x => x.email.toLowerCase() === email.toLowerCase());
  if (!p) return res.status(404).json({ success: false, message: 'Email not registered' });
  const requests = readJson(PASSWORD_RESET_FILE);
  if (requests.some(r => r.email.toLowerCase() === email.toLowerCase() && (r.status === 'pending' || r.status === 'approved'))) {
    return res.json({ success: true, message: 'A request for this email already exists. Wait for admin approval.' });
  }
  const id = 'pr' + Date.now();
  requests.push({ id, email: p.email.toLowerCase(), requestedAt: new Date().toISOString(), status: 'pending' });
  writeJson(PASSWORD_RESET_FILE, requests);
  res.json({ success: true, message: 'Reset request sent. Admin must approve before you can set a new password.' });
});

// Check if user can reset (admin has approved)
app.get('/api/player/can-reset', (req, res) => {
  const email = (req.query.email || '').toLowerCase();
  if (!email) return res.json({ allowed: false });
  const requests = readJson(PASSWORD_RESET_FILE);
  const r = requests.find(x => x.email.toLowerCase() === email && x.status === 'approved');
  res.json({ allowed: !!r });
});

// User sets new password (only after admin approved)
app.post('/api/player/reset-password', (req, res) => {
  const { email, newPassword } = req.body || {};
  if (!email) return res.status(400).json({ success: false, message: 'Email required' });
  if (!newPassword || String(newPassword).length < 4) return res.status(400).json({ success: false, message: 'Password must be at least 4 characters' });
  const requests = readJson(PASSWORD_RESET_FILE);
  const reqIdx = requests.findIndex(x => x.email.toLowerCase() === email.toLowerCase() && x.status === 'approved');
  if (reqIdx < 0) return res.status(403).json({ success: false, message: 'No approved reset for this email. Request reset and wait for admin approval.' });
  const players = readJson(PLAYERS_FILE);
  const p = players.find(x => x.email.toLowerCase() === email.toLowerCase());
  if (!p) return res.status(404).json({ success: false, message: 'Email not registered' });
  p.passwordHash = bcrypt.hashSync(newPassword, 10);
  writeJson(PLAYERS_FILE, players);
  requests[reqIdx].status = 'used';
  writeJson(PASSWORD_RESET_FILE, requests);
  res.json({ success: true, message: 'Password updated. You can log in with your new password.' });
});

// Admin: list password reset requests
app.get('/api/admin/password-requests', adminAuth, (req, res) => {
  const requests = readJson(PASSWORD_RESET_FILE);
  res.json(requests);
});

// Admin: approve reset request
app.post('/api/admin/password-requests/:id/approve', adminAuth, (req, res) => {
  const requests = readJson(PASSWORD_RESET_FILE);
  const idx = requests.findIndex(r => r.id === req.params.id);
  if (idx < 0) return res.status(404).json({ success: false });
  requests[idx].status = 'approved';
  requests[idx].approvedAt = new Date().toISOString();
  writeJson(PASSWORD_RESET_FILE, requests);
  res.json({ success: true });
});

// Admin: reject reset request
app.post('/api/admin/password-requests/:id/reject', adminAuth, (req, res) => {
  const requests = readJson(PASSWORD_RESET_FILE);
  const idx = requests.findIndex(r => r.id === req.params.id);
  if (idx < 0) return res.status(404).json({ success: false });
  requests[idx].status = 'rejected';
  writeJson(PASSWORD_RESET_FILE, requests);
  res.json({ success: true });
});

// Team registration (after player registered)
app.post('/api/team/register', (req, res) => {
  const { playerId, teamName, captain, captainUid } = req.body || {};
  if (!playerId || !teamName || !captain || !captainUid) {
    return res.status(400).json({ success: false, message: 'All fields required' });
  }
  
  // Check if tournament is locked
  if (isTournamentLocked()) {
    return res.status(403).json({ success: false, message: 'Tournament registration is closed. The tournament has been locked by the admin.' });
  }
  
  const teams = readJson(TEAMS_FILE);
  if (teams.some(t => t.playerId === playerId)) {
    return res.status(400).json({ success: false, message: 'You already have a team' });
  }
  if (teams.some(t => t.teamName.toLowerCase() === teamName.toLowerCase())) {
    return res.status(400).json({ success: false, message: 'Team name already taken' });
  }
  const id = 't' + Date.now();
  const members = [{ name: captain.toUpperCase(), uid: captainUid.toUpperCase(), isCaptain: true }];
  teams.push({ id, playerId, teamName: teamName.toUpperCase(), captain: captain.toUpperCase(), captainUid: captainUid.toUpperCase(), members });
  writeJson(TEAMS_FILE, teams);
  // Add to leaderboard with 0 points
  const lb = readJson(LEADERBOARD_FILE);
  if (!lb.some(e => e.teamId === id)) lb.push({ teamId: id, teamName: teamName.toUpperCase(), points: 0, rank: lb.length + 1 });
  writeJson(LEADERBOARD_FILE, lb);
  res.json({ success: true, teamId: id });
});

// Get player's team (ensure members array exists for older records)
app.get('/api/team/by-player/:playerId', (req, res) => {
  const teams = readJson(TEAMS_FILE);
  let t = teams.find(x => x.playerId === req.params.playerId);
  if (t) {
    // Handle backward compatibility: convert gameUid to captainUid
    if (!t.captainUid && t.gameUid) {
      t.captainUid = t.gameUid;
    }
    if (!t.members) {
      t.members = [{ name: t.captain || 'Captain', uid: t.captainUid || '', isCaptain: true }];
    } else {
      // Ensure all members have uid field
      t.members.forEach(m => {
        if (!m.uid) m.uid = t.captainUid || '';
      });
    }
    console.log('[DEBUG] API /api/team/by-player - Team:', t.teamName, 'CaptainUid:', t.captainUid, 'Members:', JSON.stringify(t.members));
  }
  res.json(t || null);
});

// Get all taken logos (for team registration to show unavailable options)
app.get('/api/teams/taken-logos', (req, res) => {
  const teams = readJson(TEAMS_FILE);
  const takenLogos = teams
    .filter(t => t.logo)
    .map(t => t.logo);
  res.json(takenLogos);
});

// Public: all teams (id, teamName, captain, members, logo) for schedule names & Teams tab
app.get('/api/teams', (req, res) => {
  const teams = readJson(TEAMS_FILE);
  const leaderboard = readJson(LEADERBOARD_FILE);
  const teamsWithStatus = teams.map(t => {
    // Handle backward compatibility: convert gameUid to captainUid
    const captainUid = t.captainUid || t.gameUid || '';
    // Ensure all members have uid field
    const membersWithUid = (t.members || []).map(m => ({
      ...m,
      uid: m.uid || captainUid
    }));
    console.log('[DEBUG] API /api/teams - Team:', t.teamName, 'Members:', JSON.stringify(membersWithUid));
    // Check elimination status from leaderboard or team data
    const lbEntry = leaderboard.find(e => e.teamId === t.id);
    const eliminated = lbEntry ? lbEntry.eliminated === true : t.eliminated === true;
    const m = { id: t.id, teamName: t.teamName, captain: t.captain, captainUid: captainUid, members: membersWithUid.length ? membersWithUid : [{ name: t.captain || 'Captain', uid: captainUid, isCaptain: true }], logo: t.logo || null, eliminated: eliminated };
    console.log('[DEBUG] API /api/teams - Team:', t.teamName, 'eliminated:', eliminated);
    return m;
  });
  res.json(teamsWithStatus);
});

// Add team member (player must own the team)
app.post('/api/team/members', (req, res) => {
  const { playerId, teamId, memberName, memberUid, isCaptain } = req.body || {};
  if (!playerId || !teamId || !memberName || !memberUid) {
    return res.status(400).json({ success: false, message: 'playerId, teamId, memberName, and memberUid required' });
  }
  
  // Check if tournament is locked
  if (isTournamentLocked()) {
    return res.status(403).json({ success: false, message: 'Tournament is locked. No changes allowed.' });
  }
  
  const teams = readJson(TEAMS_FILE);
  const idx = teams.findIndex(t => t.id === teamId && t.playerId === playerId);
  if (idx < 0) return res.status(403).json({ success: false, message: 'Not your team' });
  const t = teams[idx];
  if (!t.members) t.members = [{ name: t.captain || 'Captain', uid: t.captainUid || '', isCaptain: true }];
  if (t.members.length >= 4) {
    return res.status(400).json({ success: false, message: 'Team can have maximum 4 members' });
  }
  t.members.forEach(m => { m.isCaptain = false; });
  t.members.push({ name: memberName.trim().toUpperCase(), uid: memberUid.trim().toUpperCase(), isCaptain: !!isCaptain });
  if (t.members.filter(m => m.isCaptain).length === 0) t.members[0].isCaptain = true;
  writeJson(TEAMS_FILE, teams);
  res.json({ success: true, members: t.members });
});

// Delete team member (player must own the team)
app.delete('/api/team/members', async (req, res) => {
  // Support both query params and JSON body
  const playerId = req.query.playerId || req.body?.playerId;
  const teamId = req.query.teamId || req.body?.teamId;
  const memberName = req.query.memberName || req.body?.memberName;
  console.log('[DEBUG] DELETE /api/team/members received:', { playerId, teamId, memberName });
  if (!playerId || !teamId || !memberName) {
    console.log('[DEBUG] Missing required parameters');
    return res.status(400).json({ success: false, message: 'playerId, teamId, and memberName required' });
  }
  const teams = readJson(TEAMS_FILE);
  const idx = teams.findIndex(t => t.id === teamId && t.playerId === playerId);
  console.log('[DEBUG] Team lookup result:', { idx, teamId, playerId });
  if (idx < 0) {
    console.log('[DEBUG] Not your team - access denied');
    return res.status(403).json({ success: false, message: 'Not your team' });
  }
  const t = teams[idx];
  console.log('[DEBUG] Team members:', t.members);
  if (!t.members || t.members.length <= 1) {
    console.log('[DEBUG] Cannot remove the only member');
    return res.status(400).json({ success: false, message: 'Cannot remove the only member' });
  }
  const memberIdx = t.members.findIndex(m => m.name === memberName);
  console.log('[DEBUG] Member lookup result:', { memberIdx, memberName });
  if (memberIdx < 0) {
    console.log('[DEBUG] Member not found - checking case sensitivity');
    // Try case-insensitive search for debugging
    const caseInsensitiveMatch = t.members.findIndex(m => m.name.toLowerCase() === memberName.toLowerCase());
    console.log('[DEBUG] Case-insensitive match index:', caseInsensitiveMatch);
    return res.status(404).json({ success: false, message: 'Member not found' });
  }
  if (t.members[memberIdx].isCaptain) {
    console.log('[DEBUG] Cannot remove captain');
    return res.status(400).json({ success: false, message: 'Cannot remove captain. Set a new captain first.' });
  }
  t.members.splice(memberIdx, 1);
  console.log('[DEBUG] Member removed, remaining members:', t.members);
  writeJson(TEAMS_FILE, teams);
  res.json({ success: true, members: t.members });
});

// Update team logo (player must own the team)
app.post('/api/team/logo', async (req, res) => {
  const { playerId, teamId, logo } = req.body || {};
  if (!playerId || !teamId || !logo) {
    return res.status(400).json({ success: false, message: 'playerId, teamId, and logo required' });
  }
  const teams = readJson(TEAMS_FILE);
  const idx = teams.findIndex(t => t.id === teamId && t.playerId === playerId);
  if (idx < 0) return res.status(403).json({ success: false, message: 'Not your team' });
  
  // Check if logo is already taken by another team
  const logoTaken = teams.find(t => t.logo === logo && t.id !== teamId);
  if (logoTaken) {
    return res.status(400).json({ success: false, message: 'This logo is taken by another team: ' + logoTaken.teamName });
  }
  
  teams[idx].logo = logo;
  writeJson(TEAMS_FILE, teams);
  res.json({ success: true, logo: logo });
});

// Update team banner (player must own the team)
app.post('/api/team/banner', async (req, res) => {
  const { playerId, teamId, banner } = req.body || {};
  if (!playerId || !teamId || !banner) {
    return res.status(400).json({ success: false, message: 'playerId, teamId, and banner required' });
  }
  const teams = readJson(TEAMS_FILE);
  const idx = teams.findIndex(t => t.id === teamId && t.playerId === playerId);
  if (idx < 0) return res.status(403).json({ success: false, message: 'Not your team' });
  teams[idx].banner = banner;
  writeJson(TEAMS_FILE, teams);
  res.json({ success: true, banner: banner });
});

// ========== MATCHES ==========
app.get('/api/matches', (req, res) => {
  res.json(readJson(MATCHES_FILE));
});

app.get('/api/matches/for-team/:teamId', (req, res) => {
  const matches = readJson(MATCHES_FILE);
  const list = matches.filter(m => 
    m.team1Id === req.params.teamId || 
    m.team2Id === req.params.teamId ||
    m.team1Id === 'all-teams' ||
    m.team2Id === 'all-teams'
  );
  res.json(list);
});

// Admin: create/update match
app.post('/api/admin/matches', adminAuth, (req, res) => {
  const { id, team1Id, team2Id, round, scheduledAt, roomId, roomPass, wifiPass, status } = req.body || {};
  const matches = readJson(MATCHES_FILE);
  if (id) {
    const idx = matches.findIndex(m => m.id === id);
    if (idx >= 0) {
      const m = matches[idx];
      if (scheduledAt !== undefined) m.scheduledAt = scheduledAt;
      if (round !== undefined) m.round = round;
      if (roomId !== undefined) m.roomId = roomId;
      if (roomPass !== undefined) m.roomPass = roomPass;
      if (wifiPass !== undefined) m.wifiPass = wifiPass;
      if (status !== undefined) m.status = status;
      if (team1Id !== undefined) m.team1Id = team1Id;
      if (team2Id !== undefined) m.team2Id = team2Id;
      writeJson(MATCHES_FILE, matches);
      return res.json({ success: true, match: m });
    }
  }
  const newId = 'm' + Date.now();
  matches.push({
    id: newId, team1Id: team1Id || '', team2Id: team2Id || '', round: round || 'Battle Royale',
    scheduledAt: scheduledAt || new Date().toISOString(), status: status || 'scheduled',
    roomId: roomId || '', roomPass: roomPass || '', wifiPass: wifiPass || ''
  });
  writeJson(MATCHES_FILE, matches);
  res.json({ success: true, match: matches[matches.length - 1] });
});

app.delete('/api/admin/matches/:id', adminAuth, (req, res) => {
  const matches = readJson(MATCHES_FILE).filter(m => m.id !== req.params.id);
  writeJson(MATCHES_FILE, matches);
  res.json({ success: true });
});

// ========== LEADERBOARD ==========
app.get('/api/leaderboard', (req, res) => {
  const lb = readJson(LEADERBOARD_FILE);
  lb.sort((a, b) => (b.points || 0) - (a.points || 0));
  lb.forEach((e, i) => { e.rank = i + 1; });
  res.json(lb);
});

app.post('/api/admin/leaderboard', adminAuth, (req, res) => {
  const { teamId, points, teamName, wins, losses } = req.body || {};
  let lb = readJson(LEADERBOARD_FILE);
  let ent = lb.find(e => e.teamId === teamId);
  if (ent) {
    if (points !== undefined) ent.points = points;
    if (teamName !== undefined) ent.teamName = teamName;
    if (wins !== undefined) ent.wins = wins;
    if (losses !== undefined) ent.losses = losses;
  } else if (teamId && (teamName || points !== undefined || wins !== undefined || losses !== undefined)) {
    lb.push({ teamId, teamName: teamName || teamId, points: points || 0, wins: wins || 0, losses: losses || 0 });
  }
  lb.sort((a, b) => (b.points || 0) - (a.points || 0));
  lb.forEach((e, i) => { e.rank = i + 1; });
  writeJson(LEADERBOARD_FILE, lb);
  res.json({ success: true, leaderboard: lb });
});

// ========== DATA FOR ADMIN ==========
app.get('/api/admin/players', (req, res) => res.json(readJson(PLAYERS_FILE)));
app.get('/api/admin/teams', (req, res) => res.json(readJson(TEAMS_FILE)));

// Admin: delete player (and their team)
app.delete('/api/admin/players/:id', adminAuth, (req, res) => {
  const players = readJson(PLAYERS_FILE);
  const playerIdx = players.findIndex(p => p.id === req.params.id);
  if (playerIdx < 0) return res.status(404).json({ success: false, message: 'Player not found' });
  const player = players[playerIdx];
  
  // Remove player's team from teams and leaderboard
  let teams = readJson(TEAMS_FILE);
  const teamIdx = teams.findIndex(t => t.playerId === req.params.id);
  if (teamIdx >= 0) {
    const team = teams[teamIdx];
    // Remove from leaderboard
    let lb = readJson(LEADERBOARD_FILE);
    lb = lb.filter(e => e.teamId !== team.id);
    writeJson(LEADERBOARD_FILE, lb);
    // Remove team
    teams = teams.filter(t => t.id !== team.id);
    writeJson(TEAMS_FILE, teams);
  }
  
  // Remove player
  players.splice(playerIdx, 1);
  writeJson(PLAYERS_FILE, players);
  res.json({ success: true });
});

// Admin: delete team member (by teamId and member name)
app.delete('/api/admin/teams/:teamId/members', adminAuth, (req, res) => {
  const teams = readJson(TEAMS_FILE);
  const teamIdx = teams.findIndex(t => t.id === req.params.teamId);
  if (teamIdx < 0) return res.status(404).json({ success: false, message: 'Team not found' });
  
  const team = teams[teamIdx];
  const memberName = req.query.memberName || req.body?.memberName;
  
  if (!memberName) {
    return res.status(400).json({ success: false, message: 'Member name required' });
  }
  
  if (!team.members || team.members.length <= 1) {
    return res.status(400).json({ success: false, message: 'Cannot remove the only member. Delete the entire team instead.' });
  }
  
  const memberIdx = team.members.findIndex(m => m.name === memberName);
  if (memberIdx < 0) {
    return res.status(404).json({ success: false, message: 'Member not found' });
  }
  
  if (team.members[memberIdx].isCaptain) {
    return res.status(400).json({ success: false, message: 'Cannot remove captain. Set a new captain first or delete the team.' });
  }
  
  team.members.splice(memberIdx, 1);
  writeJson(TEAMS_FILE, teams);
  res.json({ success: true, members: team.members });
});

// Admin: delete entire team (by teamId)
app.delete('/api/admin/teams/:teamId', adminAuth, (req, res) => {
  const teams = readJson(TEAMS_FILE);
  const teamIdx = teams.findIndex(t => t.id === req.params.teamId);
  if (teamIdx < 0) return res.status(404).json({ success: false, message: 'Team not found' });
  
  const team = teams[teamIdx];
  
  // Remove from leaderboard
  let lb = readJson(LEADERBOARD_FILE);
  lb = lb.filter(e => e.teamId !== team.id);
  writeJson(LEADERBOARD_FILE, lb);
  
  // Remove team
  teams.splice(teamIdx, 1);
  writeJson(TEAMS_FILE, teams);
  
  res.json({ success: true });
});

// Admin: mark team as eliminated
app.post('/api/admin/teams/:teamId/eliminate', adminAuth, (req, res) => {
  const teams = readJson(TEAMS_FILE);
  const teamIdx = teams.findIndex(t => t.id === req.params.teamId);
  if (teamIdx < 0) return res.status(404).json({ success: false, message: 'Team not found' });
  
  teams[teamIdx].eliminated = true;
  teams[teamIdx].eliminatedAt = new Date().toISOString();
  writeJson(TEAMS_FILE, teams);
  
  // Also mark in leaderboard
  let lb = readJson(LEADERBOARD_FILE);
  const lbIdx = lb.findIndex(e => e.teamId === req.params.teamId);
  if (lbIdx >= 0) {
    lb[lbIdx].eliminated = true;
    lb[lbIdx].eliminatedAt = new Date().toISOString();
    writeJson(LEADERBOARD_FILE, lb);
  }
  
  res.json({ success: true, team: teams[teamIdx] });
});

// Admin: restore eliminated team
app.post('/api/admin/teams/:teamId/restore', adminAuth, (req, res) => {
  const teams = readJson(TEAMS_FILE);
  const teamIdx = teams.findIndex(t => t.id === req.params.teamId);
  if (teamIdx < 0) return res.status(404).json({ success: false, message: 'Team not found' });
  
  teams[teamIdx].eliminated = false;
  delete teams[teamIdx].eliminatedAt;
  writeJson(TEAMS_FILE, teams);
  
  // Also restore in leaderboard
  let lb = readJson(LEADERBOARD_FILE);
  const lbIdx = lb.findIndex(e => e.teamId === req.params.teamId);
  if (lbIdx >= 0) {
    lb[lbIdx].eliminated = false;
    delete lb[lbIdx].eliminatedAt;
    writeJson(LEADERBOARD_FILE, lb);
  }
  
  res.json({ success: true, team: teams[teamIdx] });
});

// Admin: lock tournament (prevent new registrations)
app.post('/api/admin/tournament/lock', adminAuth, (req, res) => {
  const config = getConfig();
  config.tournamentLocked = true;
  config.lockedAt = new Date().toISOString();
  setConfig(config);
  res.json({ success: true, message: 'Tournament is now locked. No new teams can register.' });
});

// Admin: unlock tournament (allow new registrations)
app.post('/api/admin/tournament/unlock', adminAuth, (req, res) => {
  const config = getConfig();
  config.tournamentLocked = false;
  delete config.lockedAt;
  setConfig(config);
  res.json({ success: true, message: 'Tournament is now unlocked. Teams can register again.' });
});

// Public: check if tournament is locked
app.get('/api/tournament/status', (req, res) => {
  const config = getConfig();
  res.json({ locked: config.tournamentLocked || false, lockedAt: config.lockedAt || null });
});

// Admin: Kill Switch - wipe all data
app.post('/api/admin/kill-switch', adminAuth, (req, res) => {
  const { confirm } = req.body || {};
  if (confirm !== 'DELETE ALL DATA') {
    return res.status(400).json({ 
      success: false, 
      message: 'Confirmation phrase required. Send { confirm: "DELETE ALL DATA" } to proceed.' 
    });
  }
  
  // Reset all data files to empty/default state
  writeJson(PLAYERS_FILE, []);
  writeJson(TEAMS_FILE, []);
  writeJson(MATCHES_FILE, []);
  writeJson(LEADERBOARD_FILE, []);
  writeJson(PASSWORD_RESET_FILE, []);
  writeJson(CONFIG_FILE, { tournamentLocked: false });
  
  res.json({ 
    success: true, 
    message: 'All data has been wiped. The website is now in a clean state.' 
  });
});

// ========== SERVE PAGES ==========
app.get('/', (req, res) => res.sendFile(path.join(__dirname, 'public', 'index.html')));
app.get('/register', (req, res) => res.sendFile(path.join(__dirname, 'public', 'register.html')));
app.get('/team-register', (req, res) => res.sendFile(path.join(__dirname, 'public', 'team-register.html')));
app.get('/player', (req, res) => res.sendFile(path.join(__dirname, 'public', 'player.html')));
app.get('/forgot-password', (req, res) => res.sendFile(path.join(__dirname, 'public', 'forgot-password.html')));
app.get('/reset-password', (req, res) => res.sendFile(path.join(__dirname, 'public', 'reset-password.html')));
app.get('/admin', (req, res) => res.sendFile(path.join(__dirname, 'public', 'admin-login.html')));
app.get('/admin/dashboard', (req, res) => res.sendFile(path.join(__dirname, 'public', 'admin-dashboard.html')));

app.listen(PORT, () => console.log('E-Sports Tournament server at http://localhost:' + PORT));
