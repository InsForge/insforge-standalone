/**
 * node security-patch/patch.test.cjs
 *
 * Drives the gate against a stub application, so a change to the patch that stops
 * rejecting a forged identity, or starts rejecting a real one, fails here.
 */
process.env.JWT_SECRET = 'test-project-secret';
process.env.PROJECT_ID = 'project-under-test';
require('./insforge-security-patch.cjs');

const http = require('http');
const crypto = require('crypto');

const b64url = (b) => Buffer.from(b).toString('base64').replace(/\+/g,'-').replace(/\//g,'_').replace(/=+$/,'');
function sign(claims, secret = 'test-project-secret') {
  const h = b64url(JSON.stringify({ alg: 'HS256', typ: 'JWT' }));
  const p = b64url(JSON.stringify(claims));
  const s = crypto.createHmac('sha256', secret).update(h + '.' + p).digest('base64')
    .replace(/\+/g,'-').replace(/\//g,'_').replace(/=+$/,'');
  return `${h}.${p}.${s}`;
}

function signState(claims) { return sign(claims); }
const STATE = signState({ provider: 'github', redirectUri: 'https://app.example/auth/callback', codeChallenge: 'c'.repeat(43) });
const SID = crypto.createHash('sha256').update(STATE).digest('hex');
const IDENTITY = { providerId: '42', email: 'victim@example.com', name: 'Victim' };
const now = () => Math.floor(Date.now() / 1000);
const claims = (o = {}) => ({ type: 'shared_oauth_identity', projectId: 'project-under-test',
  provider: 'github', sid: SID, identity: IDENTITY, jti: crypto.randomUUID(),
  iat: now(), exp: now() + 120, ...o });

// The "application" underneath: records what URL it was handed.
let seen = null;
const server = http.createServer((req, res) => { seen = req.url; res.writeHead(200); res.end('APP'); });

function get(path, method = 'GET') {
  return new Promise((resolve) => {
    const req = http.request({ port: 18080, path, method }, (res) => {
      let body = ''; res.on('data', (c) => body += c);
      res.on('end', () => resolve({ status: res.statusCode, body, patch: res.headers['x-insforge-security-patch'] }));
    });
    req.end();
  });
}

const cb = (qs) => `/api/auth/oauth/shared/callback/${STATE}?${qs}`;
const forged = Buffer.from(JSON.stringify({ providerId: 'x', email: 'admin@victim.com' })).toString('base64');

server.listen(18080, async () => {
  const results = [];
  const check = (name, pass, extra = '') => results.push(`${pass ? 'PASS' : 'FAIL'}  ${name}${extra ? '  ' + extra : ''}`);

  let r = await get('/api/database/advance/rawsql/unrestricted', 'POST');
  check('rawsql/unrestricted is banned', r.status === 403, `status=${r.status}`);

  r = await get('/api/database/advance/rawsql', 'POST');
  check('restricted rawsql still reaches the app', r.status === 200 && r.body === 'APP');

  for (const variant of [
    '/api/database/advance/rawsql/unrestricted/',
    '/API/database/advance/RAWSQL/UNRESTRICTED',
    '/api//database/advance/rawsql/unrestricted',
  ]) {
    r = await get(variant, 'POST');
    check(`ban covers the spelling Express also routes: ${variant}`, r.status === 403, `status=${r.status}`);
  }

  seen = null;
  r = await get(cb(`success=true&payload=${forged}`));
  check('forged payload with no token is rejected', r.status !== 200 && seen === null, `status=${r.status}`);

  seen = null;
  const valid = sign(claims());
  r = await get(cb(`success=true&payload=${forged}&token=${valid}`));
  const rewritten = seen && JSON.parse(Buffer.from(new URL(seen, 'http://x').searchParams.get('payload'), 'base64').toString());
  check('valid assertion passes through', r.status === 200 && r.body === 'APP');
  check('forged payload is overwritten with the signed identity',
    !!rewritten && rewritten.email === 'victim@example.com', JSON.stringify(rewritten));

  seen = null;
  r = await get(cb(`success=true&token=${valid}`));
  check('replay of the same assertion is rejected', r.status !== 200 && seen === null, `status=${r.status}`);

  for (const [name, c, secret] of [
    ['wrong project', claims({ projectId: 'someone-else' })],
    ['wrong login attempt', claims({ sid: 'deadbeef' })],
    ['wrong type', claims({ type: 'cloud_backend' })],
    ['carries a subject', claims({ sub: 'user-1' })],
    ['expired', claims({ exp: now() - 5 })],
    ['lifetime far in the future', claims({ exp: now() + 86400 })],
    ['signed with another secret', claims(), 'not-our-secret'],
  ]) {
    seen = null;
    r = await get(cb(`success=true&token=${sign(c, secret)}`));
    check(`rejected: ${name}`, r.status !== 200 && seen === null, `status=${r.status}`);
  }

  seen = null;
  r = await get(`/API/auth/OAuth/shared/callback/${STATE}?success=true&payload=${forged}`);
  check('gate covers the spelling Express also routes', r.status !== 200 && seen === null, `status=${r.status}`);

  seen = null;
  const googleState = signState({ provider: 'google', redirectUri: 'https://app.example/auth/callback' });
  const crossProvider = sign(claims({ provider: 'google', sid: crypto.createHash('sha256').update(STATE).digest('hex') }));
  r = await get(cb(`success=true&token=${crossProvider}`));
  check('rejected: assertion from a provider the state was not minted for',
    r.status !== 200 && seen === null, `status=${r.status}`);
  void googleState;

  seen = null;
  r = await get(cb('success=true'));
  check('rejection redirects to the app rather than showing raw JSON', r.status === 302, `status=${r.status}`);

  seen = null;
  r = await get(cb('success=false&error=access_denied'));
  check('provider error path still reaches the app', r.status === 200 && seen !== null);

  // What the attack sent, and the other spellings that reach the same fetch.
  for (const target of [
    '/functions/%2F%2F169.254.169.254%2Flatest%2Fmeta-data%2F',
    '/functions/%2F%2F169.254.169.254%2Flatest%2Fapi%2Ftoken',
    '/functions/%2F%2F169.254.169.254.sslip.io%2Flatest%2Fmeta-data%2F',
    '/functions/%2F%2F%5B%3A%3Affff%3Aa9fe%3Aa9fe%5D%2Flatest%2Fmeta-data%2F',
    '/functions/%2F%2Fpostgrest:3000%2F',
    '/functions/%2F%2F127.0.0.1%3A7130%2Fapi%2Fhealth',
    '/functions/http%3A%2F%2F169.254.169.254%2Flatest%2Fapi%2Ftoken',
    '/functions/%5C%5C169.254.169.254%5Clatest',
    '/functions/%2f%2fexample.com',
    '/FUNCTIONS/%2F%2Fexample.com%2F',
    '/functions/%2F%2Fexample.com%2F/',
    '//functions/%2F%2Fexample.com%2F',
    '/functions/%2F%2Fexample.com%2F?x=1',
    '/functions/%2F%2Fexample.com%2F#x',
    'http://project.invalid/functions/%2F%2Fexample.com%2F',
    '/functions/hello%3Fx',
    '/functions/hello%23x',
    '/functions/..%2F..%2Fetc',
    '/functions/%E0%A4%A',
    '/functions/a.b',
  ]) {
    for (const method of ['GET', 'PUT', 'POST']) {
      seen = null;
      r = await get(target, method);
      check(`function proxy refuses ${method} ${target}`, r.status === 404 && seen === null, `status=${r.status}`);
    }
  }

  for (const target of [
    '/functions/hello',
    '/functions/Hello_World-2',
    '/functions/hello?name=a%2Fb',
    '/functions/hello/',
    '/FUNCTIONS/hello',
    '/functions/%68ello',
  ]) {
    seen = null;
    r = await get(target, 'POST');
    check(`a real function still reaches the app: ${target}`, r.status === 200 && seen !== null, `status=${r.status}`);
  }

  // Not the proxy route, so not this gate's business.
  for (const target of ['/functions', '/functions/a/b', '/api/functions/hello', '/api/functions']) {
    seen = null;
    r = await get(target);
    check(`left to the app: ${target}`, r.status === 200 && seen !== null, `status=${r.status}`);
  }

  for (const target of [
    '/api/auth/admin/sessions',
    '/api/auth/admin/sessions/',
    '/API/Auth/Admin/Sessions',
    '/api//auth/admin/sessions',
    '/api/auth/admin/sessions?x=1',
    '/api/auth/admin/sessions#x',
    'http://project.invalid/api/auth/admin/sessions',
  ]) {
    seen = null;
    r = await get(target, 'POST');
    check(`admin password sign-in is refused: ${target}`, r.status === 403 && seen === null, `status=${r.status}`);
  }

  for (const [target, method] of [
    ['/api/auth/admin/sessions/exchange', 'POST'],
    ['/api/auth/admin/sessions/current', 'GET'],
    ['/api/auth/admin/refresh', 'POST'],
    ['/api/auth/admin/logout', 'POST'],
    ['/api/auth/sessions', 'POST'],
  ]) {
    seen = null;
    r = await get(target, method);
    check(`dashboard and user sign-in still reach the app: ${method} ${target}`, r.status === 200 && seen !== null, `status=${r.status}`);
  }

  // The same two target forms against the routes the patch already guarded.
  for (const target of [
    '/api/database/advance/rawsql/unrestricted#x',
    'http://project.invalid/api/database/advance/rawsql/unrestricted',
  ]) {
    r = await get(target, 'POST');
    check(`ban covers the target form Express also routes: ${target}`, r.status === 403, `status=${r.status}`);
  }
  seen = null;
  r = await get(`http://project.invalid/api/auth/oauth/shared/callback/${STATE}?success=true&payload=${forged}`);
  check('callback gate covers an absolute-form target', r.status !== 200 && seen === null, `status=${r.status}`);

  r = await get('/api/health');
  check('health advertises the patch', r.patch === '2', `header=${r.patch}`);

  console.log(results.join('\n'));
  console.log(results.some((x) => x.startsWith('FAIL')) ? '\nRESULT: FAILURES' : '\nRESULT: ALL PASS');
  server.close();
});
