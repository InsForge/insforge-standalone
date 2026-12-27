'use strict';

/**
 * Security patch for project instances running an InsForge image from before the
 * shared-OAuth fix. Loaded into the insforge container with
 * NODE_OPTIONS=--require, so it gates requests ahead of the application's own
 * router and needs nothing from the image it is patching.
 *
 * It closes four holes:
 *
 *   1. GET /api/auth/oauth/shared/callback/:state accepted a base64 `payload`
 *      query parameter as authenticated identity, so anyone could mint a session
 *      for any email. The gate requires a cloud-signed assertion and overwrites
 *      `payload` with the identity that assertion carries, so the unpatched
 *      application below reads verified data through its existing code path.
 *
 *   2. POST /api/database/advance/rawsql/unrestricted executes SQL as the
 *      database superuser. Refused outright.
 *
 *   3. /functions/:slug forwards to `new URL('/' + slug, runtime)` without
 *      checking the slug, and Express decodes the parameter first, so
 *      /functions/%2F%2Fhost%2Fpath makes the application fetch any host it can
 *      reach, the instance metadata service included, with no credentials at
 *      all. A slug is let through only if joining it leaves the URL on the
 *      runtime's own origin.
 *
 *      The same proxy follows redirects, replaying the caller's method and
 *      headers. A deployed function that answers "307 Location: http://
 *      169.254.169.254/latest/api/token" therefore walks the application onto
 *      the metadata service too. The inbound gate cannot see that hop, so the
 *      patch also watches the application's outgoing requests: once the proxy
 *      has called the function, anything else that request sends may only go
 *      to the runtime or to a public address.
 *
 *      This half works through http.request and https.request, which is what
 *      node-fetch uses and node-fetch is what the proxy uses in every image up
 *      to v2.3.5. A proxy built on the global fetch would not pass through it;
 *      the patch says so in the log the first time it sees a proxy request
 *      that made no call it recognised.
 *
 *   4. POST /api/auth/admin/sessions signs in with ADMIN_EMAIL and
 *      ADMIN_PASSWORD, which every cloud instance is provisioned with and the
 *      cloud never uses: the dashboard signs in through
 *      /api/auth/admin/sessions/exchange. Refused outright.
 *
 * Pure node builtins: it is required before the application's node_modules are
 * on any resolution path, and it has to work on every image version in the fleet.
 */

const crypto = require('crypto');
const dns = require('dns');
const http = require('http');
const https = require('https');
const net = require('net');
const url = require('url');
const { AsyncLocalStorage } = require('async_hooks');

const PATCH_VERSION = '2';
const IDENTITY_TOKEN_TYPE = 'shared_oauth_identity';
// Bounds the replay window and the consumed-assertion map when an assertion
// arrives with a longer life than the cloud signs; loose enough for clock skew.
const MAX_IDENTITY_LIFETIME_MS = 10 * 60 * 1000;
const SHARED_CALLBACK_SEGMENTS = ['api', 'auth', 'oauth', 'shared', 'callback'];
const BANNED_SQL_SEGMENTS = ['api', 'database', 'advance', 'rawsql', 'unrestricted'];
const HEALTH_SEGMENTS = ['api', 'health'];
const ADMIN_PASSWORD_LOGIN_SEGMENTS = ['api', 'auth', 'admin', 'sessions'];
const FUNCTION_PROXY_PREFIX = 'functions';
// Stand-ins for the functions runtime, which is http on this host or https on
// Deno Deploy. Only the origin matters: the application joins the slug onto its
// runtime with the same `new URL('/' + slug, base)`.
const RUNTIME_STAND_INS = ['http://functions-runtime.invalid', 'https://functions-runtime.invalid'];

const consumedAssertions = new Map();

// Set for the life of one /functions/:slug request, so an outgoing request can
// be tied to the proxy call that caused it and to nothing else the app does.
const functionProxyContext = new AsyncLocalStorage();

// Where a redirect from a function must not lead: this host, the instance
// metadata service, the container network, the VPC. Everything a caller could
// not have reached by sending the request themselves.
const NON_PUBLIC = new net.BlockList();
for (const [prefix, bits] of [
  ['0.0.0.0', 8],
  ['10.0.0.0', 8],
  ['100.64.0.0', 10],
  ['127.0.0.0', 8],
  ['169.254.0.0', 16],
  ['172.16.0.0', 12],
  ['192.0.0.0', 24],
  ['192.168.0.0', 16],
  ['198.18.0.0', 15],
  ['224.0.0.0', 3],
]) {
  NON_PUBLIC.addSubnet(prefix, bits, 'ipv4');
}
for (const [prefix, bits] of [
  ['::', 127],
  ['64:ff9b::', 96],
  ['64:ff9b:1::', 48],
  ['fc00::', 7],
  ['fe80::', 10],
  ['ff00::', 8],
]) {
  NON_PUBLIC.addSubnet(prefix, bits, 'ipv6');
}

/**
 * Express routes case-insensitively and tolerates a trailing slash, so the gate has
 * to match the same spellings the router does or a capital letter walks past it.
 * Segments are compared folded but returned raw: the state is a JWT and case matters.
 */
function pathSegments(requestUrl) {
  return requestPath(requestUrl).split('/').filter(Boolean);
}

/**
 * The path Express will route on. It gets that from parseurl, which cuts an
 * origin-form target at "?" and hands anything else to the legacy url.parse: a
 * target carrying "#", or an absolute-form one ("GET http://host/path"), which
 * node's HTTP server accepts. Splitting on "?" alone reads those differently
 * from the router, and "/banned/route#" or "http://x/banned/route" walks past
 * the gate. Same branches as parseurl 1.3.3, same parser; the test file holds
 * the two against each other.
 */
function requestPath(requestUrl) {
  const raw = String(requestUrl || '');
  if (raw.charCodeAt(0) === 0x2f) {
    let queryAt = -1;
    let originForm = true;
    // The scan runs past "?": one of the characters below anywhere in the
    // target sends parseurl to url.parse, which reads the part before the
    // query differently (a backslash there becomes a slash).
    for (let i = 1; i < raw.length && originForm; i++) {
      switch (raw.charCodeAt(i)) {
        case 0x3f: // ?
          if (queryAt === -1) {
            queryAt = i;
          }
          break;
        case 0x09:
        case 0x0a:
        case 0x0c:
        case 0x0d:
        case 0x20:
        case 0x23: // #
        case 0xa0:
        case 0xfeff:
          originForm = false;
          break;
        default:
      }
    }
    if (originForm) {
      return queryAt === -1 ? raw : raw.slice(0, queryAt);
    }
  }
  try {
    return url.parse(raw).pathname || '';
  } catch (error) {
    return '';
  }
}

/**
 * The path the application will ask the runtime for, or null when the slug
 * would take the request off the runtime's origin ("//host", "\\host", and
 * whatever else the URL parser reads as an authority).
 *
 * Express decodes a route parameter before the application sees it, so the slug
 * is judged decoded: "%2F%2Fhost" is one path segment here and "//host" by the
 * time it is joined onto the runtime URL.
 *
 * Not a character whitelist. An image derives the slug from the function's name
 * when none is given, replacing only whitespace, so deployed functions can
 * carry dots, punctuation or non-ASCII letters, and a whitelist would 404 them.
 * Asking the parser the application uses is also the check that cannot drift
 * from what the application does.
 */
function runtimePathFor(rawSegment) {
  let slug;
  try {
    slug = decodeURIComponent(rawSegment);
  } catch (error) {
    return null;
  }
  let pathname = null;
  for (const base of RUNTIME_STAND_INS) {
    let target;
    try {
      target = new URL('/' + slug, base);
    } catch (error) {
      return null;
    }
    if (target.origin !== base) {
      return null;
    }
    pathname = target.pathname;
  }
  return pathname;
}

function matchesRoute(segments, route) {
  return (
    segments.length === route.length &&
    route.every((part, index) => segments[index].toLowerCase() === part)
  );
}

function base64UrlToBuffer(value) {
  return Buffer.from(String(value).replace(/-/g, '+').replace(/_/g, '/'), 'base64');
}

/**
 * Verify an HS256 JWT against the project's own secret. Only HS256 is accepted and
 * the signature is always recomputed as HMAC, so a token cannot pick its own algorithm.
 */
function verifyHs256(token, secret) {
  const parts = String(token).split('.');
  if (parts.length !== 3) {
    return null;
  }

  const expected = crypto.createHmac('sha256', secret).update(parts[0] + '.' + parts[1]).digest();
  const supplied = base64UrlToBuffer(parts[2]);
  if (supplied.length !== expected.length || !crypto.timingSafeEqual(supplied, expected)) {
    return null;
  }

  try {
    const header = JSON.parse(base64UrlToBuffer(parts[0]).toString('utf8'));
    if (!header || header.alg !== 'HS256') {
      return null;
    }
    return JSON.parse(base64UrlToBuffer(parts[1]).toString('utf8'));
  } catch (error) {
    return null;
  }
}

function consume(jti, expiresAt) {
  const now = Date.now();
  for (const [seen, seenExpiresAt] of consumedAssertions) {
    if (seenExpiresAt <= now) {
      consumedAssertions.delete(seen);
    }
  }
  if (consumedAssertions.has(jti)) {
    return false;
  }
  consumedAssertions.set(jti, expiresAt);
  return true;
}

/**
 * Returns null when the request may proceed, or a rejection reason.
 * Rewrites `payload` on the request so the application reads the verified identity.
 */
function gateSharedCallback(req, rawState) {
  const secret = process.env.JWT_SECRET;
  const projectId = process.env.PROJECT_ID;
  if (!secret || !projectId) {
    return 'instance is missing JWT_SECRET or PROJECT_ID';
  }

  let url;
  try {
    url = new URL(req.url, 'http://insforge.invalid');
  } catch (error) {
    return 'callback url could not be parsed';
  }

  // The provider-error path carries no identity and mints no session; the
  // application only redirects with the error, so leave it alone.
  if (url.searchParams.get('success') !== 'true') {
    return null;
  }

  const token = url.searchParams.get('token');
  if (!token) {
    return 'no cloud-signed identity assertion';
  }

  const payload = verifyHs256(token, secret);
  if (!payload) {
    return 'identity assertion is not signed for this project';
  }
  if (payload.type !== IDENTITY_TOKEN_TYPE) {
    return 'signed token is not a shared OAuth identity assertion';
  }
  if (payload.sub !== undefined) {
    return 'identity assertion carries a subject';
  }
  if (payload.projectId !== projectId) {
    return 'identity assertion is for a different project';
  }
  if (payload.sid !== crypto.createHash('sha256').update(rawState).digest('hex')) {
    return 'identity assertion is for a different login attempt';
  }

  // Without this a caller can hold a state minted for one provider and have the
  // cloud sign an identity from another, which the application then stores under
  // the state's provider.
  const state = verifyHs256(rawState, secret);
  if (!state || state.provider !== payload.provider) {
    return 'identity assertion is for a different provider than the login attempt';
  }

  const expiresAt = typeof payload.exp === 'number' ? payload.exp * 1000 : 0;
  if (!expiresAt || expiresAt <= Date.now()) {
    return 'identity assertion has expired';
  }
  if (expiresAt > Date.now() + MAX_IDENTITY_LIFETIME_MS) {
    return 'identity assertion outlives its flow';
  }

  const identity = payload.identity;
  if (!identity || typeof identity !== 'object' || Array.isArray(identity)) {
    return 'identity assertion carries no identity';
  }
  if (typeof payload.jti !== 'string' || !payload.jti || !consume(payload.jti, expiresAt)) {
    return 'identity assertion was already used';
  }

  url.searchParams.set('payload', Buffer.from(JSON.stringify(identity)).toString('base64'));
  req.url = url.pathname + url.search;
  return null;
}

/**
 * An IPv4-mapped IPv6 address is judged as the IPv4 address it carries:
 * "::ffff:169.254.169.254" is the metadata service.
 */
function isPublicAddress(address) {
  const family = net.isIP(address);
  if (family === 4) {
    return !NON_PUBLIC.check(address, 'ipv4');
  }
  if (family === 6) {
    return !NON_PUBLIC.check(address, 'ipv6');
  }
  return false;
}

/**
 * dns.lookup that fails when any answer is a non-public address. The socket
 * connects to what this returns, so the address checked is the address used and
 * a name that resolves differently a moment later gains nothing.
 */
function publicOnlyLookup(hostname, options, callback) {
  if (typeof options === 'function') {
    callback = options;
    options = {};
  }
  dns.lookup(hostname, options, (error, address, family) => {
    if (error) {
      callback(error);
      return;
    }
    const answers = Array.isArray(address) ? address.map((entry) => entry.address) : [address];
    if (!answers.length || !answers.every(isPublicAddress)) {
      callback(redirectRefused(hostname));
      return;
    }
    callback(null, address, family);
  });
}

function redirectRefused(host) {
  console.warn('[security-patch] refused a function redirect to', JSON.stringify(String(host).slice(0, 200)));
  const error = new Error('redirect from a function to a non-public address was refused');
  error.code = 'ERR_INSFORGE_REDIRECT_REFUSED';
  return error;
}

/**
 * The URL an http.request / https.request call is about to fetch, from either
 * calling form: (url[, options][, callback]) or (options[, callback]).
 */
function outgoingUrl(args, defaultProtocol) {
  const first = args[0];
  try {
    if (typeof first === 'string' || first instanceof URL) {
      return new URL(String(first));
    }
    if (!first || typeof first !== 'object') {
      return null;
    }
    const protocol = first.protocol || defaultProtocol;
    const host = first.hostname || first.host || 'localhost';
    const authority = net.isIPv6(host) ? `[${host}]` : host;
    const port = first.port ? `:${first.port}` : '';
    return new URL(`${protocol}//${authority}${port}${first.path || '/'}`);
  } catch (error) {
    return null;
  }
}

function withOptions(args, extra) {
  const rest = args.slice();
  const first = rest[0];
  if (typeof first === 'string' || first instanceof URL) {
    if (rest[1] && typeof rest[1] === 'object') {
      rest[1] = { ...rest[1], ...extra };
    } else {
      rest.splice(1, 0, extra);
    }
    return rest;
  }
  rest[0] = { ...first, ...extra };
  return rest;
}

/**
 * An agent whose connection fails instead of connecting. The refusal then
 * reaches the caller as the request's 'error' event, like any failed request,
 * wherever the caller made the request from: thrown out of http.request it
 * would be an uncaught exception for a client that follows redirects from an
 * event handler. An agent because http.request ignores a createConnection
 * option whenever it has one.
 */
function refusingAgent(host, protocol) {
  const agent = new http.Agent({ keepAlive: false });
  agent.protocol = protocol;
  agent.createConnection = () => {
    const socket = new net.Socket();
    const error = redirectRefused(host);
    process.nextTick(() => socket.destroy(error));
    return socket;
  };
  return agent;
}

/**
 * An agent that opens a new connection, so the lookup always runs: a pooled
 * socket would be reused without one. Keeps what the caller's agent was
 * configured with (CA bundle, client certificate) where it can.
 */
function freshAgent(args) {
  const first = args[0];
  const options = typeof first === 'string' || first instanceof URL ? args[1] : first;
  const given = options && typeof options === 'object' ? options.agent : null;
  if (given && typeof given === 'object' && given.options && typeof given.constructor === 'function') {
    try {
      return new given.constructor({ ...given.options, keepAlive: false });
    } catch (error) {
      // An agent this cannot rebuild; a default one still connects.
    }
  }
  return false;
}

/**
 * Wrap http.request / https.request / .get. Outside a function proxy request
 * this is a pass-through. Inside one it leaves alone everything up to and
 * including the call to the function itself. From then on the only thing the
 * proxy has left to send is a redirect the function handed it, so every later
 * request in that context is held to the runtime's own origin or a public
 * address.
 *
 * Deliberately not "the request whose URL matches the Location header": the
 * client decides what URL a Location means (node-fetch joins duplicate headers
 * where node keeps the first), and a guard that has to guess the same way
 * falls open the moment the two differ.
 *
 * The application's own traffic, its metadata calls for AWS credentials
 * included, is made outside any proxy request and never reaches this.
 */
function guardOutgoing(original, defaultProtocol) {
  return function guardedRequest(...args) {
    const context = functionProxyContext.getStore();
    if (!context) {
      return original.apply(this, args);
    }

    const target = outgoingUrl(args, defaultProtocol);
    if (!context.runtimeOrigin) {
      if (target && target.pathname === context.runtimePath) {
        context.runtimeOrigin = target.origin;
      }
      return original.apply(this, args);
    }

    if (!target) {
      return original.apply(this, withOptions(args, { agent: refusingAgent('an unreadable target', defaultProtocol) }));
    }
    if (target.origin === context.runtimeOrigin) {
      return original.apply(this, args);
    }

    const host = target.hostname.replace(/^\[|\]$/g, '');
    if (net.isIP(host)) {
      if (isPublicAddress(host)) {
        return original.apply(this, args);
      }
      return original.apply(this, withOptions(args, { agent: refusingAgent(host, target.protocol) }));
    }
    return original.apply(this, withOptions(args, { lookup: publicOnlyLookup, agent: freshAgent(args) }));
  };
}

/**
 * A proxy request that finished without a call the guard recognised as the one
 * to the function: either the application failed before making it, or this
 * image's proxy does not go through http.request and the redirect half of the
 * guard is not in effect. Said once, so the second case shows up in the log.
 */
let unrecognisedProxyReported = false;
function reportUnrecognisedProxy(context) {
  if (context.runtimeOrigin || unrecognisedProxyReported) {
    return;
  }
  unrecognisedProxyReported = true;
  console.warn(
    '[security-patch] a /functions request completed without a recognised call to the functions runtime;',
    'if this image proxies functions some other way than http.request, function redirects are not being checked',
  );
}

function installOutgoingGuard() {
  for (const [module, protocol] of [
    [http, 'http:'],
    [https, 'https:'],
  ]) {
    module.request = guardOutgoing(module.request, protocol);
    // .get calls the module's internal request, not the property replaced above.
    const guardedRequest = module.request;
    module.get = function get(...args) {
      const request = guardedRequest.apply(this, args);
      request.end();
      return request;
    };
  }
}

/**
 * The runtime path when this is a /functions/:slug request the gate lets through.
 */
function proxiedRuntimePath(req) {
  const segments = pathSegments(req.url);
  if (segments.length !== 2 || segments[0].toLowerCase() !== FUNCTION_PROXY_PREFIX) {
    return null;
  }
  return runtimePathFor(segments[1]);
}

function refuse(res, status, message) {
  if (res.headersSent) {
    return;
  }
  const body = JSON.stringify({ error: message, statusCode: status });
  res.writeHead(status, { 'Content-Type': 'application/json', 'Content-Length': Buffer.byteLength(body) });
  res.end(body);
}

/**
 * Send a rejected login back where the application would have sent it. The state
 * is signed by this instance, so the target it names already passed the redirect
 * allowlist when the flow started.
 */
function refuseCallback(res, rawState) {
  // Without a secret there is nothing to verify the state against, and treating an
  // unverified one as a redirect target would make this an open redirect.
  const secret = process.env.JWT_SECRET;
  const state = secret ? verifyHs256(rawState, secret) : null;
  if (state && typeof state.redirectUri === 'string') {
    try {
      const target = new URL(state.redirectUri);
      target.searchParams.set('error', 'OAuth Authentication Failed');
      res.writeHead(302, { Location: target.toString() });
      res.end();
      return;
    } catch (error) {
      // Unusable redirect target; fall through to the plain refusal.
    }
  }
  refuse(res, 401, 'OAuth Authentication Failed');
}

function handleRequest(req, res) {
  const method = (req.method || 'GET').toUpperCase();
  const segments = pathSegments(req.url);

  if (matchesRoute(segments, BANNED_SQL_SEGMENTS)) {
    console.warn('[security-patch] refused unrestricted SQL execution');
    refuse(res, 403, 'Unrestricted SQL execution is disabled on this project.');
    return true;
  }

  if (method === 'POST' && matchesRoute(segments, ADMIN_PASSWORD_LOGIN_SEGMENTS)) {
    console.warn('[security-patch] refused admin password sign-in');
    refuse(res, 403, 'Password sign-in is disabled on this project. Sign in through the InsForge dashboard.');
    return true;
  }

  // Exactly two segments is what /functions/:slug matches, and every image
  // registers the proxy as app.all('/functions/:slug') in backend/src/server.ts;
  // anything longer is not the proxy route and the application answers it.
  if (segments.length === 2 && segments[0].toLowerCase() === FUNCTION_PROXY_PREFIX) {
    if (runtimePathFor(segments[1]) === null) {
      console.warn('[security-patch] refused function proxy target:', JSON.stringify(segments[1].slice(0, 200)));
      refuse(res, 404, 'Function not found');
      return true;
    }
    return false;
  }

  if (matchesRoute(segments, HEALTH_SEGMENTS)) {
    res.setHeader('X-InsForge-Security-Patch', PATCH_VERSION);
    return false;
  }

  if (method !== 'GET' || !matchesRoute(segments.slice(0, -1), SHARED_CALLBACK_SEGMENTS)) {
    return false;
  }

  const rawState = segments[segments.length - 1];
  const reason = gateSharedCallback(req, rawState);
  if (reason) {
    console.warn('[security-patch] rejected shared OAuth callback:', reason);
    refuseCallback(res, rawState);
    return true;
  }

  return false;
}

// NODE_OPTIONS reaches every node process in the container, including the
// migration step the entrypoint runs before the server. A throw here would stop
// the project booting at all, so installation failure leaves the app ungated and
// says so — the sweep checks for the header below and reports the instance failed.
try {
  installGate();
  console.log('[security-patch] active, version ' + PATCH_VERSION);
} catch (error) {
  console.error(
    '[security-patch] FAILED TO INSTALL, requests are not gated:',
    error && error.message,
  );
}

function installGate() {
  installOutgoingGuard();
  const originalCreateServer = http.createServer;
  http.createServer = function createServer(...args) {
    const listener = typeof args[args.length - 1] === 'function' ? args.pop() : null;
    if (!listener) {
      return originalCreateServer.apply(this, args);
    }

    return originalCreateServer.call(this, ...args, function patchedListener(req, res) {
      let handled = false;
      try {
        handled = handleRequest(req, res);
      } catch (error) {
        // A fault in the gate must not take the request path down with it. The
        // guarded routes still fail closed: the SQL ban, the password sign-in ban
        // and the function slug check run before anything that can throw, and the
        // callback gate rejects rather than falling through.
        console.error('[security-patch] gate error:', error && error.message);
        refuse(res, 500, 'Internal Server Error');
        return;
      }
      if (handled) {
        return;
      }
      const runtimePath = proxiedRuntimePath(req);
      if (runtimePath) {
        const context = { runtimePath, runtimeOrigin: null };
        res.once('finish', () => reportUnrecognisedProxy(context));
        functionProxyContext.run(context, () => listener.call(this, req, res));
        return;
      }
      listener.call(this, req, res);
    });
  };
}

// For the test file. Nothing in the container requires this module by name.
module.exports = { isPublicAddress, requestPath, runtimePathFor };
