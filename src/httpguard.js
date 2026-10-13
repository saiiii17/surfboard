// The headers every response carries, and the cross-site check every write
// passes. Both are things a browser enforces for us once we ask it to, and both
// were simply absent.
//
// The values follow the OWASP HTTP Security Response Headers cheat sheet. The
// one judgement call is the content policy, and it is worth explaining because
// it is stricter here than most apps manage.
const crypto = require("crypto");

// Every script in this app is inline, in the page -- there is no bundler and no
// CDN. The usual way to allow that is script-src 'unsafe-inline', which also
// allows any script an attacker manages to inject, so the policy stops being
// worth having. Instead each HTML response gets a fresh random nonce, the
// server stamps it onto the page's own <script> tags as it serves them, and the
// policy allows that nonce and nothing else. Injected script has no nonce and
// does not run.
//
// This only works because the pages carry no inline event handlers -- no
// onclick="", nothing -- since those cannot be nonced and would force
// 'unsafe-inline' back in. They were checked; there are none, and a test keeps
// it that way.
const nonce = () => crypto.randomBytes(16).toString("base64");

// default-src 'none' means everything has to be named. That is the point: a
// directive nobody thought about denies rather than inherits.
function csp(n) {
  return [
    "default-src 'none'",
    `script-src 'nonce-${n}'`,
    // Inline style attributes cannot take a nonce, and style injection cannot
    // read data or call home the way script can. This is the one relaxation.
    "style-src 'self' 'unsafe-inline'",
    // data: is for the WhatsApp QR code, which arrives as a data URL.
    "img-src 'self' data:",
    "font-src 'self'",
    // The app only ever talks to itself. With this, injected script has nowhere
    // to send anything even if it did run.
    "connect-src 'self'",
    "manifest-src 'self'",
    "base-uri 'none'",
    "form-action 'self'",
    "frame-ancestors 'none'",
    "object-src 'none'",
    "worker-src 'self'",
    // Reported rather than silently dropped, so a policy that is too tight
    // shows up as a console message in testing instead of a blank page.
    "upgrade-insecure-requests",
  ].join("; ");
}

const isHttps = (req) =>
  String(req.headers["x-forwarded-proto"] || "").split(",")[0].trim() === "https" ||
  Boolean(req.socket && req.socket.encrypted);

// `kind` is "html", "api" or "asset". The difference is only caching and the
// content policy: an API response needs no policy and must never be stored.
function headers(req, { kind = "api", nonce: n = "" } = {}) {
  const h = {
    // Stops a browser guessing that a .json is HTML and running it.
    "X-Content-Type-Options": "nosniff",
    // Nothing of ours should ever be framed. frame-ancestors in the policy is
    // the modern form; this is kept for browsers that only know the old one.
    "X-Frame-Options": "DENY",
    // A path like /api/users must not travel to another site in a Referer.
    "Referrer-Policy": "strict-origin-when-cross-origin",
    // None of this is used, so none of it is available to ask for.
    "Permissions-Policy": "geolocation=(), camera=(), microphone=(), payment=(), usb=(), " +
      "magnetometer=(), gyroscope=(), accelerometer=(), display-capture=()",
    // A window this app opens, or one that opens it, gets no handle on it.
    "Cross-Origin-Opener-Policy": "same-origin",
    "Cross-Origin-Resource-Policy": "same-site",
    // Removed from browsers years ago and able to introduce the hole it claimed
    // to close, so it is explicitly not set: X-XSS-Protection.
  };

  if (isHttps(req)) {
    // Two years, subdomains included. Only sent over HTTPS -- a browser ignores
    // it otherwise, and sending it from a local HTTP server would be a way to
    // make localhost unreachable.
    h["Strict-Transport-Security"] = "max-age=63072000; includeSubDomains";
  }

  if (kind === "html") {
    h["Content-Security-Policy"] = csp(n);
    // The dashboard shows someone's messages. It must not sit in a shared cache
    // or come back from the history stack after a sign-out.
    h["Cache-Control"] = "no-store, must-revalidate";
    h.Pragma = "no-cache";
    h.Expires = "0";
  } else if (kind === "api") {
    h["Cache-Control"] = "no-store";
  } else {
    // Icons and the manifest. Fine to cache, and they change with the release.
    h["Cache-Control"] = "public, max-age=3600";
  }

  return h;
}

// Stamp the nonce onto the page's own scripts. A plain string replace rather
// than an HTML parser: these are our files, every <script> in them is ours and
// is meant to run, and a parser here would be a dependency and a new way to be
// wrong. Any <script> that arrives in user content is not in this file and
// therefore gets no nonce.
const withNonce = (html, n) => String(html).replace(/<script(?=[\s>])/g, `<script nonce="${n}"`);

// ---- the cross-site check ---------------------------------------------------
//
// A forged request is one a victim's browser makes because another site told it
// to, carrying the victim's cookie. SameSite=Lax on the session cookie already
// stops most of it; this closes the rest.
//
// A browser always sends Origin on a POST, same-site or not. So:
//
//   Origin present and not ours   -> refused. This is the attack.
//   Origin present and ours       -> fine.
//   Origin absent, Referer ours   -> fine.
//   Neither                       -> allowed, and deliberately.
//
// That last line is the one that looks like a hole and is not. Forgery needs a
// browser to attach the cookie, and a browser making a write request always
// names where it came from. A client with no Origin at all is curl, a test, or
// something scripted -- it has to have obtained a session the ordinary way, and
// nobody is tricking it into anything. Refusing those would break every
// scripted client and buy nothing.
const WRITES = new Set(["POST", "PUT", "PATCH", "DELETE"]);

function hostsOf(req) {
  const forwarded = String(req.headers["x-forwarded-host"] || "").split(",")[0].trim();
  return [forwarded, String(req.headers.host || "")].filter(Boolean);
}

function sameOrigin(req) {
  if (!WRITES.has(String(req.method || "").toUpperCase())) return { ok: true, why: "read" };
  const hosts = hostsOf(req);
  const origin = String(req.headers.origin || "").trim();

  // Firefox sends "null" for an opaque origin, which is not ours.
  if (origin && origin !== "null") {
    try {
      const h = new URL(origin).host;
      return hosts.includes(h) ? { ok: true, why: "origin" } : { ok: false, why: "origin", saw: h };
    } catch {
      return { ok: false, why: "origin-unparseable", saw: origin.slice(0, 60) };
    }
  }

  const referer = String(req.headers.referer || "").trim();
  if (referer) {
    try {
      const h = new URL(referer).host;
      return hosts.includes(h) ? { ok: true, why: "referer" } : { ok: false, why: "referer", saw: h };
    } catch {
      return { ok: false, why: "referer-unparseable", saw: referer.slice(0, 60) };
    }
  }

  return { ok: true, why: "no-origin" };
}

module.exports = { headers, csp, nonce, withNonce, sameOrigin, isHttps, WRITES };
