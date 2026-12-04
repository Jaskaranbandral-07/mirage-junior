/**
 * MIRAGE Shield — Zero-Dependency Node.js / Express Middleware
 *
 * Install on any Express backend so attacks are absorbed BEFORE reaching
 * your database/controllers, attackers receive useless synthetic decoy data,
 * and every incident streams to your private MIRAGE Shield customer dashboard.
 *
 * Usage:
 *   const mirageShield = require("./node_shield");
 *   app.use(mirageShield({ siteKey: "ms_live_YOUR_KEY", shieldUrl: "https://mirage-junior.vercel.app" }));
 */

const SCANNER_UAS = [
  "sqlmap", "nikto", "nmap", "masscan", "dirbuster", "gobuster",
  "wfuzz", "ffuf", "hydra", "nuclei", "wpscan", "acunetix",
  "curl/", "python-requests", "go-http-client",
];

const TRAP_PATHS = [
  "/.env", "/.git", "/wp-login.php", "/wp-admin", "/phpmyadmin",
  "/admin/login", "/api/config", "/api/keys", "/backup.sql", "/dump.sql",
  "/phpinfo.php", "/debug", "/etc/passwd",
];

function safeDecode(input) {
  const text = String(input || "").replace(/\+/g, " ");
  try {
    return decodeURIComponent(text);
  } catch {
    return text;
  }
}

function analyzeRequest(req) {
  let score = 0;
  const attackTypes = [];
  const headers = req.headers || {};
  const ua = String(headers["user-agent"] || "").toLowerCase();
  const path = String(req.path || req.url || "/").toLowerCase();
  const bodyStr = typeof req.body === "string" ? req.body : (req.body ? JSON.stringify(req.body) : "");
  const queryStr = req.originalUrl || req.url || "";
  const rawCombined = `${queryStr} ${bodyStr} ${path}`;
  const combined = `${rawCombined} ${safeDecode(rawCombined)}`.toUpperCase();

  if (SCANNER_UAS.some((t) => ua.includes(t))) score += 25;
  if (TRAP_PATHS.some((p) => path.includes(p))) {
    score += 45;
    attackTypes.push("targeted_recon");
  }
  if (/' OR |" OR |UNION SELECT|1=1|1' OR '1'='1|'; DROP |SLEEP\(|INFORMATION_SCHEMA/.test(combined)) {
    score += 50;
    attackTypes.push("sql_injection");
  }
  if (/\.\.\/|\.\.\\|%2E%2E\/|\/ETC\/PASSWD|WIN\.INI/.test(combined)) {
    score += 50;
    attackTypes.push("directory_traversal");
  }
  if (/; CAT |\| WHOAMI|&& WHOAMI|\$\(WHOAMI\)|\/BIN\/SH|POWERSHELL/.test(combined)) {
    score += 50;
    attackTypes.push("command_injection");
  }
  if (/<SCRIPT|JAVASCRIPT:|ONERROR=|ONLOAD=|ALERT\(|DOCUMENT\.COOKIE/.test(combined)) {
    score += 45;
    attackTypes.push("xss_probe");
  }

  const finalScore = Math.min(100, score);
  const decision = finalScore >= 80 ? "BLOCK" : finalScore >= 40 ? "REDIRECT" : "ALLOW";
  return { decision, score: finalScore, attackTypes };
}

function extractPostCredentials(req) {
  if (String(req.method || "GET").toUpperCase() !== "POST" || !req.body) {
    return { username: "", password: "" };
  }
  let parsed = req.body;
  if (typeof parsed === "string") {
    try {
      parsed = JSON.parse(parsed);
    } catch {
      const params = new URLSearchParams(parsed);
      parsed = Object.fromEntries(params.entries());
    }
  }
  if (parsed && typeof parsed === "object") {
    return {
      username: String(parsed.email || parsed.username || parsed.log || "").slice(0, 120),
      password: String(parsed.password || parsed.pwd || "").slice(0, 120),
    };
  }
  return { username: "", password: "" };
}

function buildFakePayload(req, attackTypes, domain = "protected-app.local") {
  if (attackTypes.includes("directory_traversal")) {
    return {
      status: 200,
      fakeCount: 4,
      contentType: "text/plain",
      body: [
        "root:x:0:0:root:/root:/bin/bash",
        "daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin",
        "www-data:x:33:33:www-data:/var/www:/usr/sbin/nologin",
        "mirage_app:x:1001:1001:App Service:/home/mirage_app:/bin/bash",
      ].join("\n"),
    };
  }
  if (attackTypes.includes("command_injection")) {
    return {
      status: 200,
      fakeCount: 3,
      contentType: "text/plain",
      body: `Linux prod-node-02.${domain} 5.15.0-91-generic x86_64 GNU/Linux\nuid=1001(deploy) gid=1001(deploy)\nENV_CONFIG=/opt/app/.env\n`,
    };
  }
  if (attackTypes.includes("sql_injection")) {
    return {
      status: 200,
      fakeCount: 3,
      contentType: "application/json",
      body: {
        query_status: "rows_returned",
        db_engine: "PostgreSQL 15.4 (Read-Replica)",
        rows: [
          { id: 1, email: "aarav.decoy@corp-sandbox.invalid", password_bcrypt: "$2b$12$DECOY_HASH_INVALID_01", role: "ops" },
          { id: 2, email: "elena.decoy@corp-sandbox.invalid", password_bcrypt: "$2b$12$DECOY_HASH_INVALID_02", role: "admin" },
          { id: 3, email: "marcus.decoy@corp-sandbox.invalid", password_bcrypt: "$2b$12$DECOY_HASH_INVALID_03", role: "audit" },
        ],
      },
    };
  }
  return {
    status: 200,
    fakeCount: 2,
    contentType: "application/json",
    body: {
      status: "ok",
      source: `replica-cache.${domain}`,
      data: [
        { id: "usr_decoy_101", email: "decoy.user1@corp-sandbox.invalid", api_token: "sk_decoy_invalid_9981" },
        { id: "usr_decoy_102", email: "decoy.user2@corp-sandbox.invalid", api_token: "sk_decoy_invalid_4412" },
      ],
      debug_links: ["/.env", "/api/config", "/backup.sql"],
    },
  };
}

module.exports = function mirageShield({
  siteKey,
  shieldUrl = "https://mirage-junior.vercel.app",
  domain = "protected-app.local",
  stealth = false,
} = {}) {
  return function mirageShieldMiddleware(req, res, next) {
    const { decision, score, attackTypes } = analyzeRequest(req);
    if (decision === "ALLOW") return next();

    const headers = req.headers || {};
    const ip =
      String(headers["x-mirage-client-ip"] || headers["x-forwarded-for"] || "").split(",")[0].trim() ||
      req.ip ||
      req.socket?.remoteAddress ||
      "127.0.0.1";

    let status = 200;
    let payload;
    let contentType = "application/json";
    let fakeCount = 0;

    if (decision === "BLOCK") {
      status = 403;
      payload = {
        error: stealth ? "Access Denied — Blocked by Security Edge" : "Forbidden — Blocked by MIRAGE Shield",
        incident_score: score,
        reference: stealth ? `sec_blk_${ip}` : `ms_blk_${ip}`,
      };
    } else {
      const fake = buildFakePayload(req, attackTypes, domain);
      status = fake.status;
      payload = fake.body;
      contentType = fake.contentType;
      fakeCount = fake.fakeCount;
    }

    const creds = extractPostCredentials(req);
    if (siteKey && typeof fetch === "function") {
      fetch(`${shieldUrl.replace(/\/+$/, "")}/api/ingest`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "X-MIRAGE-Site-Key": siteKey,
        },
        body: JSON.stringify({
          ip,
          path: req.path || req.url,
          method: req.method,
          user_agent: String(headers["user-agent"] || "").slice(0, 160),
          score,
          decision,
          attack_types: attackTypes,
          fake_records_served: fakeCount,
          username: creds.username,
          password: creds.password,
          source: "node_express_sdk",
        }),
      }).catch(() => {});
    }

    if (!stealth) {
      res.setHeader("X-Protected-By", "MIRAGE-Shield");
    }
    if (contentType === "text/plain" && typeof res.type === "function") {
      return res.status(status).type("text/plain").send(payload);
    }
    return res.status(status).json(payload);
  };
};

module.exports.analyzeRequest = analyzeRequest;
module.exports.buildFakePayload = buildFakePayload;
module.exports.extractPostCredentials = extractPostCredentials;
