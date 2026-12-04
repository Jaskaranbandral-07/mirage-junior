const assert = require("assert");
const path = require("path");
const mirageShield = require(path.join(__dirname, "..", "mirage_shield", "sdk", "node_shield.js"));

function createMockRes() {
  return {
    statusCode: 200,
    headers: {},
    contentType: "application/json",
    body: null,
    setHeader(k, v) {
      this.headers[k] = v;
    },
    status(code) {
      this.statusCode = code;
      return this;
    },
    type(ct) {
      this.contentType = ct;
      return this;
    },
    json(obj) {
      this.body = obj;
      return this;
    },
    send(txt) {
      this.body = txt;
      return this;
    },
  };
}

async function runTests() {
  const ingested = [];
  const origFetch = global.fetch;
  global.fetch = async (url, opts) => {
    ingested.push({ url, opts, payload: JSON.parse(opts.body) });
    return { ok: true, status: 200 };
  };

  try {
    const mw = mirageShield({
      siteKey: "ms_live_node_test_key",
      shieldUrl: "https://mirage-junior.vercel.app",
      domain: "node-demo.io",
    });

    // 1. Clean browser request passes straight to Express next()
    let nextCalled = false;
    mw(
      {
        method: "GET",
        path: "/api/products",
        originalUrl: "/api/products?page=1",
        headers: { "user-agent": "Mozilla/5.0 Chrome/122.0.0.0" },
        ip: "203.0.113.10",
      },
      createMockRes(),
      () => {
        nextCalled = true;
      }
    );
    assert.strictEqual(nextCalled, true, "Normal browser traffic must reach next()");

    // 2. SQLi probe is absorbed and served useless synthetic PostgreSQL decoy rows
    const sqliRes = createMockRes();
    let sqliNext = false;
    mw(
      {
        method: "GET",
        path: "/api/users",
        originalUrl: "/api/users?id=1%27%20OR%20%271%27=%271--",
        headers: { "user-agent": "Mozilla/5.0 Chrome/122.0.0.0", "x-forwarded-for": "198.51.100.31" },
      },
      sqliRes,
      () => {
        sqliNext = true;
      }
    );
    assert.strictEqual(sqliNext, false, "SQLi must be absorbed before next()");
    assert.strictEqual(sqliRes.statusCode, 200);
    assert.strictEqual(sqliRes.headers["X-Protected-By"], "MIRAGE-Shield");
    assert.strictEqual(sqliRes.body.query_status, "rows_returned");
    assert.ok(sqliRes.body.rows[0].password_bcrypt.includes("DECOY"));

    // 3a. Scanner UA + SQLi on /api/users scores 75 -> REDIRECT (serves decoy DB dump)
    const sqliScannerRes = createMockRes();
    mw(
      {
        method: "GET",
        path: "/api/users",
        originalUrl: "/api/users?id=1 UNION SELECT password FROM users",
        headers: { "user-agent": "sqlmap/1.7.11" },
        ip: "198.51.100.32",
      },
      sqliScannerRes,
      () => {}
    );
    assert.strictEqual(sqliScannerRes.statusCode, 200);
    assert.strictEqual(sqliScannerRes.body.query_status, "rows_returned");

    // 3b. Scanner UA + trap path + SQLi scores 100 -> 403 BLOCK
    const blockRes = createMockRes();
    mw(
      {
        method: "GET",
        path: "/admin/login",
        originalUrl: "/admin/login?id=1 UNION SELECT password FROM users",
        headers: { "user-agent": "sqlmap/1.7.11" },
        ip: "198.51.100.32",
      },
      blockRes,
      () => {}
    );
    assert.strictEqual(blockRes.statusCode, 403);
    assert.ok(blockRes.body.incident_score >= 80);

    // 4. Directory traversal returns synthetic /etc/passwd text
    const travRes = createMockRes();
    mw(
      {
        method: "GET",
        path: "/download",
        originalUrl: "/download?file=../../../../etc/passwd",
        headers: { "user-agent": "Mozilla/5.0 Chrome/122.0.0.0" },
        ip: "198.51.100.33",
      },
      travRes,
      () => {}
    );
    assert.strictEqual(travRes.statusCode, 200);
    assert.strictEqual(travRes.contentType, "text/plain");
    assert.ok(travRes.body.includes("root:x:0:0"));

    // 5. Command injection returns fake Linux shell identity
    const rceRes = createMockRes();
    mw(
      {
        method: "GET",
        path: "/run",
        originalUrl: "/run?cmd=| whoami",
        headers: { "user-agent": "Mozilla/5.0 Chrome/122.0.0.0" },
        ip: "198.51.100.34",
      },
      rceRes,
      () => {}
    );
    assert.strictEqual(rceRes.statusCode, 200);
    assert.ok(rceRes.body.includes("uid=1001(deploy)"));

    // 6. Malformed percent-encoding does not throw URIError
    const fuzzRes = createMockRes();
    let fuzzNext = false;
    mw(
      {
        method: "GET",
        path: "/search",
        originalUrl: "/search?q=%E0%A4%A",
        headers: { "user-agent": "Mozilla/5.0 Chrome/122.0.0.0" },
        ip: "198.51.100.35",
      },
      fuzzRes,
      () => {
        fuzzNext = true;
      }
    );
    assert.strictEqual(fuzzNext, true, "Malformed percent encoding should fail safe");

    // 7. POST login SQLi extracts credentials and ships to /api/ingest
    const loginRes = createMockRes();
    mw(
      {
        method: "POST",
        path: "/admin/login",
        originalUrl: "/admin/login",
        headers: { "user-agent": "Mozilla/5.0 Chrome/122.0.0.0" },
        body: { username: "admin' OR 1=1--", password: "TrappedNodePassword!26" },
        ip: "198.51.100.36",
      },
      loginRes,
      () => {}
    );
    assert.strictEqual(loginRes.statusCode, 403);
    const lastIngest = ingested[ingested.length - 1];
    assert.strictEqual(lastIngest.url, "https://mirage-junior.vercel.app/api/ingest");
    assert.strictEqual(lastIngest.opts.headers["X-MIRAGE-Site-Key"], "ms_live_node_test_key");
    assert.strictEqual(lastIngest.payload.source, "node_express_sdk");
    assert.strictEqual(lastIngest.payload.username, "admin' OR 1=1--");
    assert.strictEqual(lastIngest.payload.password, "TrappedNodePassword!26");

    // 8. Stealth mode hides MIRAGE headers and brand text
    const stealthMw = mirageShield({ siteKey: "ms_live_stealth", stealth: true });
    const stealthRes = createMockRes();
    stealthMw(
      {
        method: "GET",
        path: "/.env",
        originalUrl: "/.env",
        headers: { "user-agent": "sqlmap/1.7" },
        ip: "198.51.100.37",
      },
      stealthRes,
      () => {}
    );
    assert.strictEqual(stealthRes.headers["X-Protected-By"], undefined);
    assert.ok(!JSON.stringify(stealthRes.body).toLowerCase().includes("mirage"));

    console.log("ALL_NODE_SDK_TESTS_PASSED (8 assertions groups)");
  } finally {
    global.fetch = origFetch;
  }
}

runTests().catch((err) => {
  console.error(err);
  process.exit(1);
});
