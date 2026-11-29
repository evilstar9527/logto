import express from "express";
import { createRemoteJWKSet, jwtVerify } from "jose";
import { getAbsoluteFSPath } from "swagger-ui-dist";
import { fileURLToPath } from "node:url";

const required = (key) => {
  if (!process.env[key]) throw new Error("Missing configuration: " + key);
  return process.env[key];
};
const origin = required("PUBLIC_ORIGIN");
const issuer = required("ACCESS_ISSUER");
const audience = required("ACCESS_AUDIENCE");
const allowed = new Set(
  required("ADMIN_EMAILS")
    .toLowerCase()
    .split(",")
    .map((v) => v.trim()),
);
const jwks = createRemoteJWKSet(new URL("/cdn-cgi/access/certs", issuer));
const logto = required("LOGTO_ENDPOINT");
const basic = Buffer.from(
  required("LOGTO_CLIENT_ID") + ":" + required("LOGTO_CLIENT_SECRET"),
).toString("base64");
const app = express();
app.disable("x-powered-by");
app.use((req, res, next) => {
  res.set({
    "Cache-Control": "no-store",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "Content-Security-Policy":
      "default-src 'none'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'",
  });
  next();
});
app.get("/health", (_req, res) => res.sendStatus(200));
app.use("/manage", async (req, res, next) => {
  try {
    const { payload } = await jwtVerify(
      req.get("Cf-Access-Jwt-Assertion") || "",
      jwks,
      {
        issuer,
        audience,
        algorithms: ["RS256"],
        requiredClaims: ["sub", "email", "exp"],
      },
    );
    if (
      typeof payload.email !== "string" ||
      !allowed.has(payload.email.toLowerCase())
    )
      return res.sendStatus(403);
    res.locals.actor = payload.email.toLowerCase();
  } catch {
    return res.sendStatus(401);
  }
  next();
});
app.get("/manage", (_req, res) =>
  res.sendFile(fileURLToPath(new URL("entry.html", import.meta.url))),
);
app.get("/manage/tenant", (_req, res) =>
  res.sendFile(fileURLToPath(new URL("index.html", import.meta.url))),
);
app.get("/manage/dashboard.js", (_req, res) =>
  res.sendFile(fileURLToPath(new URL("dashboard.js", import.meta.url))),
);
for (const asset of ["swagger-ui-bundle.js", "swagger-ui.css"]) {
  app.get("/manage/" + asset, (_req, res) =>
    res.sendFile(asset, { root: getAbsoluteFSPath() }),
  );
}

let cached;
async function token() {
  if (cached?.until > Date.now()) return cached.token;
  const response = await fetch(logto + "/oidc/token", {
    method: "POST",
    redirect: "error",
    headers: { Authorization: "Basic " + basic },
    body: new URLSearchParams({
      grant_type: "client_credentials",
      scope: "all",
      resource: "https://default.logto.app/api",
    }),
    signal: AbortSignal.timeout(10000),
  });
  if (!response.ok) throw new Error("Token request failed");
  const data = await response.json();
  if (!data.access_token) throw new Error("Missing access token");
  cached = {
    token: data.access_token,
    until: Date.now() + 1000 * (data.expires_in - 60),
  };
  return cached.token;
}
let schema;
async function definition() {
  if (schema) return schema;
  const response = await fetch(logto + "/api/swagger.json", {
    redirect: "error",
    signal: AbortSignal.timeout(15000),
  });
  if (!response.ok) throw new Error("Schema request failed");
  const spec = await response.json();
  spec.servers = [{ url: origin + "/manage" }];
  spec.security = [];
  delete spec.components?.securitySchemes;
  const routes = [];
  for (const [template, operations] of Object.entries(spec.paths)) {
    if (!template.startsWith("/api/")) {
      delete spec.paths[template];
      continue;
    }
    delete operations.servers;
    const parts = template.split("/");
    for (const method of ["get", "post", "patch", "put", "delete"]) {
      if (!operations[method]) continue;
      delete operations[method].servers;
      operations[method].security = [];
      routes.push({ parts, method: method.toUpperCase(), template });
    }
  }
  schema = { spec, routes };
  return schema;
}
app.get("/manage/spec", async (_req, res) =>
  res.json((await definition()).spec),
);
app.use(
  "/manage/api",
  express.raw({ type: () => true, limit: "8mb" }),
  async (req, res) => {
    if (
      !["GET", "HEAD"].includes(req.method) &&
      (req.get("Origin") !== origin || req.get("X-Hushed-Admin") !== "1")
    )
      return res.sendStatus(403);
    const local = req.originalUrl.slice("/manage".length);
    const rawPath = local.split("?")[0];
    const parts = rawPath.split("/").map(decodeURIComponent);
    if (
      parts.some((p) => p === "." || p === ".." || /[\\/%?#\x00-\x1f]/.test(p))
    )
      return res.sendStatus(400);
    const { routes } = await definition();
    const route = routes.find(
      (r) =>
        r.method === req.method &&
        r.parts.length === parts.length &&
        r.parts.every(
          (v, i) => v === parts[i] || (/^\{\w+\}$/.test(v) && parts[i]),
        ),
    );
    if (!route) return res.sendStatus(404);
    const headers = { Authorization: "Bearer " + (await token()) };
    if (req.get("Content-Type"))
      headers["Content-Type"] = req.get("Content-Type");
    res.on("finish", () =>
      console.info(
        JSON.stringify({
          actor: res.locals.actor,
          method: req.method,
          operation: route.template,
          status: res.statusCode,
        }),
      ),
    );
    const upstream = await fetch(logto + local, {
      headers,
      method: req.method,
      body: req.body?.length ? req.body : undefined,
      redirect: "error",
      signal: AbortSignal.timeout(30000),
    });
    res.status(upstream.status);
    if (upstream.headers.has("total-number"))
      res.set("Total-Number", upstream.headers.get("total-number"));
    const body = await upstream.text();
    if (!body) return res.end();
    if (upstream.headers.get("content-type")?.includes("json"))
      return res.json(JSON.parse(body));
    res.type("text/plain").send(body);
  },
);
app.use((_req, res) => res.sendStatus(404));
app.use((err, _req, res, _next) =>
  res.sendStatus(err.status === 413 ? 413 : 502),
);
app.listen(Number(process.env.PORT || 8080), "0.0.0.0");
