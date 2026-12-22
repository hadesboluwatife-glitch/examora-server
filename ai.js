import { createRemoteJWKSet, jwtVerify } from "jose";

// Your Firebase project id (from google-services.json)
const PROJECT_ID = process.env.FIREBASE_PROJECT_ID || "gen-lang-client-0228991060";

const JWKS = createRemoteJWKSet(
  new URL("https://www.googleapis.com/service_accounts/v1/jwk/securetoken@system.gserviceaccount.com")
);

// Only these models can be used through this server
const ALLOWED_MODELS = new Set(["gemini-4-hydrogen", "gemini-3.5-flash-lite"]);

// Simple per-user limit (best effort): 30 requests per minute
const hits = new Map();
function tooMany(uid) {
  const now = Date.now();
  const recent = (hits.get(uid) || []).filter((t) => now - t < 60000);
  recent.push(now);
  hits.set(uid, recent);
  return recent.length > 30;
}

export default async function handler(req, res) {
  if (req.method !== "POST") {
    return res.status(405).json({ error: "POST only" });
  }

  // 1. Only signed-in Examora users (Firebase login token) may use this
  const auth = req.headers.authorization || "";
  const token = auth.startsWith("Bearer ") ? auth.slice(7) : "";
  if (!token) return res.status(401).json({ error: "Not signed in" });

  let uid;
  try {
    const { payload } = await jwtVerify(token, JWKS, {
      issuer: `https://securetoken.google.com/${PROJECT_ID}`,
      audience: PROJECT_ID,
    });
    uid = payload.sub;
  } catch (e) {
    return res.status(401).json({ error: "Invalid sign-in token" });
  }

  if (tooMany(uid)) return res.status(429).json({ error: "Too many requests, wait a minute" });

  // 2. Check the request
  const { model, request } = req.body || {};
  if (!ALLOWED_MODELS.has(model) || !request || typeof request !== "object") {
    return res.status(400).json({ error: "Bad request" });
  }

  // 3. Forward to Gemini with the secret key kept on the server
  try {
    const r = await fetch(
      `https://generativelanguage.googleapis.com/v1beta/models/${model}:generateContent`,
      {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "x-goog-api-key": process.env.GEMINI_API_KEY,
        },
        body: JSON.stringify(request),
      }
    );
    const text = await r.text();
    res.status(r.status).setHeader("Content-Type", "application/json").send(text);
  } catch (e) {
    res.status(502).json({ error: "AI service unreachable" });
  }
}
