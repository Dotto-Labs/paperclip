/**
 * Better Auth plugin: sign in with a Firebase Authentication ID token (Dotto fork).
 *
 * The browser signs in with Firebase (Google or e-mail link, via Firebase's REST API) and posts the
 * resulting ID token here. The server verifies the token itself (RS256 against Google's published
 * keys, issuer/audience = the configured Firebase project, verified e-mail), checks the e-mail
 * domain against PAPERCLIP_AUTH_ALLOWED_EMAIL_DOMAINS, and then creates an ordinary Paperclip
 * session through Better Auth's own path (internalAdapter.createSession + setSessionCookie), the
 * same way workspace-login-handoff-plugin does. What a person may do afterwards is still decided by
 * Paperclip's company memberships and roles.
 *
 * Only registered when PAPERCLIP_FIREBASE_PROJECT_ID is set, so stock instances expose nothing new.
 */
import { createPublicKey, verify as verifySignature, type JsonWebKey } from "node:crypto";
import { setSessionCookie } from "better-auth/cookies";
import { createAuthEndpoint } from "better-auth/api";
import type { Session, User } from "better-auth/types";
import { logger } from "../middleware/logger.js";

export interface FirebaseLoginConfig {
  projectId: string;
  apiKey: string;
  authDomain: string;
  allowedEmailDomains: string[];
  enableGoogle: boolean;
  enableEmailLink: boolean;
}

export function readFirebaseLoginConfig(env: NodeJS.ProcessEnv = process.env): FirebaseLoginConfig | null {
  const projectId = env.PAPERCLIP_FIREBASE_PROJECT_ID?.trim();
  if (!projectId) return null;
  const domains = (env.PAPERCLIP_AUTH_ALLOWED_EMAIL_DOMAINS ?? "")
    .split(",")
    .map((d) => d.trim().toLowerCase().replace(/^@/, ""))
    .filter(Boolean);
  return {
    projectId,
    apiKey: env.PAPERCLIP_FIREBASE_API_KEY?.trim() ?? "",
    authDomain: env.PAPERCLIP_FIREBASE_AUTH_DOMAIN?.trim() || `${projectId}.firebaseapp.com`,
    allowedEmailDomains: domains,
    enableGoogle: env.PAPERCLIP_FIREBASE_GOOGLE !== "false",
    enableEmailLink: env.PAPERCLIP_FIREBASE_EMAIL_LINK !== "false",
  };
}

const JWKS_URL = "https://www.googleapis.com/service_accounts/v1/jwk/securetoken@system.gserviceaccount.com";
let jwksCache: { keys: Array<JsonWebKey & { kid: string }>; expires: number } | null = null;

async function signingKey(kid: string, fetchImpl: typeof fetch): Promise<JsonWebKey | null> {
  if (!jwksCache || jwksCache.expires < Date.now() || !jwksCache.keys.some((k) => k.kid === kid)) {
    const res = await fetchImpl(JWKS_URL);
    if (!res.ok) throw new Error(`Firebase key fetch failed: ${res.status}`);
    const maxAge = Number(/max-age=(\d+)/.exec(res.headers.get("cache-control") ?? "")?.[1] ?? 3600);
    jwksCache = { keys: ((await res.json()) as { keys: Array<JsonWebKey & { kid: string }> }).keys, expires: Date.now() + maxAge * 1000 };
  }
  return jwksCache.keys.find((k) => k.kid === kid) ?? null;
}

export interface FirebaseIdentity {
  uid: string;
  email: string;
  name: string | null;
  picture: string | null;
}

export type FirebaseVerifyResult = { ok: true; identity: FirebaseIdentity } | { ok: false; reason: string };

const b64url = (s: string) => Buffer.from(s, "base64url");

/** Verifies a Firebase ID token per https://firebase.google.com/docs/auth/admin/verify-id-tokens */
export async function verifyFirebaseIdToken(
  token: string,
  config: Pick<FirebaseLoginConfig, "projectId" | "allowedEmailDomains">,
  deps: { fetch?: typeof fetch; now?: () => number } = {},
): Promise<FirebaseVerifyResult> {
  const parts = token.split(".");
  if (parts.length !== 3) return { ok: false, reason: "malformed" };
  let header: { alg?: string; kid?: string };
  let claims: Record<string, unknown>;
  try {
    header = JSON.parse(b64url(parts[0]).toString("utf8"));
    claims = JSON.parse(b64url(parts[1]).toString("utf8"));
  } catch {
    return { ok: false, reason: "malformed" };
  }
  if (header.alg !== "RS256" || !header.kid) return { ok: false, reason: "bad_header" };
  const jwk = await signingKey(header.kid, deps.fetch ?? fetch);
  if (!jwk) return { ok: false, reason: "unknown_key" };
  const valid = verifySignature("RSA-SHA256", Buffer.from(`${parts[0]}.${parts[1]}`), createPublicKey({ key: jwk, format: "jwk" }), b64url(parts[2]));
  if (!valid) return { ok: false, reason: "bad_signature" };

  const now = Math.floor((deps.now ?? Date.now)() / 1000);
  const skew = 60;
  if (claims.aud !== config.projectId) return { ok: false, reason: "bad_audience" };
  if (claims.iss !== `https://securetoken.google.com/${config.projectId}`) return { ok: false, reason: "bad_issuer" };
  if (typeof claims.exp !== "number" || claims.exp < now - skew) return { ok: false, reason: "expired" };
  if (typeof claims.iat !== "number" || claims.iat > now + skew) return { ok: false, reason: "issued_in_future" };
  if (typeof claims.auth_time !== "number" || claims.auth_time > now + skew) return { ok: false, reason: "bad_auth_time" };
  if (typeof claims.sub !== "string" || !claims.sub) return { ok: false, reason: "no_subject" };
  const email = typeof claims.email === "string" ? claims.email.trim().toLowerCase() : "";
  if (!email || claims.email_verified !== true) return { ok: false, reason: "email_unverified" };
  const domain = email.split("@")[1] ?? "";
  if (!config.allowedEmailDomains.includes(domain)) return { ok: false, reason: "domain_not_allowed" };
  return {
    ok: true,
    identity: {
      uid: claims.sub,
      email,
      name: typeof claims.name === "string" && claims.name.trim() ? claims.name.trim() : null,
      picture: typeof claims.picture === "string" ? claims.picture : null,
    },
  };
}

type FirebaseEndpointContext = {
  body?: { idToken?: unknown };
  setHeader: (name: string, value: string) => void;
  json: (body: unknown, init?: { status?: number }) => unknown;
  context: {
    internalAdapter: {
      findUserByEmail: (email: string) => Promise<{ user: User } | null>;
      createUser: (user: { email: string; name: string; emailVerified: boolean; image?: string | null }) => Promise<User>;
      createSession: (userId: string) => Promise<Session | null>;
    };
  };
};

// One opaque message for every refusal: never reveal which domains or accounts are allowed.
const REFUSAL = "This account cannot sign in here.";

export function firebaseLoginPlugin(config: FirebaseLoginConfig) {
  return {
    id: "dotto-firebase-login",
    endpoints: {
      firebaseLoginConfig: createAuthEndpoint("/firebase/config", { method: "GET" }, async (endpointContext) => {
        const ctx = endpointContext as unknown as FirebaseEndpointContext;
        ctx.setHeader("Cache-Control", "no-store");
        return ctx.json({
          enabled: true,
          apiKey: config.apiKey,
          authDomain: config.authDomain,
          projectId: config.projectId,
          providers: [...(config.enableGoogle ? ["google"] : []), ...(config.enableEmailLink ? ["emailLink"] : [])],
        });
      }),
      firebaseSignIn: createAuthEndpoint("/firebase/sign-in", { method: "POST" }, async (endpointContext) => {
        const ctx = endpointContext as unknown as FirebaseEndpointContext;
        ctx.setHeader("Cache-Control", "no-store");
        const idToken = typeof ctx.body?.idToken === "string" ? ctx.body.idToken : "";
        if (!idToken || idToken.length > 8192) return ctx.json({ error: REFUSAL }, { status: 401 });
        let result: FirebaseVerifyResult;
        try {
          result = await verifyFirebaseIdToken(idToken, config);
        } catch (err) {
          logger.error({ err }, "firebase login: verification unavailable");
          return ctx.json({ error: "Sign-in is temporarily unavailable." }, { status: 503 });
        }
        if (!result.ok) {
          logger.warn({ reason: result.reason }, "firebase login refused");
          return ctx.json({ error: REFUSAL }, { status: 401 });
        }
        const { identity } = result;
        const existing = await ctx.context.internalAdapter.findUserByEmail(identity.email);
        // The domain gate replaces open sign-up: a verified address on an allowed domain gets an
        // account; company access still requires an invite or join approval inside Paperclip.
        const user =
          existing?.user ??
          (await ctx.context.internalAdapter.createUser({
            email: identity.email,
            name: identity.name ?? identity.email.split("@")[0],
            emailVerified: true,
            image: identity.picture,
          }));
        const session = await ctx.context.internalAdapter.createSession(user.id);
        if (!session) return ctx.json({ error: "Sign-in is temporarily unavailable." }, { status: 503 });
        await setSessionCookie(ctx as never, { session, user });
        logger.info({ userId: user.id, created: !existing }, "firebase login");
        return ctx.json({ ok: true });
      }),
    },
  };
}
