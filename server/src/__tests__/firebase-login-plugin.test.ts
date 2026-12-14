import { generateKeyPairSync, sign } from "node:crypto";
import { describe, expect, it } from "vitest";
import { readFirebaseLoginConfig, verifyFirebaseIdToken } from "../auth/firebase-login-plugin.js";

const { privateKey, publicKey } = generateKeyPairSync("rsa", { modulusLength: 2048 });
const KID = "test-kid";
const jwk = { ...publicKey.export({ format: "jwk" }), kid: KID, alg: "RS256", use: "sig" };
const fakeFetch = (async () =>
  new Response(JSON.stringify({ keys: [jwk] }), { headers: { "cache-control": "max-age=60" } })) as unknown as typeof fetch;

const PROJECT = "orchestrator-test";
const NOW = 1_800_000_000;
const config = { projectId: PROJECT, allowedEmailDomains: ["dotto.be"] };

function token(claims: Record<string, unknown>, header: Record<string, unknown> = { alg: "RS256", kid: KID, typ: "JWT" }, key = privateKey) {
  const enc = (o: unknown) => Buffer.from(JSON.stringify(o)).toString("base64url");
  const body = `${enc(header)}.${enc(claims)}`;
  return `${body}.${sign("RSA-SHA256", Buffer.from(body), key).toString("base64url")}`;
}
const good = {
  iss: `https://securetoken.google.com/${PROJECT}`,
  aud: PROJECT,
  sub: "uid-1",
  iat: NOW - 10,
  exp: NOW + 3000,
  auth_time: NOW - 10,
  email: "Murat@Dotto.be",
  email_verified: true,
  name: "Murat",
};
const run = (t: string) => verifyFirebaseIdToken(t, config, { fetch: fakeFetch, now: () => NOW * 1000 });

describe("verifyFirebaseIdToken", () => {
  it("accepts a valid token on an allowed domain and normalises the e-mail", async () => {
    expect(await run(token(good))).toEqual({ ok: true, identity: { uid: "uid-1", email: "murat@dotto.be", name: "Murat", picture: null } });
  });
  it.each([
    ["other domain", { email: "someone@gmail.com" }, "domain_not_allowed"],
    ["look-alike domain", { email: "x@evil-dotto.be" }, "domain_not_allowed"],
    ["unverified e-mail", { email_verified: false }, "email_unverified"],
    ["wrong audience", { aud: "other-project" }, "bad_audience"],
    ["wrong issuer", { iss: "https://securetoken.google.com/other" }, "bad_issuer"],
    ["expired", { exp: NOW - 3600 }, "expired"],
    ["issued in the future", { iat: NOW + 3600 }, "issued_in_future"],
    ["no subject", { sub: "" }, "no_subject"],
  ])("rejects %s", async (_label, patch, reason) => {
    expect(await run(token({ ...good, ...patch }))).toEqual({ ok: false, reason });
  });
  it("rejects a token signed by another key", async () => {
    const other = generateKeyPairSync("rsa", { modulusLength: 2048 }).privateKey;
    expect(await run(token(good, undefined, other))).toEqual({ ok: false, reason: "bad_signature" });
  });
  it("rejects alg none / unknown kid / garbage", async () => {
    expect(await run(token(good, { alg: "none", kid: KID }))).toEqual({ ok: false, reason: "bad_header" });
    expect(await run(token(good, { alg: "RS256", kid: "nope" }))).toEqual({ ok: false, reason: "unknown_key" });
    expect(await run("not-a-jwt")).toEqual({ ok: false, reason: "malformed" });
  });
});

describe("readFirebaseLoginConfig", () => {
  it("is off unless a project is configured", () => expect(readFirebaseLoginConfig({})).toBeNull());
  it("parses domains and defaults", () =>
    expect(readFirebaseLoginConfig({ PAPERCLIP_FIREBASE_PROJECT_ID: "p", PAPERCLIP_AUTH_ALLOWED_EMAIL_DOMAINS: " @Dotto.be, cronos.be " })).toMatchObject({
      projectId: "p",
      authDomain: "p.firebaseapp.com",
      allowedEmailDomains: ["dotto.be", "cronos.be"],
      enableGoogle: true,
      enableEmailLink: true,
    }));
});
