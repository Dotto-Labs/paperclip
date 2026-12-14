// Dotto fork: sign in through Firebase Authentication (Google or an e-mailed sign-in link) using
// Firebase's REST API, so the UI needs no Firebase SDK. The resulting ID token is exchanged for a
// Paperclip session at /api/auth/firebase/sign-in, where the server verifies it and applies the
// allowed e-mail domains.
import { useEffect, useRef, useState } from "react";
import { Button } from "@/components/ui/button";

export interface FirebaseLoginPublicConfig {
  enabled: boolean;
  apiKey: string;
  authDomain: string;
  projectId: string;
  providers: Array<"google" | "emailLink">;
}

const IDT = "https://identitytoolkit.googleapis.com/v1";
const EMAIL_KEY = "paperclip.firebase.email";
const SESSION_KEY = "paperclip.firebase.googleSession";
const REFUSAL = "This account cannot sign in here.";

export async function fetchFirebaseLoginConfig(): Promise<FirebaseLoginPublicConfig | null> {
  const res = await fetch("/api/auth/firebase/config", { credentials: "include" });
  if (!res.ok) return null;
  const body = (await res.json()) as FirebaseLoginPublicConfig;
  return body?.enabled ? body : null;
}

async function idt<T>(apiKey: string, method: string, body: unknown): Promise<T> {
  const res = await fetch(`${IDT}/accounts:${method}?key=${encodeURIComponent(apiKey)}`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify(body),
  });
  const json = (await res.json()) as T & { error?: { message?: string } };
  if (!res.ok) throw new Error(json.error?.message ?? `Firebase ${method} failed`);
  return json;
}

async function exchange(idToken: string) {
  const res = await fetch("/api/auth/firebase/sign-in", {
    method: "POST",
    credentials: "include",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ idToken }),
  });
  if (!res.ok) {
    const body = (await res.json().catch(() => ({}))) as { error?: string };
    throw new Error(body.error ?? REFUSAL);
  }
}

function returnUrl(kind: "google" | "emaillink", next: string) {
  const url = new URL("/auth", window.location.origin);
  url.searchParams.set("fb", kind);
  if (next && next !== "/") url.searchParams.set("next", next);
  return url.toString();
}

function cleanUrl() {
  const url = new URL(window.location.href);
  for (const k of ["fb", "oobCode", "mode", "apiKey", "lang", "code", "state", "scope", "authuser", "prompt", "hd"]) url.searchParams.delete(k);
  window.history.replaceState(null, "", url.pathname + url.search);
}

export function FirebaseSignIn(props: { config: FirebaseLoginPublicConfig; nextPath: string; onSignedIn: () => Promise<void> }) {
  const { config, nextPath, onSignedIn } = props;
  const [email, setEmail] = useState("");
  const [busy, setBusy] = useState(false);
  const [sent, setSent] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const handled = useRef(false);

  // Complete a redirect back from Google or from the e-mailed link.
  useEffect(() => {
    if (handled.current) return;
    const params = new URLSearchParams(window.location.search);
    const kind = params.get("fb");
    if (!kind) return;
    handled.current = true;
    setBusy(true);
    (async () => {
      try {
        let idToken: string;
        if (kind === "emaillink") {
          const oobCode = params.get("oobCode");
          let stored = window.localStorage.getItem(EMAIL_KEY) ?? "";
          if (!stored) stored = window.prompt("Confirm your e-mail address to finish signing in") ?? "";
          if (!oobCode || !stored) throw new Error("This sign-in link is incomplete. Request a new one.");
          ({ idToken } = await idt<{ idToken: string }>(config.apiKey, "signInWithEmailLink", { email: stored, oobCode }));
          window.localStorage.removeItem(EMAIL_KEY);
        } else {
          const sessionId = window.sessionStorage.getItem(SESSION_KEY) ?? undefined;
          ({ idToken } = await idt<{ idToken: string }>(config.apiKey, "signInWithIdp", {
            requestUri: window.location.href,
            sessionId,
            returnSecureToken: true,
            returnIdpCredential: true,
          }));
          window.sessionStorage.removeItem(SESSION_KEY);
        }
        await exchange(idToken);
        cleanUrl();
        await onSignedIn();
      } catch (err) {
        cleanUrl();
        setError(err instanceof Error && err.message === REFUSAL ? REFUSAL : err instanceof Error ? err.message : REFUSAL);
        setBusy(false);
      }
    })();
  }, [config.apiKey, onSignedIn]);

  async function google() {
    setBusy(true);
    setError(null);
    try {
      const { authUri, sessionId } = await idt<{ authUri: string; sessionId: string }>(config.apiKey, "createAuthUri", {
        providerId: "google.com",
        continueUri: returnUrl("google", nextPath),
        customParameter: { prompt: "select_account" },
      });
      window.sessionStorage.setItem(SESSION_KEY, sessionId);
      window.location.assign(authUri);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not start Google sign-in.");
      setBusy(false);
    }
  }

  async function sendLink(event: React.FormEvent) {
    event.preventDefault();
    const value = email.trim();
    if (!value) return;
    setBusy(true);
    setError(null);
    try {
      await idt(config.apiKey, "sendOobCode", {
        requestType: "EMAIL_SIGNIN",
        email: value,
        continueUrl: returnUrl("emaillink", nextPath),
        canHandleCodeInApp: true,
      });
      window.localStorage.setItem(EMAIL_KEY, value);
      setSent(true);
    } catch {
      setError("Could not send a sign-in link. Check the address and try again.");
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="mt-6 space-y-4">
      {config.providers.includes("google") && (
        <Button type="button" className="w-full" disabled={busy} onClick={() => void google()}>
          Continue with Google
        </Button>
      )}
      {config.providers.includes("google") && config.providers.includes("emailLink") && (
        <div className="flex items-center gap-3 text-xs text-muted-foreground">
          <span className="h-px flex-1 bg-border" />
          or
          <span className="h-px flex-1 bg-border" />
        </div>
      )}
      {config.providers.includes("emailLink") &&
        (sent ? (
          <p className="text-sm text-muted-foreground" role="status">
            Check your inbox: we sent a sign-in link to <span className="text-foreground">{email.trim()}</span>. Open it on this device.
          </p>
        ) : (
          <form className="space-y-3" onSubmit={(e) => void sendLink(e)}>
            <label htmlFor="fb-email" className="text-xs text-muted-foreground mb-1 block">
              Work e-mail
            </label>
            <input
              id="fb-email"
              type="email"
              autoComplete="email"
              required
              className="w-full rounded-md border border-border bg-transparent px-3 py-2 text-sm outline-none focus:ring-1 focus:ring-ring"
              value={email}
              onChange={(e) => setEmail(e.target.value)}
            />
            <Button type="submit" variant="outline" className="w-full" disabled={busy}>
              E-mail me a sign-in link
            </Button>
          </form>
        ))}
      {busy && !sent && <p className="text-xs text-muted-foreground">Working…</p>}
      {error && (
        <p role="alert" className="text-xs text-destructive">
          {error}
        </p>
      )}
    </div>
  );
}
