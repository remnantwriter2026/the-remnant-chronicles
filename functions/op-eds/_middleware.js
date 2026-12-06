const COOKIE_NAME = "trc_subscriber";
const COOKIE_TTL_SECONDS = 30 * 24 * 60 * 60;
function getCookie(request, name) {
const cookieHeader = request.headers.get("Cookie");
if (!cookieHeader) return null;
for (const part of cookieHeader.split(";")) {
const separator = part.indexOf("=");
if (separator === -1) continue;
const key = part.slice(0, separator).trim();
if (key === name) {
  return part.slice(separator + 1).trim();
}

}
return null;
}
function decodeBase64Url(value) {
const base64 = value.replace(/-/g, "+").replace(/_/g, "/");
const padded = base64 + "=".repeat((4 - (base64.length % 4)) % 4);
return Uint8Array.from(atob(padded), (character) => character.charCodeAt(0));
}
async function verifyToken(token, secret) {
if (!token || !secret) return null;
const parts = token.split(".");
if (parts.length !== 2) return null;
const [encodedPayload, encodedSignature] = parts;
try {
const key = await crypto.subtle.importKey(
"raw",
new TextEncoder().encode(secret),
{ name: "HMAC", hash: "SHA-256" },
false,
["verify"],
);
const isValid = await crypto.subtle.verify(
  "HMAC",
  key,
  decodeBase64Url(encodedSignature),
  new TextEncoder().encode(encodedPayload),
);

if (!isValid) return null;

const payload = JSON.parse(
  new TextDecoder().decode(decodeBase64Url(encodedPayload)),
);

if (
  typeof payload.email !== "string" ||
  typeof payload.exp !== "number" ||
  payload.exp <= Math.floor(Date.now() / 1000)
) {
  return null;
}

return payload.email.trim().toLowerCase();

} catch {
return null;
}
}
export async function onRequest(context) {
const { request, env } = context;
if (!env.SUBSCRIBERS_KV || !env.COOKIE_SIGNING_SECRET) {
return new Response("Access service is temporarily unavailable.", {
status: 503,
headers: { "Content-Type": "text/plain; charset=utf-8" },
});
}
const token = getCookie(request, COOKIE_NAME);
const email = await verifyToken(token, env.COOKIE_SIGNING_SECRET);
if (email) {
const subscriber = await env.SUBSCRIBERS_KV.get(email);
if (subscriber) return context.next();
}
const url = new URL(request.url);
const destination = new URL("/subscribe.html", url.origin);
return Response.redirect(destination.toString(), 302);
}
