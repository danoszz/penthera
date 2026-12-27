import { registrableDomain } from "../../src/utils/url.js";

// Hosts where each subdomain is someone else's app. Our registrableDomain() has no
// public-suffix list, so without this every app on one of them would share a limit.
const SHARED_HOSTING = /(?:^|\.)([^.]+\.(?:vercel\.app|netlify\.app|github\.io|pages\.dev|workers\.dev|web\.app|firebaseapp\.com|herokuapp\.com|onrender\.com|fly\.dev|railway\.app|replit\.app|repl\.co|glitch\.me|surge\.sh|azurewebsites\.net|cloudfront\.net|amplifyapp\.com|ngrok\.app|ngrok-free\.app|lovable\.app|bolt\.new|webflow\.io|framer\.website|wixsite\.com|myshopify\.com))$/i;

/** The site a per-site limit counts: the registrable domain, or the app on a shared host. */
export function siteKey(hostname) {
  const host = String(hostname).toLowerCase().replace(/\.$/, "");
  return SHARED_HOSTING.exec(host)?.[1] ?? registrableDomain(host);
}
