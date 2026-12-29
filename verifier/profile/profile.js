/**
 * ProofCam Opt-In Public Creator Profile controller (`verifier/profile/profile.js`).
 * - Strict CSP compatible (zero inline scripts, zero innerHTML)
 * - Fetches ONLY minimal public discovery fields from `/api/creators/public/<handle>`
 * - Visually distinguishes `domain_verified` links vs `creator_supplied` links
 * - Links `Verify a photo ↑` directly to `/?expected=@<handle>` for creator-aware impersonation checks
 */

import { encodeQrMatrix } from "/creator/qr_local.js";

const profileLoading = document.getElementById("profileLoading");
const profileCardSection = document.getElementById("profileCardSection");
const profileNotFoundSection = document.getElementById("profileNotFoundSection");
const profileAvatar = document.getElementById("profileAvatar");
const profileBadge = document.getElementById("profileBadge");
const profileHandle = document.getElementById("profileHandle");
const profileDisplayName = document.getElementById("profileDisplayName");
const profileVerifiedAccountsWrap = document.getElementById("profileVerifiedAccountsWrap");
const profileVerifiedAccounts = document.getElementById("profileVerifiedAccounts");
const profileLinksList = document.getElementById("profileLinksList");
const verifyCreatorPhotoBtn = document.getElementById("verifyCreatorPhotoBtn");
const copyProfileLinkBtn = document.getElementById("copyProfileLinkBtn");
const toggleProfileQrBtn = document.getElementById("toggleProfileQrBtn");
const profileQrPanel = document.getElementById("profileQrPanel");
const profileQrCanvas = document.getElementById("profileQrCanvas");
const profileQrCaption = document.getElementById("profileQrCaption");
const robotsMeta = document.getElementById("robotsMeta");

function drawProfileQr(url) {
  if (!profileQrCanvas) return;
  const qr = encodeQrMatrix(url);
  const total = qr.size + qr.quietZone * 2;
  const modPx = Math.max(4, Math.floor(220 / total));
  const dim = modPx * total;
  profileQrCanvas.width = dim;
  profileQrCanvas.height = dim;
  const ctx = profileQrCanvas.getContext("2d");
  if (!ctx) return;
  ctx.fillStyle = "#FFFAEF";
  ctx.fillRect(0, 0, dim, dim);
  ctx.fillStyle = "#201C32";
  for (let r = 0; r < qr.size; r++) {
    for (let c = 0; c < qr.size; c++) {
      if (qr.modules[r][c]) {
        ctx.fillRect((c + qr.quietZone) * modPx, (r + qr.quietZone) * modPx, modPx, modPx);
      }
    }
  }
}

function initialsFor(displayName, handle) {
  const src = (displayName || handle || "PC").replace(/^@+/, "").trim();
  const parts = src.split(/\s+/).filter(Boolean);
  if (parts.length >= 2) return (parts[0][0] + parts[1][0]).toUpperCase();
  return src.slice(0, 2).toUpperCase() || "PC";
}

function showNotFound() {
  profileLoading?.classList.add("hidden");
  profileCardSection?.classList.add("hidden");
  profileNotFoundSection?.classList.remove("hidden");
  document.title = "Profile not found — proofcam";
}

async function init() {
  const m = location.pathname.match(/^\/@([A-Za-z0-9._-]{2,32})\/?$/);
  if (!m) {
    showNotFound();
    return;
  }
  const bareHandle = m[1];
  try {
    const resp = await fetch(`/api/creators/public/${encodeURIComponent(bareHandle)}`, {
      method: "GET",
      credentials: "omit",
      headers: { Accept: "application/json" },
    });
    if (!resp.ok) {
      showNotFound();
      return;
    }
    const data = await resp.json();
    if (!data || typeof data.handle !== "string") {
      showNotFound();
      return;
    }

    if (robotsMeta) {
      // Beta privacy policy: keep public profiles strictly non-indexable, matching HTTP X-Robots-Tag.
      robotsMeta.setAttribute("content", "noindex, nofollow");
    }

    const canonicalHandle = data.handle.startsWith("@") ? data.handle : `@${data.handle}`;
    document.title = `${canonicalHandle} Proofile — proofcam`;
    if (profileAvatar) profileAvatar.textContent = initialsFor(data.display_name, canonicalHandle);
    if (profileHandle) profileHandle.textContent = canonicalHandle;
    if (profileDisplayName) profileDisplayName.textContent = data.display_name || canonicalHandle;

    const method = String(data.verification?.method || "");
    const verifiedDomain = typeof data.verification?.verified_domain === "string" ? data.verification.verified_domain.trim() : "";
    const hasDomainVerified = data.verification?.domain_control_verified === true;
    const rawSocialAccts = Array.isArray(data.verification?.social_accounts) ? data.verification.social_accounts : [];
    const confirmedSocials = rawSocialAccts.filter(
      (a) => a && a.status === "confirmed" && typeof a.username === "string" && a.username.trim() && typeof a.provider === "string"
    );
    const recheckSocials = rawSocialAccts.filter(
      (a) => a && a.status === "recheck_due" && typeof a.username === "string" && a.username.trim() && typeof a.provider === "string"
    );

    if (profileBadge) {
      const totalConfirmed = confirmedSocials.length + (hasDomainVerified ? 1 : 0);
      if (totalConfirmed >= 2) {
        profileBadge.textContent = `✓ PROOFILE · ${totalConfirmed} ACCOUNTS CONFIRMED`;
      } else if (confirmedSocials.length === 1) {
        const acct = confirmedSocials[0];
        const provTitle = acct.provider === "x" ? "𝕏 CONFIRMED" : `${String(acct.provider).toUpperCase()} CONFIRMED`;
        profileBadge.textContent = `✓ PROOFILE · ${provTitle}`;
      } else if (hasDomainVerified && verifiedDomain) {
        profileBadge.textContent = `✓ DOMAIN VERIFIED · ${verifiedDomain}`;
      } else if (hasDomainVerified) {
        profileBadge.textContent = "✓ DOMAIN VERIFIED";
      } else if (method.startsWith("manual")) {
        profileBadge.textContent = "✓ PROOFILE REVIEWED";
      } else {
        profileBadge.textContent = "PROOFCAM PROOFILE";
      }
    }

    if (profileVerifiedAccountsWrap && profileVerifiedAccounts) {
      const badgeFrag = document.createDocumentFragment();
      let badgeCount = 0;

      for (const acct of confirmedSocials) {
        const prov = String(acct.provider || "").toLowerCase();
        const cleanUser = String(acct.username || "").replace(/^@+/, "").trim();
        // Round 93 P2: Construct confirmed identity badge destinations strictly from validated
        // (provider, username) rather than trusting arbitrary supplied URLs; neutral style for unknown providers!
        let safeUrl = "";
        let badgeCls = "is-recheck";
        let iconLabel = prov.toUpperCase();
        if (prov === "x" && /^[A-Za-z0-9_]{1,15}$/.test(cleanUser)) {
          safeUrl = `https://x.com/${encodeURIComponent(cleanUser)}`;
          badgeCls = "is-x";
          iconLabel = "𝕏";
        } else if (prov === "bluesky" && /^[A-Za-z0-9.-]{3,253}$/.test(cleanUser)) {
          safeUrl = `https://bsky.app/profile/${encodeURIComponent(cleanUser)}`;
          badgeCls = "is-bluesky";
          iconLabel = "Bluesky";
        }
        const el = safeUrl ? document.createElement("a") : document.createElement("span");
        if (safeUrl) {
          el.href = safeUrl;
          el.target = "_blank";
          el.rel = "noopener noreferrer";
        }
        el.className = `verified-social-badge ${badgeCls}`;
        const checkedStr = typeof acct.verified_at === "string" && acct.verified_at.length >= 10
          ? `Confirmed ${acct.verified_at.slice(0, 10)}`
          : "Confirmed";
        el.title = `${iconLabel} @${cleanUser} · ${checkedStr}`;

        const mainTxt = document.createElement("span");
        mainTxt.className = "verified-social-main";
        mainTxt.textContent = `✓ ${iconLabel} · @${cleanUser}${safeUrl ? " ↗" : ""}`;
        el.append(mainTxt);

        if (typeof acct.verified_at === "string" && acct.verified_at.length >= 10) {
          const dateChip = document.createElement("span");
          dateChip.className = "verified-social-date";
          dateChip.textContent = acct.verified_at.slice(0, 10);
          el.append(dateChip);
        }
        badgeFrag.append(el);
        badgeCount += 1;
      }

      const validDomainRe = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/i;
      if (hasDomainVerified && verifiedDomain && validDomainRe.test(verifiedDomain)) {
        const domLink = document.createElement("a");
        domLink.className = "verified-social-badge is-domain";
        domLink.href = `https://${verifiedDomain}`;
        domLink.target = "_blank";
        domLink.rel = "noopener noreferrer";
        const mainTxt = document.createElement("span");
        mainTxt.className = "verified-social-main";
        mainTxt.textContent = `✓ Website · ${verifiedDomain} ↗`;
        domLink.append(mainTxt);
        badgeFrag.append(domLink);
        badgeCount += 1;
      }

      for (const acct of recheckSocials) {
        const prov = String(acct.provider || "").toLowerCase();
        const cleanUser = String(acct.username || "").replace(/^@+/, "").trim();
        const span = document.createElement("span");
        span.className = "verified-social-badge is-recheck";
        const iconLabel = prov === "x" ? "𝕏" : (prov === "bluesky" ? "Bluesky" : prov.toUpperCase());
        span.textContent = `↻ ${iconLabel} · @${cleanUser} (recheck due)`;
        badgeFrag.append(span);
        badgeCount += 1;
      }

      profileVerifiedAccounts.replaceChildren(badgeFrag);
      profileVerifiedAccountsWrap.classList.toggle("hidden", badgeCount === 0);
    }

    if (verifyCreatorPhotoBtn) {
      verifyCreatorPhotoBtn.href = `/?expected=${encodeURIComponent(canonicalHandle)}`;
    }
    const canonicalUrl = `https://proofcam.me/@${canonicalHandle.replace(/^@+/, "")}`;
    if (copyProfileLinkBtn) {
      copyProfileLinkBtn.addEventListener("click", async () => {
        try {
          if (typeof navigator.share === "function") {
            await navigator.share({ title: `${canonicalHandle} Proofile — ProofCam`, url: canonicalUrl });
            copyProfileLinkBtn.textContent = "✓ Shared Proofile";
            return;
          }
        } catch (err) {
          if (err?.name === "AbortError") return;
        }
        try {
          await navigator.clipboard.writeText(canonicalUrl);
          copyProfileLinkBtn.textContent = "✓ Copied Proofile link";
        } catch {
          copyProfileLinkBtn.textContent = "Clipboard unavailable";
        }
      });
    }
    const openTgBtn = document.getElementById("openTelegramProofileBtn");
    if (openTgBtn) {
      const bare = canonicalHandle.replace(/^@/, "");
      const startParam = bare.includes(".")
        ? `pb64_${btoa(bare).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "")}`
        : `p_${bare}`;
      openTgBtn.href = `https://t.me/proofcamverifybot/verify?startapp=${encodeURIComponent(startParam)}`;
    }
    if (toggleProfileQrBtn && profileQrPanel) {
      let qrDrawn = false;
      toggleProfileQrBtn.addEventListener("click", () => {
        const opening = profileQrPanel.classList.contains("hidden");
        if (opening && !qrDrawn) {
          drawProfileQr(canonicalUrl);
          if (profileQrCaption) profileQrCaption.textContent = canonicalUrl.replace(/^https:\/\//, "");
          qrDrawn = true;
        }
        profileQrPanel.classList.toggle("hidden", !opening);
        toggleProfileQrBtn.setAttribute("aria-expanded", opening ? "true" : "false");
        toggleProfileQrBtn.textContent = opening ? "Hide QR" : "QR code";
      });
    }

    if (profileLinksList) {
      const frag = document.createDocumentFragment();
      const links = Array.isArray(data.links) ? data.links : [];
      if (links.length === 0) {
        const empty = document.createElement("div");
        empty.className = "creator-hint";
        empty.textContent = "No external links published.";
        frag.append(empty);
      } else {
        for (const item of links) {
          if (!item || typeof item.url !== "string") continue;
          let parsedLink;
          try {
            parsedLink = new URL(item.url);
          } catch {
            continue;
          }
          if (parsedLink.protocol !== "https:" || parsedLink.username || parsedLink.password) continue;
          const row = document.createElement("div");
          row.className = "profile-link-row";

          const a = document.createElement("a");
          a.className = "profile-link-anchor";
          a.href = parsedLink.href;
          a.target = "_blank";
          a.rel = "noopener noreferrer";
          a.textContent = `${item.url.replace(/^https:\/\//, "")} ↗`;

          const tag = document.createElement("span");
          const isDom = item.assurance === "domain_verified";
          const isAcct = item.assurance === "account_verified";
          tag.className = (isDom || isAcct) ? "assurance-pill verified" : "assurance-pill supplied";
          if (isDom) {
            tag.textContent = "✓ Domain verified";
          } else if (isAcct) {
            const prov = String(item.provider || "").toLowerCase();
            let parsedHost = "";
            try { parsedHost = new URL(item.url).hostname.toLowerCase(); } catch {}
            if (prov === "x" || parsedHost === "x.com" || parsedHost === "www.x.com" || parsedHost === "twitter.com" || parsedHost === "www.twitter.com") {
              tag.textContent = "✓ X account confirmed";
            } else if (prov === "bluesky" || parsedHost === "bsky.app" || parsedHost === "www.bsky.app") {
              tag.textContent = "✓ Bluesky account confirmed";
            } else {
              tag.textContent = "✓ Account confirmed";
            }
          } else {
            tag.textContent = "Self-listed link";
          }

          row.append(a, tag);
          frag.append(row);
        }
      }
      profileLinksList.replaceChildren(frag);
    }

    profileLoading?.classList.add("hidden");
    profileNotFoundSection?.classList.add("hidden");
    profileCardSection?.classList.remove("hidden");
  } catch {
    showNotFound();
  }
}

init();
