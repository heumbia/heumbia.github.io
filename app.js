// Déchiffrement du CV dans le navigateur (Web Crypto API)
"use strict";

const b64 = (s) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));
let essais = 0;

async function dechiffrer(code) {
  const { iter, sel, iv, data } = CV_CHIFFRE;
  const base = await crypto.subtle.importKey("raw", new TextEncoder().encode(code), "PBKDF2", false, ["deriveKey"]);
  const cle = await crypto.subtle.deriveKey(
    { name: "PBKDF2", hash: "SHA-256", salt: b64(sel), iterations: iter },
    base, { name: "AES-GCM", length: 256 }, false, ["decrypt"]
  );
  const clair = await crypto.subtle.decrypt({ name: "AES-GCM", iv: b64(iv) }, cle, b64(data));
  return new TextDecoder().decode(clair);
}

document.getElementById("form-acces").addEventListener("submit", async (e) => {
  e.preventDefault();
  const statut = document.getElementById("statut");
  const bouton = e.target.querySelector("button");
  const champ = document.getElementById("code");

  bouton.disabled = true;
  statut.textContent = "[*] Dérivation de la clé…";
  try {
    const html = await dechiffrer(champ.value);
    statut.textContent = "[+] Accès autorisé.";
    document.getElementById("accueil").hidden = true;
    const cv = document.getElementById("cv");
    cv.innerHTML = html;   // contenu authentifié par AES-GCM : seul l'auteur peut le produire
    cv.hidden = false;
    window.scrollTo(0, 0);
  } catch {
    essais++;
    statut.textContent = `[-] Code invalide (tentative ${essais}).`;
    // Délai croissant pour ralentir les essais manuels
    await new Promise((r) => setTimeout(r, Math.min(500 * 2 ** essais, 8000)));
  } finally {
    champ.value = "";
    bouton.disabled = false;
  }
});
