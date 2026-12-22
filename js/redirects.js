// Enlaces que pasan por otra web antes de llegar: google.com/url?q=..., el aviso de salida de
// Facebook o los que reescribe el filtro de correo de la empresa. El dominio que se ve no es el
// de destino, así que hay que sacar el de verdad, que va dentro de la propia dirección.

const param = (...names) => (url) => names.map((n) => url.searchParams.get(n)).find(Boolean);

function fromBing(url) {
  // u=a1 + el destino en base64 de URL
  const value = url.searchParams.get("u") ?? "";
  if (!value.startsWith("a1")) return null;
  try {
    return atob(value.slice(2).replace(/-/g, "+").replace(/_/g, "/"));
  } catch {
    return null;
  }
}

// [host, principio de la ruta, cómo sacar el destino, por dónde pasa]
const OPEN = [
  [/^(www\.)?google\.[a-z]{2,3}(\.[a-z]{2})?$/, "/url", param("q", "url"), "Google"],
  [/^(www\.)?google\.[a-z]{2,3}(\.[a-z]{2})?$/, "/amp/s/", (u) => `https://${u.pathname.slice(7)}${u.search}`, "Google"],
  [/^(www\.)?youtube\.com$/, "/redirect", param("q"), "YouTube"],
  [/^lm?\.facebook\.com$/, "/l.php", param("u"), "Facebook"],
  [/^l\.instagram\.com$/, "/", param("u"), "Instagram"],
  [/^(www\.)?linkedin\.com$/, "/redir/redirect", param("url"), "LinkedIn"],
  [/^(www\.)?linkedin\.com$/, "/safety/go", param("url"), "LinkedIn"],
  [/^(www\.)?bing\.com$/, "/ck/a", fromBing, "Bing"],
  [/^duckduckgo\.com$/, "/l/", param("uddg"), "DuckDuckGo"],
];
// Los pone el filtro de correo de quien recibe: no son una señal de nada, solo hay que quitarlos.
const FILTERS = [
  [/\.safelinks\.protection\.outlook\.com$/, "/", param("url"), "Microsoft Defender"],
  [/^urldefense\.(com|us)$/, "/v3/__", (u) => u.href.match(/\/v3\/__(.+?)__;/)?.[1], "Proofpoint"],
  [/^urldefense\.proofpoint\.com$/, "/v2/url", (u) => {
    try {
      return decodeURIComponent((u.searchParams.get("u") ?? "").replace(/-/g, "%").replace(/_/g, "/"));
    } catch {
      return null;
    }
  }, "Proofpoint"],
];

/** El destino de verdad de un enlace que pasa por otra web: { href, by, filter }, o null si va directo. */
export function redirectTarget(url) {
  const host = url.hostname.toLowerCase();
  for (const [table, filter] of [[OPEN, false], [FILTERS, true]]) {
    for (const [pattern, path, target, by] of table) {
      if (!pattern.test(host) || !url.pathname.startsWith(path)) continue;
      const href = target(url);
      if (href && /^https?:\/\/[^/]/i.test(href)) return { href, by, filter };
    }
  }
  return null;
}
