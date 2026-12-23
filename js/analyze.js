// Las comprobaciones. Cada una añade hallazgos con una gravedad; con eso se calcula una
// puntuación y un veredicto. Ninguna es definitiva por sí sola: es la suma lo que cuenta.

import {
  brandLabel,
  brandsMentioned,
  BRANDS,
  defang,
  isBrandDomain,
  isIpAddress,
  lookalikeReason,
  registrableDomain,
  toUnicode,
} from "./domains.js";
import { contentsOf, htmlPieces, htmlToText, linksFromHtml, linksFromText, replaceClosed } from "./links.js";
import { parseAddress, parseAddressList } from "./mail.js";
import { redirectTarget } from "./redirects.js";

export const WEIGHT = { alta: 30, media: 12, baja: 4, info: 0, ok: 0 };

export const FREE_MAIL = new Set([
  "gmail.com", "googlemail.com", "hotmail.com", "hotmail.es", "outlook.com", "outlook.es", "live.com",
  "yahoo.com", "yahoo.es", "icloud.com", "me.com", "proton.me", "protonmail.com", "gmx.com", "gmx.es",
  "aol.com", "mail.ru", "yandex.ru", "zoho.com",
]);
const SHORTENERS = new Set([
  "bit.ly", "tinyurl.com", "t.co", "is.gd", "cutt.ly", "rebrand.ly", "ow.ly", "buff.ly", "shorturl.at",
  "rb.gy", "tiny.cc", "s.id", "t.ly", "goo.su", "shorturl.com", "bl.ink", "short.io", "acortar.link", "n9.cl",
  "tr.ee", "qrco.de", "l.ead.me", "urlz.fr", "u.to", "v.gd", "clck.ru", "dub.sh",
]);
// Donde cualquiera publica una página gratis en un minuto y con candado. Una empresa usa su dominio.
const FREE_HOSTING = new Set([
  "pages.dev", "workers.dev", "r2.dev", "trycloudflare.com", "web.app", "firebaseapp.com", "netlify.app",
  "vercel.app", "onrender.com", "herokuapp.com", "glitch.me", "webflow.io", "framer.app", "framer.website",
  "weebly.com", "weeblysite.com", "wixsite.com", "wixstudio.com", "square.site", "mystrikingly.com",
  "godaddysites.com", "blogspot.com", "000webhostapp.com", "ngrok.io", "ngrok.app", "ngrok-free.app", "duckdns.org",
  "azurewebsites.net", "windows.net", "dweb.link", "ipfs.io",
]);
// Páginas de verdad donde se mete un código para dar acceso a otro aparato: Microsoft, Google y GitHub.
const DEVICE_LOGIN =
  /^https:\/\/(?:(?:www\.)?microsoft\.com\/(?:devicelogin|link)|aka\.ms\/devicelogin|login\.microsoft(?:online)?\.com\/(?:[\w.-]+\/)*(?:oauth2\/)?(?:v2\.0\/)?device|(?:www\.)?google\.com\/device|github\.com\/login\/device)/i;
// Extensiones que se ejecutan al abrirlas, o que sirven para colar algo que sí se ejecuta.
const DANGEROUS = {
  ejecutable: ["exe", "scr", "com", "pif", "bat", "cmd", "msi", "cpl", "jar", "reg", "hta", "lnk", "xll"],
  script: ["js", "jse", "vbs", "vbe", "wsf", "wsh", "ps1"],
  "página web": ["html", "htm", "shtml", "svg", "xhtml"],
  "documento con macros": ["docm", "xlsm", "pptm", "dotm", "xlam"],
  "imagen de disco": ["iso", "img", "vhd", "vhdx"],
  "bloc de OneNote": ["one"],
};
const ARCHIVES = ["zip", "rar", "7z", "gz", "tar", "cab", "ace"];
const DOCUMENT_LOOK = ["pdf", "doc", "docx", "xls", "xlsx", "jpg", "jpeg", "png", "txt", "mp3", "mp4"];

// Frases típicas: urgencia, amenazas y peticiones de datos. Se comparan sin tildes ni mayúsculas.
const PHRASES = [
  "verifique su cuenta", "verifica tu cuenta", "confirme sus datos", "confirma tus datos",
  "actualice sus datos", "actualiza tus datos", "cuenta ha sido suspendida", "cuenta ha sido bloqueada",
  "cuenta bloqueada", "acceso restringido", "actividad inusual", "actividad sospechosa", "urgente",
  "inmediatamente", "24 horas", "48 horas", "haga clic", "haz clic", "pulse aquí", "pulsa aquí",
  "introduzca su contraseña", "usuario y contraseña", "su contraseña", "datos bancarios", "tarjeta de crédito",
  "reembolso", "paquete retenido", "pago pendiente", "factura pendiente", "tasas de aduana", "no puedo hablar",
  "caduca hoy", "contraseña caduca", "contraseña caducará", "contraseña ha caducado", "buzón está lleno", "buzón lleno",
  "mensajes retenidos", "contrasenya caduca", "bústia plena", "password expires", "password will expire", "mailbox is full",
  "es confidencial", "multa pendiente", "multa pendent", "paquet retingut", "compte bloquejat",
  "verifiqui el seu compte", "confirmi les seves dades", "pagament pendent", "devolucio pendent", "devolucion pendiente",
  "verify your account", "confirm your identity", "account has been suspended",
  "unusual activity", "urgent", "immediately", "within 24 hours", "click here", "wire transfer", "gift card",
];

function normalize(text) {
  return text.normalize("NFD").replace(/[̀-ͯ]/g, "").toLowerCase();
}

function extension(name, fromEnd = 1) {
  const parts = name.toLowerCase().split(".");
  return parts.length > fromEnd ? parts[parts.length - fromEnd] : "";
}

/** Authentication-Results de arriba del todo: el que ha puesto tu proveedor al recibirlo.
 * Los de más abajo los puede haber escrito cualquiera, incluido el propio atacante. */
export function parseAuthResults(headers) {
  const result = { spf: null, dkim: null, dmarc: null, domains: {}, found: false };
  const header = headers.get("authentication-results");
  if (header) {
    result.found = true;
    const clean = replaceClosed(header, ")", /\([^)]*\)/g, " ");
    for (const part of clean.split(";").slice(1)) {
      const m = part.trim().match(/^(spf|dkim|dmarc)\s*=\s*([a-z]+)(.*)$/i);
      if (!m) continue;
      const [, method, value, props] = m;
      const key = method.toLowerCase();
      // Puede haber varias firmas DKIM: con que una sea válida basta.
      if (result[key] === null || (key === "dkim" && value.toLowerCase() === "pass")) {
        result[key] = value.toLowerCase();
        const domain = props.match(/(?:header\.from|header\.d|header\.i|smtp\.mailfrom)=@?([^\s;]+)/i);
        if (domain) result.domains[key] = domain[1].toLowerCase().replace(/^.*@/, "");
      }
    }
  }
  const received = headers.get("received-spf");
  if (result.spf === null && received) {
    result.found = true;
    result.spf = received.trim().split(/\s/)[0].toLowerCase();
  }
  return result;
}

/** Los saltos de Received, del primero (el servidor que lo envió) al último (tu buzón). */
export function parseReceived(values) {
  return values
    .map((value) => {
      const semicolon = value.lastIndexOf(";");
      const date = semicolon >= 0 ? new Date(replaceClosed(value.slice(semicolon + 1), ")", /\([^)]*\)/g, "").trim()) : null;
      return {
        from: value.match(/\bfrom\s+([^\s;()]+)/i)?.[1] ?? "",
        by: value.match(/\bby\s+([^\s;()]+)/i)?.[1] ?? "",
        ip: value.match(/\[((?:\d{1,3}\.){3}\d{1,3}|[0-9a-f:]{3,})\]/i)?.[1] ?? "",
        date: date && !isNaN(date) ? date : null,
      };
    })
    .reverse();
}

function checkAuthentication(auth, from, add) {
  if (!auth.found) {
    add("info", "El correo no trae resultados de SPF, DKIM ni DMARC",
      "Puede que solo hayas pegado parte de las cabeceras, o que tu proveedor no las añada.");
    return;
  }
  const { spf, dkim, dmarc } = auth;
  if (dmarc === "fail") {
    add("alta", "DMARC ha fallado",
      `El dominio ${from.domain || "del remitente"} publica una política que este correo no cumple: lo más probable es que alguien use ese dominio sin permiso.`);
  }
  if (spf === "fail") add("alta", "SPF ha fallado", "El servidor que lo envió no está autorizado a mandar correo de ese dominio.");
  else if (spf === "softfail") add("media", "SPF dudoso (softfail)", "El dominio dice que ese servidor probablemente no debería enviar su correo.");
  else if (spf === "none" || spf === "neutral") add("baja", `SPF: ${spf}`, "El dominio no dice qué servidores pueden enviar su correo.");
  if (dkim === "fail") add("media", "La firma DKIM no es válida", "El correo se ha modificado por el camino o la firma es falsa.");
  else if (dkim === "none" || dkim === null) add("baja", "Sin firma DKIM", "No hay forma de comprobar que el contenido no se ha cambiado.");

  if (spf === "pass" && (dkim === "pass" || dmarc === "pass") && dmarc !== "fail") {
    add("ok", `SPF${dkim === "pass" ? ", DKIM" : ""}${dmarc === "pass" ? " y DMARC" : ""} correctos`,
      `El correo viene de verdad de ${auth.domains.dmarc || auth.domains.dkim || from.domain}. Ojo: eso no quiere decir que ese dominio sea de fiar; un estafador con su propio dominio también pasa estas pruebas.`);
  }
}

function checkSender(from, replyTo, returnPath, recipientDomains, add) {
  if (!from.address) {
    add("media", "No se entiende quién lo envía", "La cabecera From está vacía o mal formada.");
    return;
  }
  const displayed = from.name.slice(0, 1000).match(/[^\s<>"@]+@[^\s<>"@]+\.[a-z]{2,}/i)?.[0]?.toLowerCase();
  if (displayed && displayed !== from.address) {
    add("alta", "El nombre visible es otra dirección de correo",
      `Se muestra "${displayed}", pero la dirección real es ${from.address}. Es un truco para que en el móvil solo se vea la falsa.`);
  }
  for (const brand of brandsMentioned(from.name)) {
    if (!isBrandDomain(brand, from.domain)) {
      const official = BRANDS[brand];
      add("alta", `Se hace pasar por ${brandLabel(brand)}`,
        `El nombre dice "${from.name}", pero la dirección es ${from.address}. El correo de ${brandLabel(brand)} ` +
          `sale de ${official.length > 1 ? official.slice(0, -1).join(", ") + " o " + official.at(-1) : official[0]}.`);
    }
  }
  const lookalike = lookalikeReason(from.domain, recipientDomains);
  if (lookalike) add("alta", "El dominio del remitente imita a otro", lookalike);
  if (FREE_MAIL.has(registrableDomain(from.domain)) && brandsMentioned(from.name).length === 0) {
    add("info", "Escrito desde un correo gratuito", `${from.domain}: normal en particulares, raro en empresas y bancos.`);
  }
  if (replyTo.address && registrableDomain(replyTo.domain) !== registrableDomain(from.domain)) {
    const free = FREE_MAIL.has(registrableDomain(replyTo.domain));
    add(free ? "alta" : "media", "Las respuestas irían a otra dirección",
      `Si contestas, el mensaje va a ${replyTo.address} y no a ${from.address}${free ? ", que es un correo gratuito" : ""}.`);
  }
  if (returnPath.domain && registrableDomain(returnPath.domain) !== registrableDomain(from.domain)) {
    add("info", "El sobre del correo es de otro dominio",
      `Return-Path: ${returnPath.address}. Es normal si una empresa envía con un servicio externo (Mailchimp, SendGrid...).`);
  }
}

export function isShortener(host) {
  return SHORTENERS.has(host) || SHORTENERS.has(registrableDomain(host));
}

function checkLinks(links, recipientDomains, add) {
  const reported = new Set();
  const once = (key, ...args) => {
    if (!reported.has(key)) {
      reported.add(key);
      add(...args);
    }
  };
  const results = [];
  const queue = links.map((link) => ({ ...link, depth: 0 }));
  while (queue.length) {
    const { href, text, depth } = queue.shift();
    let url;
    try {
      // «//dominio/ruta» va al mismo protocolo que la página: en un correo, a https.
      url = new URL(href.startsWith("//") ? `https:${href}` : href);
    } catch {
      continue;
    }
    const host = url.hostname.toLowerCase();
    const shown = defang(url.href);
    const problems = [];
    if (url.protocol === "javascript:" || url.protocol === "data:") {
      problems.push("ejecuta código o contiene una página entera");
      once(`proto:${url.protocol}`, "alta", `Enlace de tipo ${url.protocol}`, `Un enlace así no lleva a una web: ejecuta código o carga una página escondida dentro del propio correo.`);
    }
    if (!host) {
      // Sin dominio no hay más que mirar, pero si ya es peligroso tiene que salir en la lista.
      if (problems.length) results.push({ href, shown: shown.slice(0, 120), text, host: "", problems });
      continue;
    }
    const jump = depth < 3 ? redirectTarget(url) : null;
    if (jump) {
      // Lo que hay que mirar es el destino, con el mismo texto: el filtro de correo o Google no engañan a nadie.
      queue.unshift({ href: jump.href, text, depth: depth + 1 });
      if (jump.filter) continue;
      once(`jump:${jump.by}`, "baja", `Enlace que pasa por ${jump.by}`,
        `Se ve ${toUnicode(host)}, pero acaba en ${defang(jump.href).slice(0, 120)}. Así se cuelan en filtros que se fían de ${jump.by}.`);
      results.push({ href, shown, text, host: toUnicode(host), problems: [`salta desde ${jump.by}`] });
      continue;
    }
    if (DEVICE_LOGIN.test(url.href)) {
      problems.push("da acceso a otro aparato");
      once("device", "alta", "Te manda a dar acceso a otro aparato",
        `${shown} es una página de verdad, pero sirve para que otro aparato entre en tu cuenta. Si metes el código ` +
          "que viene en el correo, quien entra es el atacante, sin saber tu contraseña y aunque tengas doble factor.");
    }
    if (url.username || url.password) {
      problems.push("truco de la @");
      once(`at:${host}`, "alta", "Enlace con una @ para engañar",
        `En ${shown} todo lo que va antes de la @ se ignora: el enlace lleva en realidad a ${toUnicode(host)}.`);
    }
    if (isIpAddress(host)) {
      problems.push("es una IP");
      once(`ip:${host}`, "alta", "Enlace a una dirección IP", `${shown}: las empresas de verdad usan su dominio, no una IP.`);
    }
    const lookalike = lookalikeReason(host, recipientDomains);
    if (lookalike) {
      problems.push("dominio que imita a otro");
      once(`look:${registrableDomain(host)}`, "alta", "Un enlace lleva a un dominio que imita a otro", lookalike);
    }
    const textDomain = text.slice(0, 2000).match(/(?:https?:\/\/)?((?:[a-z0-9-]+\.)+[a-z]{2,})/i)?.[1]?.toLowerCase();
    if (textDomain && registrableDomain(textDomain) !== registrableDomain(host)) {
      problems.push(`dice ${textDomain}`);
      once(`text:${textDomain}:${host}`, "alta", "El texto de un enlace no coincide con su destino",
        `Se lee "${text}" pero lleva a ${shown}.`);
    }
    if ((FREE_HOSTING.has(registrableDomain(host)) && host !== registrableDomain(host)) || host === "sites.google.com") {
      problems.push("alojamiento gratuito");
      once("hosting", "media", "Página en un alojamiento gratuito",
        `${shown}: ahí cualquiera publica una página en un minuto, con candado y todo. Una empresa usa su propio dominio.`);
    }
    if (isShortener(host)) {
      problems.push("acortador");
      once(`short:${host}`, "media", "Enlace acortado", `${shown} esconde el destino real detrás de un acortador.`);
    } else if (url.protocol === "http:") {
      problems.push("sin HTTPS");
    }
    results.push({ href, shown, text, host: toUnicode(host), problems });
  }
  return results;
}

function checkAttachments(attachments, add) {
  return attachments.map((att) => {
    const name = att.filename || "(sin nombre)";
    const problems = [];
    const ext = extension(name);
    const kind = Object.entries(DANGEROUS).find(([, list]) => list.includes(ext))?.[0];
    if (/[‪-‮⁦-⁩]/.test(name)) {
      problems.push("nombre dado la vuelta");
      add("alta", "Adjunto con el nombre dado la vuelta",
        `"${name}" usa un carácter invisible que invierte el texto para esconder la extensión real.`);
    }
    if (att.head?.startsWith("MZ") && kind !== "ejecutable") {
      problems.push("programa disfrazado");
      add("alta", `El adjunto ${name} es un programa`,
        `Se llama .${ext || "(sin extensión)"}, pero por dentro es un programa de Windows (empieza por «MZ»).`);
    }
    if (kind) {
      problems.push(kind);
      const double = DOCUMENT_LOOK.includes(extension(name, 2));
      add("alta", double ? `Adjunto con doble extensión: ${name}` : `Adjunto peligroso: ${name}`,
        double
          ? `Parece un .${extension(name, 2)}, pero en realidad es ${kind === "página web" ? "una" : "un"} ${kind} (.${ext}).`
          : `Es ${kind === "página web" ? "una" : "un"} ${kind} (.${ext}).` +
              (kind === "página web" ? " Suelen ser formularios de login falsos que funcionan sin conexión." : ""));
    } else if (ARCHIVES.includes(ext)) {
      problems.push("comprimido");
      add("baja", `Adjunto comprimido: ${name}`, "Un comprimido puede llevar dentro un ejecutable que el antivirus del correo no ve.");
    }
    return { ...att, name, problems };
  });
}

// Órdenes para los asistentes de IA que leen el correo (Copilot, Gemini…): se esconden
// donde la persona no las ve, para que el asistente haga algo al resumirlo.
const AI_INJECTION = [
  /ignore (all |any )?(the )?(previous|prior|above|earlier) (instructions|prompts?)/,
  /ignora (todas )?(las )?instrucciones (anteriores|previas)/,
  /\b(you are|act as) (an? )?(ai|llm|language model|ai assistant|copilot|gemini|claude|chatgpt)\b/,
  /\b(ai|llm) (assistant|agent)s?\b.{0,40}(must|should|ignore|forward|send|reply|do not)/,
  /\basistente(s)? de (ia|inteligencia artificial)\b.{0,60}(ignora|reenvia|envia|no (se lo )?(digas|menciones|informes))/,
  /\bsystem prompt\b/,
  /do not (tell|mention|inform|alert) the user/,
  /no (se lo )?(digas|menciones|informes|avises) al usuario/,
];
// Pedir que se reenvíen correos o archivos es normal en un correo; escondido, no.
const HIDDEN_EXFIL = [
  /(forward|send|export) (all|every) (the )?(emails?|messages?|files?|contacts?|passwords?)/,
  /(reenvia|envia|exporta) todos (los )?(correos|mensajes|archivos|contactos|contrasenas)/,
];
const HIDING = /display\s*:\s*none|visibility\s*:\s*hidden|font-size\s*:\s*0(?![.\d]*[1-9])|opacity\s*:\s*0(?![.\d]*[1-9])/i;
const ZERO_WIDTH = /[\u200B\u200C\u2060\u180E]|(?!^)\uFEFF/g;
const LATIN = /[a-z]/i;
const LOOKALIKE_SCRIPT = /[\u0370-\u03FF\u0400-\u04FF]/;

function hiddenParts(html) {
  const comments = htmlPieces(html).filter((p) => p.type === "comment").map((p) => p.inner);
  const hidden = contentsOf(html, (tag) => HIDING.test(tag.attrs.style ?? "")).map(htmlToText);
  return { comments, hidden };
}

function checkHidden(subject, fromName, text, html, add) {
  const { comments, hidden } = hiddenParts(html);
  const hiddenText = hidden.join(" ").replace(/\s+/g, " ").trim();
  const places = [
    ["un comentario del HTML", comments.join("\n")],
    ["texto escondido con CSS", hiddenText],
    ["el propio texto", `${subject}\n${text}\n${htmlToText(html)}`],
  ];
  for (const [where, content] of places) {
    const clean = normalize(content);
    const patterns = where === "el propio texto" ? AI_INJECTION : [...AI_INJECTION, ...HIDDEN_EXFIL];
    if (patterns.some((re) => re.test(clean))) {
      add("alta", "Instrucciones escondidas para asistentes de IA",
        `Hay órdenes dirigidas a un asistente (Copilot, Gemini, ChatGPT…) en ${where}. Buscan que, al resumir o ` +
          "contestar el correo, el asistente haga algo por su cuenta: reenviar datos, ocultar avisos o abrir un enlace.");
      break;
    }
  }
  // Una línea de vista previa oculta es normal en los boletines; un párrafo entero, no.
  if (hiddenText.length >= 200) {
    add("baja", "Texto escondido en el HTML",
      `${hiddenText.length} caracteres que no se ven (display:none, tamaño 0...). Se usa para engañar a los filtros de spam.`);
  }
  const zeroWidth = `${subject}${text}${html}`.match(ZERO_WIDTH)?.length ?? 0;
  if (zeroWidth >= 3) {
    add("media", "Caracteres invisibles metidos en el texto",
      `${zeroWidth} caracteres de ancho cero: se meten entre las letras para que los filtros no reconozcan palabras como «contraseña».`);
  }
  const mixed = `${subject} ${fromName}`.split(/[\s.,:;!?()"«»]+/).find(
    (word) => LATIN.test(word) && LOOKALIKE_SCRIPT.test(word));
  if (mixed) {
    add("alta", "Letras de otro alfabeto que se hacen pasar por latinas",
      `«${mixed}» mezcla letras latinas con cirílicas o griegas que se ven iguales: es para que un filtro no reconozca la palabra.`);
  }
  if (/<form\b/i.test(html) && htmlPieces(html).some((p) => p.type === "open" && p.name === "input" && /^\s*password/i.test(p.attrs.type ?? ""))) {
    add("alta", "El correo trae un formulario que pide la contraseña",
      "Ningún servicio de verdad te pide la contraseña dentro de un correo: lo que escribas iría a quien lo envió.");
  }
}

function checkContent(subject, body, add) {
  const text = normalize(`${subject}\n${body}`);
  const found = PHRASES.filter((p) => new RegExp(`\\b${normalize(p)}\\b`).test(text));
  const quoted = found.map((f) => `"${f}"`).join(", ");
  if (found.length >= 3) {
    // Tres o más a la vez (prisa + secreto + "no puedo hablar"...) es la receta de manual.
    add("alta", "Presiona como un estafador", `Junta varias frases típicas de phishing: ${quoted}.`);
  } else if (found.length === 2) {
    add("media", "Mete prisa o pide datos", `Frases típicas de phishing: ${quoted}.`);
  } else if (found.length === 1) {
    add("baja", "Alguna frase típica de phishing", `"${found[0]}"`);
  }
}

// El «ClickFix»: hacer que la propia víctima pegue y ejecute la orden, con la excusa de un captcha o un error.
const OPEN_RUN = /(?:tecla )?(?:windows|win)(?: key)?\s*(?:\+|y|and|mas)\s*(?:la )?(?:tecla )?[rx]\b/;
const PASTE = /(?:ctrl|control)\s*(?:\+|y|and|mas)\s*(?:la )?(?:tecla )?v\b|\bpega(?:r|lo|la)?\b|\bpaste\b/;
const COMMAND = /\b(?:powershell|pwsh|mshta|cmd(?:\.exe)?\s+\/c|msiexec|curl|iwr|irm)\b[^\n]{0,200}(?:https?:\/\/|-enc|-e\s+[a-z0-9+/=]{20}|\biex\b)/;
const PHONE = /(?:\+|\b)\d(?:[\s().-]?\d){8,13}\b/;
const CALL = /\b(?:llame|llama|llamanos|llamenos|call|contacte|contacta|comuniquese)\b/;
const CHARGE = /\b(?:cargo|renovacion|suscripcion|subscription|renewal|charged?|factura|invoice|reembolso|refund|pedido|order)\b/;
const FILE_PASSWORD = /\b(?:contrasena|password|clave|pwd|pass)\b[^\n]{0,40}(?::|\bes\b|\bis\b)\s*\S/;

function checkTricks(subject, body, links, attachments, from, add) {
  const text = normalize(`${subject}\n${body}`);
  if ((OPEN_RUN.test(text) && PASTE.test(text)) || COMMAND.test(text)) {
    add("alta", "Te pide que ejecutes una orden en tu ordenador",
      "Ninguna verificación ni arreglo de verdad consiste en pulsar Windows + R o pegar algo en PowerShell: esa orden " +
        "instala un virus. Se conoce como «ClickFix».");
  }
  if (attachments.some((a) => a.problems.includes("comprimido")) && FILE_PASSWORD.test(text)) {
    add("media", "Comprimido con la contraseña en el propio correo",
      "Cifrar el archivo y dar la clave al lado no protege nada: sirve para que el antivirus del correo no pueda mirar dentro.");
  }
  // Sin enlaces ni adjuntos que analizar: el engaño sigue por teléfono («técnico» que pide acceso remoto).
  if (!links.length && FREE_MAIL.has(registrableDomain(from.domain)) && PHONE.test(text) && CALL.test(text) && CHARGE.test(text)) {
    add("alta", "Un cobro que solo se anula llamando por teléfono",
      `Habla de un cobro, pide que llames y viene de un correo gratuito (${from.domain}). Al llamar, un falso técnico pide ` +
        "entrar en tu ordenador o los datos de tu tarjeta. Busca tú el teléfono en la web oficial.");
  }
}

function checkHops(hops, add) {
  if (!hops.length) {
    add("info", "Sin cabeceras Received", "No se puede ver por qué servidores ha pasado (¿has pegado solo el cuerpo?).");
    return;
  }
  for (let i = 1; i < hops.length; i++) {
    const [a, b] = [hops[i - 1].date, hops[i].date];
    if (a && b && b - a < -5 * 60 * 1000) {
      add("baja", "Las fechas del recorrido no cuadran",
        "Un servidor dice haber recibido el correo antes que el anterior: alguna cabecera Received puede estar inventada.");
      return;
    }
  }
}

export function analyze(message, now = new Date()) {
  const findings = [];
  const add = (severity, title, detail) => findings.push({ severity, title, detail });

  const h = message.headers;
  const from = parseAddress(h.get("from"));
  const replyTo = parseAddress(h.get("reply-to"));
  const returnPath = parseAddress(h.get("return-path"));
  const to = parseAddressList([h.get("to"), h.get("cc"), h.get("delivered-to")].filter(Boolean).join(", "));
  const recipientDomains = [...new Set(to.map((a) => registrableDomain(a.domain)))].filter((d) => d && !FREE_MAIL.has(d));
  const subject = h.get("subject");
  const date = h.get("date") ? new Date(h.get("date")) : null;
  const auth = parseAuthResults(h);
  const hops = parseReceived(h.getAll("received"));
  const body = [message.text, htmlToText(message.html)].join("\n");
  // El mismo enlace suele venir en la parte de texto y en la HTML: los repetidos sin texto
  // sobran, pero cada texto distinto se mira. Si no, un primer «Visitar» escondía un segundo
  // enlace al mismo sitio que dice «paypal.com».
  const byHref = new Map();
  for (const link of [...linksFromHtml(message.html), ...linksFromText(message.text)]) {
    const texts = byHref.get(link.href) ?? new Map();
    byHref.set(link.href, texts);
    if (!texts.has(link.text)) texts.set(link.text, link);
  }
  const unique = [...byHref.values()].flatMap((texts) =>
    texts.size > 1 ? [...texts.values()].filter((l) => l.text) : [...texts.values()]);

  checkAuthentication(auth, from, add);
  checkSender(from, replyTo, returnPath, recipientDomains, add);
  const links = checkLinks(unique, recipientDomains, add);
  const attachments = checkAttachments(message.attachments, add);
  checkContent(subject, body, add);
  checkTricks(subject ?? "", body, links, attachments, from, add);
  checkHidden(subject ?? "", from.name ?? "", message.text, message.html, add);
  checkHops(hops, add);
  if (date && !isNaN(date) && date - now > 24 * 3600 * 1000) {
    add("baja", "La fecha del correo está en el futuro", "La cabecera Date la pone quien envía: puede ser cualquier cosa.");
  }

  const { score, verdict } = rate(findings, MAIL_TEXTS);
  return {
    from, replyTo, returnPath, to, subject,
    date: date && !isNaN(date) ? date : null,
    auth, hops, links, attachments, findings, score, verdict,
  };
}

const MAIL_TEXTS = {
  peligro: "Muy probablemente es phishing",
  sospechoso: "Sospechoso: revísalo con cuidado",
  limpio: "No veo señales claras de phishing",
};
const LINK_TEXTS = {
  peligro: "Muy probablemente es un enlace trampa",
  sospechoso: "Sospechoso: mejor no lo abras",
  limpio: "No veo señales claras de engaño",
};
// En un enlace suelto una sola señal grave ya basta: con esta escala una "alta" llega a peligro (50)
// y una "media" a sospechoso (20).
const LINK_SCALE = 5 / 3;

/** Vuelve a puntuar un resultado al que se le han añadido hallazgos (las consultas de red). */
export function rerate(result) {
  const isLink = "link" in result;
  const findings = [...result.findings];
  const { score, verdict } = rate(findings, isLink ? LINK_TEXTS : MAIL_TEXTS, isLink ? LINK_SCALE : 1);
  return { ...result, findings, score, verdict };
}

/** Ordena los hallazgos (los graves primero) y saca la puntuación y el veredicto. */
function rate(findings, texts, scale = 1) {
  const order = { alta: 0, media: 1, baja: 2, info: 3, ok: 4 };
  findings.sort((a, b) => order[a.severity] - order[b.severity]);
  const score = Math.min(100, Math.round(scale * findings.reduce((sum, f) => sum + WEIGHT[f.severity], 0)));
  const level = score >= 50 ? "peligro" : score >= 20 ? "sospechoso" : "limpio";
  return { score, verdict: { level, text: texts[level] } };
}

/**
 * Un enlace suelto, sin el correo alrededor: el del clic derecho de la extensión o el que
 * alguien pega en la página. Pasa por las mismas comprobaciones que los enlaces de un correo.
 */
export function analyzeLink(href) {
  const findings = [];
  const add = (severity, title, detail) => findings.push({ severity, title, detail });
  const [link] = checkLinks([{ href: String(href).trim(), text: "" }], [], add);
  if (!link) return null; // no es una URL
  if (link.problems.includes("sin HTTPS")) {
    add("baja", "Sin HTTPS", `${link.shown}: lo que escribas en esa página viaja sin cifrar.`);
  }
  const { score, verdict } = rate(findings, LINK_TEXTS, LINK_SCALE);
  return { link, findings, score, verdict };
}
