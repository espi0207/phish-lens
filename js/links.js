// Sacar los enlaces del HTML de un correo sin llegar a mostrarlo nunca.
//
// Podría usar DOMParser, pero así el mismo código funciona en Node (para las pruebas) y
// no hay ninguna posibilidad de que el HTML del correo acabe interpretándose en la página.

// Las entidades con nombre que más salen en correos en español (el resto van en &#NNN;).
const ENTITIES = {
  amp: "&", lt: "<", gt: ">", quot: '"', apos: "'", nbsp: " ", euro: "€", copy: "©", reg: "®",
  trade: "™", laquo: "«", raquo: "»", iexcl: "¡", iquest: "¿", ordm: "º", ordf: "ª", middot: "·",
  hellip: "…", mdash: "—", ndash: "–", lsquo: "‘", rsquo: "’", ldquo: "“", rdquo: "”", bull: "•",
  aacute: "á", eacute: "é", iacute: "í", oacute: "ó", uacute: "ú", ntilde: "ñ", uuml: "ü", ccedil: "ç",
  Aacute: "Á", Eacute: "É", Iacute: "Í", Oacute: "Ó", Uacute: "Ú", Ntilde: "Ñ", Uuml: "Ü", Ccedil: "Ç",
  agrave: "à", egrave: "è", ograve: "ò",
};

export function decodeEntities(text) {
  return text.replace(/&(#x[0-9a-f]+|#\d+|[a-z]+);/gi, (whole, code) => {
    if (code[0] === "#") {
      const n = code[1].toLowerCase() === "x" ? parseInt(code.slice(2), 16) : parseInt(code.slice(1), 10);
      return n > 0 && n <= 0x10ffff ? String.fromCodePoint(n) : whole;
    }
    return ENTITIES[code] ?? ENTITIES[code.toLowerCase()] ?? whole; // &Ntilde; distingue mayúsculas
  });
}

/**
 * Reemplaza solo hasta el último cierre que hay. Pasado ese punto nada puede encajar, y sin este corte una
 * expresión como \([^)]*\) recorre todo lo que queda desde cada paréntesis: miles seguidos colgaban el análisis.
 */
export function replaceClosed(text, close, pattern, by) {
  const end = text.lastIndexOf(close) + close.length;
  return text.slice(0, end).replace(pattern, by) + text.slice(end);
}

const PLAIN_URL = /\bhttps?:\/\/[^\s<>"'()]+/gi;
// Lo que abre algo en HTML: comentario, etiqueta, cierre o declaración. Un «<» suelto es texto.
const MARK = /<(?:!--|(\/?)([a-z][^\s/>]*)|[!?/])/gi;
// Dentro de estas no hay etiquetas: todo es texto hasta su cierre.
const RAW = new Set(["style", "script", "title", "textarea", "xmp", "iframe", "noembed", "noframes"]);
const SPACE = /\s/;

/**
 * Los atributos de la etiqueta que sigue en `from` y dónde acaba, o null si no se cierra.
 *
 * Como manda la norma de HTML: una comilla solo abre un valor justo detrás del «=»; en otro sitio es una letra
 * más. Antes abría siempre, y con una suelta (<a x' href=...>) salía que el correo no tenía enlaces.
 */
function readAttributes(html, from) {
  const attrs = {};
  let i = from;
  while (i < html.length) {
    while (i < html.length && (SPACE.test(html[i]) || html[i] === "/")) i++;
    if (html[i] === ">") return { attrs, end: i + 1 };
    const start = i++; // un «=» aquí es parte del nombre
    while (i < html.length && !SPACE.test(html[i]) && !"/>=".includes(html[i])) i++;
    const name = html.slice(start, i).toLowerCase();
    while (i < html.length && SPACE.test(html[i])) i++;
    let value = "";
    if (html[i] === "=") {
      i++;
      while (i < html.length && SPACE.test(html[i])) i++;
      const first = i;
      if (html[i] === '"' || html[i] === "'") {
        i = html.indexOf(html[i], i + 1);
        if (i < 0) return null;
        value = html.slice(first + 1, i++);
      } else {
        while (i < html.length && !SPACE.test(html[i]) && html[i] !== ">") i++;
        value = html.slice(first, i);
      }
    }
    if (!Object.hasOwn(attrs, name)) attrs[name] = value; // si sale dos veces vale el primero
  }
  return null;
}

/** Dónde acaba el comentario que empieza en `at`: { inner, end }, o null si no se cierra. */
function readComment(html, at) {
  const empty = /^-?>/.exec(html.slice(at + 4, at + 6)); // <!--> y <!---> se cierran solos
  if (empty) return { inner: "", end: at + 4 + empty[0].length };
  const close = /--!?>/g;
  close.lastIndex = at + 4;
  const m = close.exec(html);
  return m && { inner: html.slice(at + 4, m.index), end: close.lastIndex };
}

/**
 * Las piezas del HTML, en orden y de una sola pasada: { type, start, end, ... }, donde `type` es "open" (con name y
 * attrs; en las de RAW, `rawEnd` es dónde acaba su contenido), "close" (name) o "comment" (inner). Lee lo mismo que un
 * navegador: lo que hay en un comentario o en un <style> no es una etiqueta, y una sin cerrar se queda con el resto.
 */
export function htmlPieces(html) {
  const pieces = [];
  const mark = new RegExp(MARK);
  let m;
  while ((m = mark.exec(html))) {
    const start = m.index;
    let piece;
    if (m[0] === "<!--") {
      const comment = readComment(html, start);
      piece = comment && { type: "comment", ...comment };
    } else if (m[2]) {
      const tag = readAttributes(html, mark.lastIndex);
      piece = tag && { type: m[1] ? "close" : "open", name: m[2].toLowerCase(), ...tag };
    } else {
      const end = html.indexOf(">", start); // <!doctype>, <?xml?> y </ raro>: hasta el primer >
      piece = end < 0 ? null : { type: "other", end: end + 1 };
    }
    if (!piece) break;
    pieces.push({ start, ...piece });
    mark.lastIndex = piece.end;
    if (piece.type === "open" && RAW.has(piece.name)) {
      const close = new RegExp(`</${piece.name}(?=[\\s/>])`, "gi");
      close.lastIndex = piece.end;
      const at = close.exec(html)?.index ?? html.length;
      pieces.at(-1).rawEnd = mark.lastIndex = at;
    }
  }
  return pieces;
}

/** El HTML de los comentarios de Outlook (<!--[if mso]> ... <![endif]-->), que Outlook sí enseña. */
function outlookParts(pieces) {
  return pieces.filter((p) => p.type === "comment" && /^\s*\[if\b/i.test(p.inner)).map((p) => p.inner);
}

/** Lo que hay dentro de las etiquetas que cumplen `wanted`, hasta su primer cierre. */
export function contentsOf(html, wanted) {
  const pieces = htmlPieces(html);
  const closers = new Map(); // por nombre, y se gastan por orden: buscar el de cada etiqueta no cuesta
  for (const p of pieces) {
    if (p.type !== "close") continue;
    if (!closers.has(p.name)) closers.set(p.name, { list: [], next: 0 });
    closers.get(p.name).list.push(p);
  }
  const found = [];
  let from = 0;
  for (const p of pieces) {
    if (p.type !== "open" || p.start < from || !wanted(p)) continue;
    const own = closers.get(p.name);
    while (own && own.next < own.list.length && own.list[own.next].start < p.end) own.next++;
    const close = own?.list[own.next];
    if (!close) continue;
    found.push(html.slice(p.end, close.start));
    from = close.end;
  }
  return found;
}

/** Enlaces de la parte HTML: [{ href, text }]. El texto llega hasta el </a> o hasta la <a> siguiente. */
export function linksFromHtml(html) {
  const pieces = htmlPieces(html);
  const anchors = pieces.filter((p) => p.name === "a");
  const links = [];
  anchors.forEach((p, i) => {
    if (p.type !== "open" || p.attrs.href === undefined) return;
    const href = decodeEntities(p.attrs.href).trim();
    if (!href || href.startsWith("#") || href.toLowerCase().startsWith("mailto:")) return;
    links.push({ href, text: htmlToText(html.slice(p.end, anchors[i + 1]?.start ?? html.length)) });
  });
  return [...links, ...outlookParts(pieces).flatMap(linksFromHtml)];
}

/** URLs escritas tal cual en el texto plano. */
export function linksFromText(text) {
  return [...text.matchAll(PLAIN_URL)].map(([url]) => {
    let end = url.length;
    while (end && ".,;:!?".includes(url[end - 1])) end--; // el punto final de la frase no es de la dirección
    return { href: url.slice(0, end), text: "" };
  });
}

/** El texto que se ve, sin etiquetas, comentarios ni estilos, para buscar frases típicas de phishing. */
export function htmlToText(html) {
  const pieces = htmlPieces(html);
  const parts = [];
  let from = 0;
  for (const p of pieces) {
    parts.push(html.slice(from, p.start));
    from = p.name === "style" || p.name === "script" ? p.rawEnd ?? p.end : p.end;
  }
  parts.push(html.slice(from)); // lo que quede sin cerrar cuenta como texto: mejor mirar de más
  return [decodeEntities(parts.join(" ")).replace(/\s+/g, " ").trim(), ...outlookParts(pieces).map(htmlToText)].join(" ").trim();
}
