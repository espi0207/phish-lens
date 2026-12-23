// El correo lo escribe el atacante: ninguno puede dejar colgado el análisis. Cada caso son unos 200 KB repetidos
// a mala idea; con expresiones que vuelven a empezar en cada letra, algunos tardaban minutos.
import assert from "node:assert/strict";
import { test } from "node:test";

import { analyze } from "../js/analyze.js";
import { parseMessage } from "../js/mail.js";

const SIZE = 200_000;
const LIMIT = 3000; // ms; ahora ninguno pasa de unas décimas
const fill = (piece) => piece.repeat(Math.ceil(SIZE / piece.length));
const HEAD = "From: Ana <ana@b.example>\nTo: x@y.example\nSubject: s\n";
const html = (body) => `${HEAD}Content-Type: text/html\n\n${body}`;

const CASES = {
  "muchos <": html(fill("<")),
  "enlaces sin cerrar": html(fill("<a href=")),
  "enlaces con comillas sin cerrar": html(fill('<a href="')),
  "comentarios sin cerrar": html(fill("<!--")),
  "style sin cerrar": html(fill("<style>")),
  "style sin cerrar y un script cerrado": html(`${fill("<style>")}</script>`),
  "estilos a medias": html(fill('<div style="')),
  "estilos sin cierre": html(fill('<div style="display:none">')),
  "estilos con mil etiquetas distintas": html(Array.from({ length: 6000 }, (_, i) => `<x${i} style="display:none">`).join("")),
  "muchos enlaces distintos": html(Array.from({ length: 5000 }, (_, i) => `<a href="https://a-b-c-${i}.example/">a${i}.example</a>`).join("")),
  "partes escondidas que se solapan": html(`${fill('<div style="display:none">')}${"</div>".repeat(5000)}`),
  "campos de formulario sin cerrar": html(`<form>${fill("<input ")}`),
  "entidades": html(fill("&#")),
  "texto de enlace larguísimo": html(`<a href="https://a.example">${fill("a")}</a>`),
  "texto de enlace con puntos": html(`<a href="https://a.example">${fill("a.")}1</a>`),
  "dirección que acaba en puntos": `${HEAD}\nhttps://a.example/${fill(".")}a`,
  "muchas direcciones": `${HEAD}\n${fill("http://")}`,
  "guiones": `${HEAD}\nhttp://${fill("a-")}.example/`,
  "números": `${HEAD}\n${fill("1 ")}`,
  "teléfonos": `${HEAD}\n${fill("+1-")}`,
  "contraseñas": `${HEAD}\n${fill("password ")}`,
  "powershell": `${HEAD}\n${fill("powershell ")}`,
  "teclas": `${HEAD}\n${fill("windows + ")}`,
  "espacios": `${HEAD}\n${fill(" ")}x`,
  "saltos de línea": `${HEAD}\n${fill("\n")}x`,
  "remitente sin arroba": `From: ${fill("a")}\n\nx`,
  "remitente con comillas": `From: ${fill('"a" <')}\n\nx`,
  "remitente con arrobas": `From: "${fill("a@")}" <a@b.example>\n\nx`,
  "asunto codificado a medias": `From: a@b.example\nSubject: ${fill("=?utf-8?q?")}\n\nx`,
  "asunto con espacios": `From: a@b.example\nSubject: ?=${fill(" ")}x\n\nx`,
  "autenticación con paréntesis": `${HEAD}Authentication-Results: mx; ${fill("spf=pass (")}\n\nx`,
  "saltos con paréntesis": `${HEAD}Received: ${fill("from a (")}; x\n\nx`,
  "saltos con corchetes": `${HEAD}Received: ${fill("[1:")}\n\nx`,
  "partes vacías": `${HEAD}Content-Type: multipart/mixed; boundary=a\n\n${fill("--a\n")}`,
  "partes dentro de partes": `${HEAD}${fill("Content-Type: multipart/mixed; boundary=a\n\n--a\n")}`,
  "parámetros": `${HEAD}Content-Type: text/plain; ${fill('a="')}\n\nx`,
  "cabeceras": `${fill("a: b\n")}\n\nx`,
};

for (const [name, raw] of Object.entries(CASES)) {
  test(`no se atasca: ${name}`, () => {
    const start = performance.now();
    analyze(parseMessage(raw));
    const ms = performance.now() - start;
    assert.ok(ms < LIMIT, `${Math.round(ms)} ms`);
  });
}
