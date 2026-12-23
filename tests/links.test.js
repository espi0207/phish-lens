import assert from "node:assert/strict";
import { test } from "node:test";

import { linksFromHtml } from "../js/links.js";

// Fallos encontrados en la revisión con Codex.

test("data-href no se confunde con href: cuenta el enlace al que se va de verdad", () => {
  const html = '<a data-href="https://paypal.com" href="https://paypa1.com">paypal.com</a>';
  assert.deepEqual(linksFromHtml(html), [{ href: "https://paypa1.com", text: "paypal.com" }]);
});

test("un > dentro de las comillas de otro atributo no corta la etiqueta", () => {
  const html = '<a title="1 > 0" href="https://paypa1.com">Entrar</a>';
  assert.deepEqual(linksFromHtml(html), [{ href: "https://paypa1.com", text: "Entrar" }]);
});

test("un enlace sin cerrar también cuenta", () => {
  assert.deepEqual(linksFromHtml('<p><a href="https://paypa1.com">Entrar<p>Gracias'), [
    { href: "https://paypa1.com", text: "Entrar Gracias" },
  ]);
  assert.deepEqual(linksFromHtml('<a href="https://a.example">uno<a href="https://b.example">dos</a>'), [
    { href: "https://a.example", text: "uno" },
    { href: "https://b.example", text: "dos" },
  ]);
});

test("si href sale dos veces, vale el primero (como en el navegador)", () => {
  assert.equal(linksFromHtml('<a href="https://a.example" href="https://b.example">x</a>')[0].href, "https://a.example");
});

test("muchas <a> sin cerrar se leen en tiempo lineal", () => {
  const start = performance.now();
  linksFromHtml("<a>".repeat(200_000));
  assert.ok(performance.now() - start < 500);
});

// Una comilla solo abre un valor justo detrás del «=»; en otro sitio es una letra más. Al leerla siempre como
// apertura, una suelta se tragaba el resto del correo y salía «sin enlaces».
test("una comilla suelta no esconde los enlaces que el navegador sí enseña", () => {
  const evil = '<a href="https://malo.example/">Entrar</a>';
  const cases = {
    "en otro atributo": "<a x' href=https://malo.example/>Entrar</a>",
    "en un valor sin comillas": "<a title=it's href=https://malo.example/>Entrar</a>",
    "detrás de un igual sin nombre": "<a =' href=https://malo.example/>Entrar</a>",
    "en la etiqueta anterior": `<p "> ${evil}`,
    "en un comentario": `<!-- <a href=' -->${evil}`,
    "en un comentario mal cerrado": `<!-- <a href=' --!>${evil}`,
    "en un comentario vacío": `<!-->${evil}<!-- ' -->`,
    "dentro de style": `<style><a title='</style>${evil}`,
    "dentro de title": `<title><a title='</title >${evil}`,
    "dentro de textarea": `<textarea><a title="</TEXTAREA>${evil}`,
    "con barras en vez de espacios": "<a/x'/href=https://malo.example/>Entrar</a>",
  };
  for (const [name, html] of Object.entries(cases)) {
    assert.deepEqual(linksFromHtml(html), [{ href: "https://malo.example/", text: "Entrar" }], name);
  }
});

test("lo que el navegador no enseña como enlace no cuenta", () => {
  for (const html of [
    "<!-- <a href=https://a.example/>x</a> -->",
    "<title><a href=https://a.example/>x</a></title>",
    "<a title='<a href=https://a.example/>x</a>'>x</a>",
    "<a href=https://a.example/", // sin cerrar al final: el navegador la tira
  ]) assert.deepEqual(linksFromHtml(html), [], html);
});
