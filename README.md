<div align="center">

# phish-lens

**Detección de phishing en correo electrónico, con el porqué de cada veredicto.**

[![Versión](https://img.shields.io/github/v/release/espi0207/phish-lens?style=for-the-badge&logo=github&label=versi%C3%B3n&color=2563eb)](https://github.com/espi0207/phish-lens/releases/latest)
[![CI](https://img.shields.io/github/actions/workflow/status/espi0207/phish-lens/ci.yml?style=for-the-badge&logo=githubactions&logoColor=white&label=CI)](https://github.com/espi0207/phish-lens/actions/workflows/ci.yml)
[![Extensión](https://img.shields.io/github/actions/workflow/status/espi0207/phish-lens/extension.yml?style=for-the-badge&logo=googlechrome&logoColor=white&label=extensi%C3%B3n)](https://github.com/espi0207/phish-lens/actions/workflows/extension.yml)
[![Licencia MIT](https://img.shields.io/badge/licencia-MIT-16a34a?style=for-the-badge)](LICENSE)

![Sin dependencias](https://img.shields.io/badge/dependencias-0-0f172a?style=for-the-badge)
![JavaScript](https://img.shields.io/badge/JavaScript-ES%20modules-f7df1e?style=for-the-badge&logo=javascript&logoColor=black)
![Manifest V3](https://img.shields.io/badge/Manifest-V3-4285f4?style=for-the-badge&logo=googlechrome&logoColor=white)
![Privacidad](https://img.shields.io/badge/privacidad-100%25%20local-7c3aed?style=for-the-badge&logo=shieldsdotio&logoColor=white)
![Node](https://img.shields.io/badge/node-%E2%89%A520-5fa04e?style=for-the-badge&logo=nodedotjs&logoColor=white)

</div>

| | |
|---|---|
| **Versión** | 1.1.4 |
| **Autores** | [espi0207](https://github.com/espi0207) y [FlatHill70](https://github.com/FlatHill70) |
| **Licencia** | [MIT](LICENSE) |
| **Navegadores** | Chrome, Edge y basados en Chromium |
| **Web** | https://espi0207.github.io/phish-lens/ |

**Extensión para Chrome y Edge: [descárgala](https://github.com/espi0207/phish-lens/releases/latest/download/phish-lens-extension.zip)** · **O úsalo en la web: https://espi0207.github.io/phish-lens/**

Le pasas un correo sospechoso (o un enlace) y te dice si parece phishing y, sobre todo,
**por qué**: quién lo envía de verdad, si ha pasado SPF, DKIM y DMARC, si algún dominio
imita a otro, si los enlaces llevan a donde dicen y si los adjuntos esconden algo.

El correo **no sale de tu navegador**: no hay servidor, todo se analiza con JavaScript
en tu equipo. Es HTML, CSS y JavaScript sin compilación, y sin librerías salvo una: [jsQR](js/vendor/README.md)
(Apache-2.0, copiado tal cual) para leer códigos QR.

**Códigos QR:** si el correo lleva un QR en una imagen adjunta o incrustada (la técnica del
*quishing*), se lee en local y su destino pasa por las mismas comprobaciones que un enlace. Las
imágenes que el correo pide a una web no se descargan (avisarían a quien envía de que lo has abierto)
y los PDF no se miran.

## Modos de uso

| | **Privado** (por defecto) | **Completo** (lo activas tú) |
|---|---|---|
| Qué hace | Todo en local, sin conexión | Además consulta la red |
| Peticiones | Ninguna (compruébalo en la pestaña *Red* de DevTools) | RDAP y DNS por HTTPS |
| Sale del equipo | Nada | Solo nombres de dominio, nunca el correo |

En modo completo, para los dominios del remitente y de los enlaces:

- **Edad del dominio** por RDAP (`rdap.org`): "registrado hace 3 días" es de las señales más
  fiables. Los registros que no publican RDAP, como `.es`, no se pueden consultar: se avisa.
- **SPF y DMARC reales**, leídos del DNS (Cloudflare DNS sobre HTTPS), en vez de fiarse solo
  de la cabecera: si la cabecera dice `spf=pass` y el dominio no publica SPF, salta.
- **Listas negras**: el DNS de seguridad de Cloudflare bloquea por malware y phishing conocidos.
  Se consulta el nombre completo (`malware.ejemplo.com`), no solo el dominio.
- **Acortadores** (bit.ly...): solo en la extensión, que pide un permiso aparte la primera vez.
  Hace una petición `HEAD` y lee la URL final sin abrirla en el navegador, pero sí **contacta con
  la web de destino**, así que quien la controla ve tu IP.

Si una consulta falla sale "no se pudo comprobar", nunca un "todo bien".

![Análisis de un correo falso de Correos](docs/captura.png)

## Extensión para el navegador

Lo más cómodo es tenerlo en el navegador:

- **En Gmail**, abre el correo, menú *⋮* > *Mostrar original*, y el veredicto sale
  arriba del todo, sin hacer nada más:

  ![El aviso de phish-lens en la página de Mostrar original de Gmail](docs/extension-aviso.png)

- **Clic derecho en cualquier enlace** (en un correo, en WhatsApp Web, en una web
  cualquiera) > *Comprobar este enlace con phish-lens*. Se abre una ventanita que dice
  si el enlace es una trampa, sin llegar a abrirlo:

  <img src="docs/extension-enlace.png" alt="La ventana de comprobar un enlace" width="420">

- **El icono** de la barra abre el analizador completo, para arrastrar un `.eml` o pegar
  un correo de Outlook, Thunderbird o donde sea.

Pide los permisos justos: el menú del clic derecho, guardar el último correo mientras el
navegador está abierto (para el botón *Ver el análisis completo*) y entrar en
`mail.google.com` para leer la página de *Mostrar original*. No tiene permiso para ver
el resto de webs. En modo privado no se conecta a ningún sitio; en modo completo consulta solo
dominios (ver *Modos de uso*), y los acortadores piden un permiso opcional que aceptas tú.

### Instalación de la extensión

Todavía no está en la Chrome Web Store, así que de momento se instala a mano:

1. Descarga [phish-lens-extension.zip](https://github.com/espi0207/phish-lens/releases/latest/download/phish-lens-extension.zip)
   y descomprímelo en una carpeta que no vayas a borrar.
2. Abre `chrome://extensions` (en Edge, `edge://extensions`) y activa el **Modo de
   desarrollador**.
3. Pulsa **Cargar descomprimida** y elige esa carpeta.

Desde la 1.1.2, GitHub firma cada descarga: puedes comprobar que salió de este repositorio y
que nadie la ha cambiado por el camino (con GitHub CLI 2.49 o posterior).

```bash
gh attestation verify phish-lens-extension.zip -R espi0207/phish-lens
```

## Instalación como app

En Chrome o Edge sale el botón **Instalar como app** (o el icono de instalar en la barra
de direcciones). Queda en el menú de inicio o en Aplicaciones con su propia ventana,
funciona sin conexión y, en el ordenador, los correos `.eml` se pueden abrir con ella:
clic derecho sobre el archivo > *Abrir con* > phish-lens (la primera vez, Chrome pregunta
si la dejas abrir ese tipo de archivo).

En el móvil también se instala (en el iPhone, desde Safari: *Compartir > Añadir a
pantalla de inicio*), aunque ahí lo de abrir archivos no está: esa parte solo existe en
Chrome y Edge de ordenador.

## Análisis por lotes (SOC)

Para revisar muchos `.eml` de golpe y quedarte con un resumen: cuántos son peligrosos, qué
hallazgos y dominios se repiten, qué adjuntos son malos y la lista ordenada por riesgo.

- **En la página:** *Analizar una carpeta de .eml* (o arrastra la carpeta). Máximo 500 correos,
  siempre en local, con tabla, y descarga en CSV o Markdown. Pulsa el nombre de un correo para
  ver su análisis completo.
- **En la terminal** (Node 20 o más, sin instalar nada):

  ```bash
  node scripts/analyze-folder.mjs ./cuarentena                 # resumen en texto
  node scripts/analyze-folder.mjs ./cuarentena --csv --out informe.csv
  node scripts/analyze-folder.mjs ./cuarentena --md            # o --json
  node scripts/analyze-folder.mjs ./cuarentena --completo      # consulta dominios (modo completo)
  node scripts/analyze-folder.mjs ./cuarentena --acortadores   # y sigue los acortadores
  ```

  Recorre las subcarpetas, un correo roto no para el lote y los QR se leen en las imágenes PNG.
  El código de salida es **1 si hay algún correo en peligro**, 0 si no y 2 si se usa mal o queda algo sin leer, para
  poder enchufarlo a un pipeline. Sin `--completo` no hace ninguna petición de red.

El CSV neutraliza las celdas que empiezan por `=`, `+`, `-` o `@` (un asunto malicioso no debe
ejecutarse como fórmula al abrirlo en Excel).

## Ejemplos

Hay varios correos de ejemplo para probarlo sin tener uno a mano:

- [Paquete retenido](https://espi0207.github.io/phish-lens/#ejemplo=correos-paquete): el típico de "pague las tasas de aduana", con enlaces que dicen correos.es y llevan a otra parte.
- [Fraude del CEO](https://espi0207.github.io/phish-lens/#ejemplo=fraude-ceo): la "directora" pide una transferencia urgente desde un dominio casi igual al de la empresa. Pasa SPF, DKIM y DMARC, y aun así es una estafa.
- [Factura con adjunto](https://espi0207.github.io/phish-lens/#ejemplo=factura-adjunto): `Factura_2026-0917.pdf.html`, una página web disfrazada de PDF.
- [Órdenes para la IA](https://espi0207.github.io/phish-lens/#ejemplo=ia-escondida): un aviso de "buzón lleno" con letras cirílicas en «Microsoft» y órdenes escondidas para el asistente de IA que resuma el correo.
- [Correo legítimo](https://espi0207.github.io/phish-lens/#ejemplo=pedido-legitimo): para ver que no todo sale en rojo.

Están en `samples/` y todos los dominios son `.example`, que está reservado y no es de
nadie.

## Comprobaciones

**El remitente**

- Resultados de SPF, DKIM y DMARC (la cabecera `Authentication-Results` que pone tu
  proveedor al recibirlo; las de más abajo las puede escribir el propio atacante).
- Que el nombre visible no sea otra dirección (`"soporte@paypal.com" <x@otro.com>`)
  ni una marca conocida que no corresponde con el dominio (`"Correos España" <...@correos-envios.example>`).
- Que las respuestas no vayan a otra dirección, sobre todo a un correo gratuito.

**Dominios que imitan a otros**, en el remitente y en los enlaces:

- Letras de otros alfabetos: `pаypal.com` con una "а" cirílica. El navegador lo
  convierte en `xn--pypal-4ve.com` y la página lo vuelve a enseñar como lo vería la
  víctima.
- Trucos de siempre: `paypa1`, `arnazon` (rn por m), `gooogle`.
- La marca metida en un dominio que no es suyo: `paypal.com.cuenta-segura.example`.
- Dominios casi iguales al de **tu propia empresa**, que es como funciona el fraude del
  CEO: se compara con los dominios de los destinatarios.

**Enlaces**: texto que dice una web y lleva a otra, el truco de la `@`
(`https://www.bbva.es@otro-sitio.example`), IPs en vez de dominios, acortadores y enlaces
`javascript:`. Se enseñan "desactivados" (`hxxps://ejemplo[.]com`) para no abrirlos
sin querer.

Además:

- Enlaces que pasan por una web de confianza (`google.com/url?q=...`, Bing, YouTube,
  Facebook, LinkedIn): se saca el destino de verdad y se analiza ese. Lo mismo con los que
  reescribe el filtro de correo de una empresa (Safe Links de Microsoft, Proofpoint), que
  no son una señal de nada.
- Páginas en alojamientos gratuitos (`*.pages.dev`, `*.web.app`, `sites.google.com`...),
  donde cualquiera publica un login falso en un minuto.
- Páginas de verdad para dar acceso a otro aparato (`microsoft.com/devicelogin`): si metes
  el código que viene en el correo, entra el atacante, aunque tengas doble factor.

**Adjuntos**: ejecutables, scripts, páginas web (`.html`, `.svg`), documentos con macros,
imágenes de disco (`.iso`, `.img`), dobles extensiones (`factura.pdf.exe`) y nombres
dados la vuelta con el carácter U+202E. También un adjunto que se llama `.pdf` y por
dentro es un programa de Windows (empieza por `MZ`), y los que llevan nombre aunque
vengan marcados como `inline` (un `factura.pdf.html` así antes se tomaba por el cuerpo).
Y un comprimido con su contraseña escrita en el correo, para que el antivirus no lo abra.

**Lo que el correo esconde**:

- Órdenes para los asistentes de IA que leen el correo (Copilot, Gemini, ChatGPT…):
  "ignore previous instructions", "no se lo digas al usuario", "send all contacts to…",
  en comentarios del HTML, en texto oculto con CSS o a la vista. Pedir que se reenvíen
  correos solo cuenta si está escondido; en un correo normal es lo más corriente.
- Letras cirílicas o griegas mezcladas con latinas en el asunto o el nombre
  (`Micrоsoft` con una "о" rusa), que también despistan a la comprobación de marcas.
- Caracteres de ancho cero metidos entre las letras, para que un filtro no lea
  "contraseña".
- Párrafos enteros escondidos con CSS (la línea de vista previa oculta de los boletines
  no cuenta).
- Un formulario que pide la contraseña dentro del propio correo.

**El texto**: frases de manual ("48 horas", "no puedo hablar", "es confidencial",
"verifique su cuenta"...). Una sola no dice nada; tres juntas, bastante. También que te
pida pulsar Windows + R y pegar algo, o ejecutar una orden de PowerShell (el «ClickFix»), y
los cobros falsos que solo se anulan llamando a un teléfono.

Cada cosa suma puntos según su gravedad y con eso sale el veredicto. Ninguna comprobación
decide sola.

## Obtención del correo original

- **Gmail**: abre el correo, menú ⋮, *Descargar mensaje* (o *Mostrar original* para copiarlo).
- **Outlook en la web**: menú …, *Ver*, *Ver origen del mensaje*.
- **Thunderbird**: `Ctrl+U`, o *Archivo > Guardar como*.
- **Mail de Apple**: *Visualización > Mensaje > Código fuente original*.

Hace falta el correo entero, con las cabeceras: solo el texto no basta.

## Arquitectura

```text
js/
├── mail.js      parser de .eml: cabeceras, RFC 2047, parámetros RFC 2231, MIME, base64 y quoted-printable
├── links.js     enlaces del HTML, sin llegar a interpretarlo
├── domains.js   punycode (RFC 3492), dominios parecidos, marcas
├── analyze.js   las comprobaciones y la puntuación
├── qr.js        códigos QR de las imágenes del correo (jsQR en js/vendor/)
├── batch.js     resumen de muchos correos, CSV y Markdown
├── folder.js    carpeta de .eml en la página
├── redirects.js el destino de los enlaces que pasan por otra web
├── online.js    consultas de red del modo completo (RDAP, DNS, acortadores)
├── settings.js  modo privado o completo
└── app.js       la página
```

Decisiones de diseño:

- **El HTML del correo no se muestra nunca.** Los enlaces se sacan con expresiones
  regulares y todo lo que se pinta va con `textContent`. Hay una prueba que falla si
  alguien usa `innerHTML` o parecidos en el proyecto. Además la página lleva una
  Content-Security-Policy que no deja cargar scripts de fuera ni enviar formularios. Las
  conexiones (`connect-src https:`) existen solo para el modo completo: una prueba falla si
  algo fuera de `js/online.js` hace una petición, y en modo privado no sale ninguna.
- **El parser trabaja sobre bytes.** Un correo puede mezclar UTF-8, ISO-8859-1 y
  Windows-1252 en distintas partes. Se guarda todo como bytes y cada parte se
  descodifica con su juego de caracteres al final; si no, las tildes salen rotas.
- **Punycode hecho a mano.** El navegador convierte los dominios internacionales a
  punycode, pero no trae nada para deshacerlo. Las pruebas usan vectores sacados del
  códec de Python.
- **Dominios "parecidos".** Cada dominio se reduce a un "esqueleto" (cirílico y griego a
  latino, `0` a `o`, `rn` a `m`...) y se compara con el de las marcas y con el de los
  destinatarios. Para errores de una letra se usa la distancia de Levenshtein, con una
  lista de excepciones para palabras normales ("finance" no intenta parecer "binance").

## Limitaciones

- No comprueba las firmas DKIM. SPF y DMARC solo se leen del DNS en modo completo; en
  modo privado se fía de lo que puso tu proveedor.
- No mira dentro de los comprimidos ni analiza los adjuntos. De las imágenes solo busca QR
  (no lee el texto de una imagen) y no abre PDF. El aviso de Gmail de la extensión no busca QR:
  eso se ve al abrir el análisis completo.
- Las listas negras son solo el DNS de seguridad de Cloudflare: Spamhaus y SURBL bloquean
  los resolutores públicos, así que no se pueden usar desde el navegador.
- La lista de marcas es corta (bancos, paquetería y servicios que más se suplantan en
  España) y el "dominio registrado" es una aproximación sin la Public Suffix List.
- Que no salga nada no quiere decir que el correo sea seguro. Un correo bien hecho desde
  una cuenta robada puede pasar todas estas comprobaciones.
- La extensión solo pone el aviso sola en Gmail. En Outlook, Yahoo y los demás hay que
  copiar el código fuente y pegarlo en el analizador (el icono de la extensión).
- Un enlace acortado (bit.ly y compañía) solo se puede seguir en la extensión y en modo
  completo; en la web no, porque el navegador no deja ver adónde redirige.
- La extensión es para Chrome, Edge y los navegadores basados en Chromium. Para Firefox
  habría que adaptarla.

## Desarrollo

No hay nada que instalar. Para abrirlo en local hace falta un servidor (los módulos de
JavaScript no funcionan abriendo el archivo con doble clic):

```bash
python3 -m http.server 8000 --bind 127.0.0.1     # y abrir http://localhost:8000
```

Las pruebas usan el runner que trae Node (20 o superior):

```bash
npm test
```

Para publicarlo en GitHub Pages: *Settings > Pages > Deploy from a branch*, rama
`main` y carpeta `/ (root)`.

Lo que la hace instalable son tres archivos: `manifest.webmanifest` (nombre, iconos y
`file_handlers`, que es lo que la pone en *Abrir con* para los `.eml`), `sw.js` (guarda
la página para usarla sin conexión) y los iconos de `icons/`. Si se añade un archivo a
la página, hay que meterlo en la lista de `sw.js`; hay una prueba que lo vigila.

### Compilación de la extensión

```bash
npm run build:extension     # deja la extensión en dist/extension y el .zip en dist/
```

La extensión es la misma página (`index.html`, `css/`, `js/`) más lo que va en
`extension/`, con la misma estructura de carpetas, así que no hay código repetido:

```text
extension/
├── manifest.json   permisos, el script de Gmail y la parte de fondo (Manifest V3)
├── background.js   el icono, el menú del clic derecho y el análisis de los correos de Gmail
└── gmail.js        lee el correo de "Mostrar original" y pone el aviso encima
```

`gmail.js` no depende de cómo llama Gmail a sus elementos, que cambia sin avisar: coge el
bloque de texto más largo de la página que empieza con cabeceras de correo. El aviso va
en un *shadow root* para que los estilos de Gmail no lo toquen, y todo se pinta con
`textContent`, como en la página.

El `.zip` lo hace `scripts/build-extension.mjs` sin ninguna dependencia (el formato ZIP a
mano, con `zlib` de Node para comprimir). Con cada cambio lo monta GitHub Actions; para
publicarlo en Releases, *Actions > Extensión > Run workflow* con *Publicar* marcado.

## Licencia

[MIT](LICENSE)
