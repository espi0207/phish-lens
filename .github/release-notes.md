**Qué hay de nuevo en la 1.1.3**

- Reconoce las dos trampas juntas: una marca disfrazada y con algo pegado, como `paypa1-soporte.com` o
  `c0rreos-envios.es`. Antes veía cada una por separado, pero no la mezcla. También con el dominio de tu empresa.
- Reconoce los cebos de «tu contraseña caduca» y «tu buzón está lleno», en español, catalán e inglés.

**Extensión para Chrome y Edge.** Hasta que esté en la tienda, se instala así:

1. Descarga `phish-lens-extension.zip` (aquí abajo) y descomprímelo en una carpeta que no
   vayas a borrar.
2. Abre `chrome://extensions` (en Edge, `edge://extensions`) y activa el **Modo de
   desarrollador**.
3. Pulsa **Cargar descomprimida** y elige esa carpeta.

Con eso sale el icono de phish-lens junto a la barra de direcciones. La extensión no se
conecta a ningún sitio: el análisis se hace en tu navegador.

Para comprobar el certificado, con [GitHub CLI](https://cli.github.com) 2.49 o posterior:
`gh attestation verify phish-lens-extension.zip -R espi0207/phish-lens`
