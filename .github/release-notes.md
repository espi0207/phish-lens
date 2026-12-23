**Qué hay de nuevo en la 1.1.2**

- Más fácil de leer: los avisos de gravedad, los enlaces y los botones tienen más contraste, en claro y en oscuro.
- La tabla de enlaces se maneja con el teclado y la entienden los lectores de pantalla.
- La descarga lleva un certificado firmado de que sale de este código y nadie la ha cambiado.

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
