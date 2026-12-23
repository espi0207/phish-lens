**Qué hay de nuevo en la 1.1.4**

Corrección de seguridad: conviene actualizar.

- Una comilla suelta en el HTML escondía los enlaces: el correo salía «sin enlaces» aunque el navegador los enseñara. Ahora
  las etiquetas, las comillas y los comentarios se leen como lo hace un navegador.
- Un correo preparado a propósito (miles de `<` seguidos, por ejemplo) dejaba colgado el análisis. Ya no.
- También lee los enlaces de los comentarios que solo enseña Outlook.

De la 1.1.3: reconoce una marca disfrazada y con algo pegado (`paypa1-soporte.com`) y los cebos de «tu contraseña caduca»
y «tu buzón está lleno».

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
