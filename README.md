# Registro de documentos de Sebastián Díaz

Aquí está la constancia de cada archivo que he firmado. Para comprobar uno, lo más fácil es soltarlo en
[sedidel.com/verificar](https://sedidel.com/verificar): dice si es mío y si alguien lo cambió después. El archivo no se
sube, se revisa en el navegador.

El registro no dice de qué trata cada documento, para quién es ni cuánto vale.

## Comprobarlo sin mi web

Con [Node](https://nodejs.org) 24.7 o más reciente, descarga este repositorio y corre:

```bash
node verificar.mjs documento.pdf
```

## Qué hay en cada constancia

Los archivos de `documentos/` se llaman `código-huella-llave.txt`. Si anulo un documento, se añade otro que dice `anulado`
en el lugar de la huella. Así es uno por dentro:

```text
sedidel.com documento 1
codigo K7M3Q9PT
fecha 2026-12-30T20:15:00Z
sha256 la huella del archivo
resumen la huella de los datos que lleva el QR, o un guion si no lleva
llave los primeros 16 caracteres de la huella de mis llaves públicas

p256 la firma ECDSA con P-256 y SHA-256
ml-dsa-65 la firma ML-DSA-65 (FIPS 204)
```

Las dos firmas son de los seis primeros renglones, con el salto de línea del último. Van en base64url. Las llaves públicas
están en `llaves.json`, que es igual al que usa la web. Si una tiene `anulada`, lo que se firmó con ella ya no vale.

Es una firma electrónica, no una firma digital certificada por una entidad acreditada. La fecha es la del computador con el
que firmé.
