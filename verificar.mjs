/*
  Comprueba un archivo sin usar sedidel.com. Necesita Node 24.7 o más reciente y no instala nada.

    node verificar.mjs documento.pdf
*/
import { createHash, createPublicKey, verify } from "node:crypto";
import { createReadStream, readFileSync, readdirSync } from "node:fs";

const aqui = (r) => new URL(r, import.meta.url), b64 = (t) => Buffer.from(t, "base64url");
const archivo = process.argv[2];
if (!archivo) { console.error("Escribe qué archivo: node verificar.mjs documento.pdf"); process.exit(2); }

const h = createHash("sha256");
for await (const parte of createReadStream(archivo)) h.update(parte);
const sha256 = h.digest("hex"), llaves = JSON.parse(readFileSync(aqui("llaves.json"), "utf8"));

/** El texto firmado, si las dos firmas son buenas. */
function leer(nombre) {
  const t = readFileSync(aqui(`documentos/${nombre}`), "utf8"), m = /^([\s\S]*?\n)\np256 (\S+)\nml-dsa-65 (\S+)\n*$/.exec(t);
  if (!m) return null;
  const dato = Object.fromEntries(m[1].trim().split("\n").slice(1).map((r) => r.split(" "))), llave = llaves.find((l) => l.id === dato.llave);
  if (!llave) return null;
  const p = b64(llave.p256), q = b64(llave.mldsa65);
  if (createHash("sha256").update(p).update(q).digest("hex").slice(0, 16) !== llave.id) return null;
  const clasica = createPublicKey({ format: "jwk", key: { kty: "EC", crv: "P-256", x: p.subarray(1, 33).toString("base64url"), y: p.subarray(33).toString("base64url") } });
  // Lo que va antes de una llave ML-DSA-65 en el formato SPKI.
  const cuantica = createPublicKey({ format: "der", type: "spki", key: Buffer.concat([Buffer.from("308207b2300b0609608648016503040312038207a100", "hex"), q]) });
  const texto = Buffer.from(m[1]);
  if (!verify("sha256", texto, { key: clasica, dsaEncoding: "ieee-p1363" }, b64(m[2])) || !verify(null, texto, cuantica, b64(m[3]))) return null;
  return { ...dato, tipo: m[1].split("\n")[0], llaveAnulada: llave.anulada };
}

const nombres = readdirSync(aqui("documentos/")), suyos = nombres.filter((n) => n.includes(`-${sha256}-`));
if (!suyos.length) { console.log(`No está en el registro.\n${sha256}`); process.exit(1); }
let bien = false;
for (const codigo of new Set(suyos.map((n) => n.slice(0, 8)))) {
  // Todo lo que hay de ese código tiene que estar bien firmado y decir lo mismo que su nombre.
  const todas = nombres.filter((n) => n.startsWith(`${codigo}-`)).map((n) => {
    const c = leer(n), [, que] = n.split("-"), anula = c?.tipo === "sedidel.com anulacion 1";
    return c && c.codigo === codigo && (anula ? que === "anulado" : c.tipo === "sedidel.com documento 1" && que === c.sha256) ? { ...c, anula } : null;
  });
  const suyas = todas.filter((c) => c && !c.anula && c.sha256 === sha256), vigente = suyas.find((c) => !c.llaveAnulada);
  if (todas.some((c) => c?.anula)) console.log(`${codigo}: anulado.`);
  else if (todas.includes(null)) console.log(`${codigo}: hay una firma que no es buena.`);
  else if (!vigente) console.log(`${codigo}: firmado con una llave anulada el ${suyas[0].llaveAnulada}.`);
  else { bien = true; console.log(`${codigo}: auténtico. Firmado el ${vigente.fecha}.`); }
}
process.exit(bien ? 0 : 1);
