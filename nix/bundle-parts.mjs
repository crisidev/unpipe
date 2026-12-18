// Write the payloads of a kernel bundle's custom sections (the base
// initramfs, the data disk template) to files, so a kernel built here can be
// bundled with the released ones (kernel/tools/bundle.mjs).
//
//   node bundle-parts.mjs <unkernel.wasm> <outdir>
import { readFileSync, writeFileSync } from "node:fs";

const [src, out] = process.argv.slice(2);
const buf = readFileSync(src);
const leb = (pos) => {
  let n = 0, mul = 1, b;
  do {
    b = buf[pos++];
    n += (b & 0x7f) * mul;
    mul *= 128;
  } while (b & 0x80);
  return [n, pos];
};
const want = { "unkernel.initrd": "base.cpio", "unkernel.datadisk": "kwdata.kwsparse.gz", "unkernel.cmdline": "cmdline" };
let pos = 8;
const found = [];
while (pos < buf.length) {
  const id = buf[pos];
  const [size, body] = leb(pos + 1);
  if (id === 0) {
    const [nlen, name] = leb(body);
    const nm = buf.subarray(name, name + nlen).toString();
    if (want[nm]) {
      writeFileSync(`${out}/${want[nm]}`, buf.subarray(name + nlen, body + size));
      found.push(nm);
    }
  }
  pos = body + size;
}
for (const nm of Object.keys(want)) if (!found.includes(nm)) throw new Error(`${src} has no ${nm} section`);
