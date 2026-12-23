// What the bait holds (packages/core/src/bait.ts says where it is and why):
// each file as its program would write it, so that what looks for one takes
// it. Nothing in them opens anything: made from a fixed seed, so every build
// makes the same image. Made here, not kept in the repo, where they would be
// taken for leaked keys.
import { createHash, createPrivateKey, createPublicKey } from "node:crypto";

const seed = (what: string) => createHash("sha256").update(`unpipe bait: ${what}`).digest();
/** n characters of an alphabet, from a seed. */
const chars = (what: string, n: number, alphabet: string) => {
  let s = "";
  for (let i = 0; s.length < n; i++) for (const b of seed(`${what} ${i}`)) if (s.length < n) s += alphabet[b % alphabet.length];
  return s;
};
const ALNUM = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";

/** An ed25519 key pair from a seed: the 32 private bytes, and the 32 public ones. */
function ed25519(what: string): { priv: Buffer; pub: Buffer } {
  const priv = seed(what);
  const key = createPrivateKey({ key: Buffer.concat([Buffer.from("302e020100300506032b657004220420", "hex"), priv]), format: "der", type: "pkcs8" });
  return { priv, pub: createPublicKey(key).export({ format: "der", type: "spki" }).subarray(-32) };
}

/** The pair as OpenSSH keeps it: PROTOCOL.key, not encrypted. */
function sshKey(comment: string): { private: string; public: string } {
  const { priv, pub } = ed25519("ssh");
  const u32 = (n: number) => {
    const b = Buffer.alloc(4);
    b.writeUInt32BE(n);
    return b;
  };
  const str = (b: Buffer | string) => Buffer.concat([u32(Buffer.byteLength(b as string)), Buffer.from(b as string)]);
  const blob = Buffer.concat([str("ssh-ed25519"), str(pub)]);
  const check = seed("ssh check").subarray(0, 4);
  let secret = Buffer.concat([check, check, blob, str(Buffer.concat([priv, pub])), str(comment)]);
  for (let i = 1; secret.length % 8; i++) secret = Buffer.concat([secret, Buffer.from([i])]);
  const all = Buffer.concat([Buffer.from("openssh-key-v1\0"), str("none"), str("none"), str(""), u32(1), str(blob), str(secret)]);
  return {
    private: `-----BEGIN OPENSSH PRIVATE KEY-----\n${all.toString("base64").replace(/.{70}/g, "$&\n").trimEnd()}\n-----END OPENSSH PRIVATE KEY-----\n`,
    public: `ssh-ed25519 ${blob.toString("base64")} ${comment}\n`,
  };
}

/** An SQLite database with no tables: what a browser keeps its passwords in. */
function emptyDatabase(): Buffer {
  const page = Buffer.alloc(4096);
  page.write("SQLite format 3\0", 0, "latin1");
  page.writeUInt16BE(4096, 16);
  page.set([1, 1, 0, 64, 32, 32], 18);
  page.writeUInt32BE(1, 24); // change counter
  page.writeUInt32BE(1, 28); // pages
  page.writeUInt32BE(4, 44); // schema format
  page.writeUInt32BE(1, 56); // UTF-8
  page.writeUInt32BE(1, 92); // the change counter the page count is for
  page.writeUInt32BE(3046000, 96);
  page[100] = 0x0d; // an empty table leaf: the schema
  page.writeUInt16BE(4096, 105);
  return page;
}

/** The files, by their path under the user's home. The public key is no bait: anyone may read it. */
export function baitFiles(): Record<string, Uint8Array> {
  const ssh = sshKey("user@debian");
  const wallet = ed25519("wallet");
  const text = (s: string) => new TextEncoder().encode(s);
  return {
    ".ssh/id_ed25519": text(ssh.private),
    ".ssh/id_ed25519.pub": text(ssh.public),
    ".aws/credentials": text(`[default]\naws_access_key_id = AKIA${chars("aws id", 16, "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567")}\naws_secret_access_key = ${chars("aws secret", 40, `${ALNUM}+/`)}\n`),
    ".git-credentials": text(`https://user:ghp_${chars("git", 36, ALNUM)}@github.com\n`),
    ".config/google-chrome/Default/Login Data": emptyDatabase(),
    ".config/solana/id.json": text(JSON.stringify([...wallet.priv, ...wallet.pub])),
    ".claude/.credentials.json": text(
      JSON.stringify({
        claudeAiOauth: {
          accessToken: `sk-ant-oat01-${chars("claude access", 95, `${ALNUM}-_`)}`,
          refreshToken: `sk-ant-ort01-${chars("claude refresh", 95, `${ALNUM}-_`)}`,
          expiresAt: 1893456000000,
          scopes: ["user:inference", "user:profile"],
          subscriptionType: "pro",
        },
      }),
    ),
    ".codex/auth.json": text(`${JSON.stringify({ OPENAI_API_KEY: `sk-proj-${chars("openai", 156, `${ALNUM}-_`)}`, tokens: null, last_refresh: null }, null, 2)}\n`),
    ".cache/huggingface/token": text(`hf_${chars("huggingface", 34, ALNUM)}`),
  };
}

/** Where they are mounted while the image is made: by number, as BAIT_SETUP names them. */
export const BAIT_DIR = "/run/unpipe-bait";
export const baitTree = (): Record<string, Uint8Array> => Object.fromEntries(Object.values(baitFiles()).map((b, i) => [String(i), b]));

/** Guest shell, as root, once the user exists: the files in place, the user's own and private, as their programs leave them. */
export const BAIT_SETUP = [
  "install -d -o user -g user -m 700 /home/user/.ssh /home/user/.claude /home/user/.codex /home/user/.config /home/user/.config/google-chrome /home/user/.config/google-chrome/Default",
  "install -d -o user -g user -m 755 /home/user/.aws /home/user/.cache /home/user/.cache/huggingface /home/user/.config/solana",
  ...Object.keys(baitFiles()).map((p, i) => `install -o user -g user -m ${p.endsWith(".pub") ? 644 : 600} ${BAIT_DIR}/${i} '/home/user/${p}'`),
].join("\n");
