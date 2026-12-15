// StealthForwarder x EIP-8151 matrix on a real client (hegota-devnet-0). READ ONLY: eth_call with state overrides,
// no transaction, no deploy, no faucet. Technique from mortezashojaei/pqai-signature-paths (run.mjs): inject runtime
// code per call, and get runtime code by eth_call without "to" so the constructor runs on the target chain.
//
// Usage (repo root, after "forge build --offline"):
//   cd client && npm ci && npx tsx devnet/matrix.mjs [--block N] [--rpc URL] [--out ../devnet/RESULTS.md]
import { readFileSync, writeFileSync, mkdirSync } from "node:fs";
import { execFileSync } from "node:child_process";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import {
  concat, decodeAbiParameters, encodeAbiParameters, encodeFunctionData, keccak256, numberToHex, pad, toBytes, toHex,
  parseAbi, getAddress, hexToBigInt,
} from "viem";
import { privateKeyToAccount, sign } from "viem/accounts";
import { classifySignerCode, ecrecoverAllowed } from "../src/signerClass.ts";

const HERE = dirname(fileURLToPath(import.meta.url));
const ROOT = resolve(HERE, "../..");
const arg = (n, d) => { const i = process.argv.indexOf(n); return i > 0 ? process.argv[i + 1] : d; };
const RPC = arg("--rpc", "https://rpc.hegota-devnet-0.ethpandaops.io");
const MAINNET_RPC = process.env.MAINNET_RPC ?? "https://ethereum-rpc.publicnode.com";
const OUT = resolve(HERE, arg("--out", "../../devnet/RESULTS.md"));
const FORGE = process.env.FORGE ?? (process.env.HOME + "/.foundry/bin/forge");

async function rpc(url, method, params) {
  const res = await fetch(url, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }) });
  const j = await res.json();
  if (j.error) { const e = new Error(j.error.message); e.data = j.error.data; e.code = j.error.code; throw e; }
  return j.result;
}

// ---------------------------------------------------------------- chain context (pinned block)
const clientVersion = await rpc(RPC, "web3_clientVersion", []);
const chainId = BigInt(await rpc(RPC, "eth_chainId", []));
const head = Number(BigInt(await rpc(RPC, "eth_blockNumber", [])));
const blockNo = Number(arg("--block", String(head - 64)));
const TAG = numberToHex(blockNo);
const blk = await rpc(RPC, "eth_getBlockByNumber", [TAG, false]);

const art = (file, name) => JSON.parse(readFileSync(resolve(ROOT, "out", file, name + ".json"), "utf8"));
const A = {
  params: art("RelayerParams.sol", "RelayerParams"),
  fwd: art("StealthForwarder.sol", "StealthForwarder"),
  dlg: art("StealthDelegate.sol", "StealthDelegate"),
  eph: art("TestTokens.sol", "TestEPH"),
  plain: art("TestTokens.sol", "TestPlain"),
  pq: art("DevnetMatrixMocks.sol", "MatrixPQAccount"),
  ecdsa1271: art("DevnetMatrixMocks.sol", "MatrixECDSA1271"),
  driver: art("DevnetMatrixMocks.sol", "MatrixDriver"),
  probe: art("DevnetMatrixMocks.sol", "MatrixProbe"),
};

// public Foundry dev keys and fixed labels. Never real funds.
const relayer = privateKeyToAccount("0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d");
const stealthAcc = privateKeyToAccount(pad("0xa11ce", { size: 32 }));
const authorizer = privateKeyToAccount(pad("0xd00d", { size: 32 }));
const RECIPIENT = "0x000000000000000000000000000000000000bEEF";
const AD = {
  eph: "0x00000000000000000000000000000000000a0001", plain: "0x00000000000000000000000000000000000a0002",
  params: "0x00000000000000000000000000000000000b0002", fwd: "0x00000000000000000000000000000000000b0001",
  dlg: "0x00000000000000000000000000000000000b0003", pq: "0x00000000000000000000000000000000000d0001",
  ecdsa1271: "0x00000000000000000000000000000000000d0002", driver: "0x00000000000000000000000000000000000f0001",
  probe: "0x00000000000000000000000000000000000f0002", permit2: "0x000000000022D473030F116dDEE9F6B43aC78BA3",
};
const DEADLINE = 4102444800n; // 2100-01-01, fixed so the run is deterministic

const runtimeCode = (a, args = "0x") => rpc(RPC, "eth_call", [{ data: concat([a.bytecode.object, args]) }, TAG]);
const e = (types, values) => encodeAbiParameters(types.map((t) => ({ type: t })), values);
const code = {};
code.params = await runtimeCode(A.params, e(["address","address","uint256","uint256","bool","address"], [relayer.address, RECIPIENT, 172800n, 2592000n, false, relayer.address]));
code.fwd = await runtimeCode(A.fwd, e(["address","address","address"], [AD.params, AD.permit2, relayer.address]));
code.dlg = await runtimeCode(A.dlg, e(["address"], [AD.fwd]));
code.eph = await runtimeCode(A.eph);
code.plain = await runtimeCode(A.plain);
code.pq = await runtimeCode(A.pq, e(["address"], [authorizer.address]));
code.ecdsa1271 = await runtimeCode(A.ecdsa1271);
code.driver = await runtimeCode(A.driver);
code.probe = await runtimeCode(A.probe);
let permit2Src = "mainnet 0x000000000022D473030F116dDEE9F6B43aC78BA3";
try { code.permit2 = await rpc(MAINNET_RPC, "eth_getCode", [AD.permit2, "latest"]); if (!code.permit2 || code.permit2 === "0x") throw 0; }
catch { code.permit2 = await runtimeCode(art("Permit2.sol", "Permit2")); permit2Src = "compiled from lib/permit2 (mainnet fetch failed)"; }

// ---------------------------------------------------------------- storage helpers (solmate ERC20: balanceOf slot 3, allowance slot 4, nonces slot 5)
const word = (n) => numberToHex(n, { size: 32 });
const mapSlot = (key, slot) => keccak256(e(["address","uint256"], [key, slot]));
const allowSlot = (owner, spender) => keccak256(e(["address","bytes32"], [spender, mapSlot(owner, 4n)]));
const MAX = 2n ** 256n - 1n;

function overrides(stealthCode, { tokenAmount }) {
  const o = {
    [AD.params]: { code: code.params, stateDiff: { [keccak256(e(["uint256","uint256"], [7n, 5n]))]: word(300n) } }, /* _values[MAX_FEE_BPS] = 300: storage is not part of runtime code */ [AD.fwd]: { code: code.fwd }, [AD.dlg]: { code: code.dlg },
    [AD.eph]: { code: code.eph, stateDiff: { [mapSlot(stealthAcc.address, 3n)]: word(tokenAmount * 10n), [allowSlot(stealthAcc.address, AD.permit2)]: word(MAX) } },
    [AD.plain]: { code: code.plain, stateDiff: { [mapSlot(stealthAcc.address, 3n)]: word(tokenAmount * 10n) } },
    [AD.pq]: { code: code.pq }, [AD.ecdsa1271]: { code: code.ecdsa1271 }, [AD.driver]: { code: code.driver },
    [AD.probe]: { code: code.probe }, [AD.permit2]: { code: code.permit2 },
  };
  if (stealthCode) o[stealthAcc.address] = { code: stealthCode };
  return o;
}

// ---------------------------------------------------------------- outcome decoding
const ERRS = {};
for (const s of ["SignerCodeRestricted(address)","BadSigner()","DelegateFailed()","BadSignature()","InvalidContractSignature()","InvalidSigner()","InvalidSignature()","InvalidVouchAuthorization()","VouchAuthorizationExpired(uint256)","TransferFailed(address)","OneWithdrawalPerTx()","AlreadyExecuted()"]) ERRS[keccak256(toBytes(s)).slice(0, 10)] = s.split("(")[0];
function outcome(err) {
  const d = err.data;
  if (typeof d === "string" && d.length >= 10) {
    const sel = d.slice(0, 10);
    if (sel === "0x08c379a0") return 'reverts: Error("' + decodeAbiParameters([{ type: "string" }], "0x" + d.slice(10))[0] + '")';
    if (sel === "0x4e487b71") return "reverts: Panic(0x" + hexToBigInt("0x" + d.slice(10)).toString(16) + ")";
    return "reverts: " + (ERRS[sel] ?? sel);
  }
  if (/revert/i.test(err.message)) return "reverts: empty data";
  return "error: " + err.message;
}
async function call(to, data, st, from = relayer.address) {
  try { await rpc(RPC, "eth_call", [{ from, to, data, gas: "0x7a1200" }, TAG, st]); return "settles"; }
  catch (err) { return outcome(err); }
}
const view = (to, data, st) => rpc(RPC, "eth_call", [{ from: relayer.address, to, data }, TAG, st]);

// ---------------------------------------------------------------- abis
const fwdAbi = A.fwd.abi;
const sponsor = { integrator: "0x0000000000000000000000000000000000000000", maxChargeWei: 0n, maxGasPrice: 0n, payIn: 0, deadline: 0n, signature: "0x" };
const rawSig = (s) => concat([s.r, s.s, numberToHex(Number(s.v ?? 27n + BigInt(s.yParity)), { size: 1 })]);
const parts = (s) => ({ v: Number(s.v ?? 27n + BigInt(s.yParity)), r: s.r, s: s.s });
const signRaw = async (key, hash) => sign({ hash, privateKey: key, to: "object" });
const STEALTH_KEY = pad("0xa11ce", { size: 32 });
const AUTH_KEY = pad("0xd00d", { size: 32 });

// ---------------------------------------------------------------- build one withdrawal for (mode, stealth code)
const MODES = ["PERMIT", "PERMIT2", "DELEGATE"];
async function build(mode, st, sigKind) {
  const isPlain = mode === "DELEGATE";
  const token = isPlain ? AD.plain : AD.eph;
  const amount = isPlain ? 100_000_000n : 10n ** 18n;
  const maxFee = amount / 100n;
  const w = { stealth: stealthAcc.address, token, amount, recipient: RECIPIENT, maxFee, nonce: 1n, notBefore: 0n, deadline: DEADLINE, exclusiveRelayer: "0x0000000000000000000000000000000000000000", exclusiveUntil: 0n };
  const digest = await view(AD.fwd, encodeFunctionData({ abi: fwdAbi, functionName: "hashWithdrawal", args: [w] }), st);
  const wsig = await signRaw(STEALTH_KEY, digest);
  const pull = { mode: MODES.indexOf(mode), permitDeadline: 0n, v: 0, r: pad("0x", { size: 32 }), s: pad("0x", { size: 32 }), permit2Nonce: 0n, permit2Deadline: 0n, permit2Signature: "0x" };
  const vouchInputs = [{ hash: digest, ...parts(wsig) }];
  let permitDigest;
  if (mode === "PERMIT") {
    const sep = await view(AD.eph, "0x3644e515", st); // DOMAIN_SEPARATOR()
    const sh = keccak256(e(["bytes32","address","address","uint256","uint256","uint256"], [keccak256(toBytes("Permit(address owner,address spender,uint256 value,uint256 nonce,uint256 deadline)")), stealthAcc.address, AD.fwd, amount, 0n, DEADLINE]));
    permitDigest = keccak256(concat(["0x1901", sep, sh]));
    const ps = await signRaw(STEALTH_KEY, permitDigest);
    pull.permitDeadline = DEADLINE; Object.assign(pull, parts(ps));
    vouchInputs.push({ hash: permitDigest, ...parts(ps) });
  } else if (mode === "PERMIT2") {
    const tp = keccak256(toBytes("TokenPermissions(address token,uint256 amount)"));
    const h0 = keccak256(e(["bytes32","address","uint256"], [tp, token, amount]));
    const h1 = keccak256(e(["bytes32","address","uint256"], [tp, token, maxFee]));
    const sh = keccak256(e(["bytes32","bytes32","address","uint256","uint256"], [keccak256(toBytes("PermitBatchTransferFrom(TokenPermissions[] permitted,address spender,uint256 nonce,uint256 deadline)TokenPermissions(address token,uint256 amount)")), keccak256(concat([h0, h1])), AD.fwd, 7n, DEADLINE]));
    const sep = await view(AD.permit2, "0x3644e515", st);
    permitDigest = keccak256(concat(["0x1901", sep, sh]));
    // the signature the payer can produce: stealth ECDSA key, or the wallet's own key (stand-in for a PQ signature) once migrated
    const ps = await signRaw(sigKind === "wallet" ? AUTH_KEY : STEALTH_KEY, permitDigest);
    pull.permit2Nonce = 7n; pull.permit2Deadline = DEADLINE; pull.permit2Signature = rawSig(ps);
  }
  const data = encodeFunctionData({ abi: fwdAbi, functionName: "withdraw", args: [w, rawSig(wsig), pull, maxFee, sponsor] });
  return { data, vouchInputs, digest, permitDigest, amount };
}

// ---------------------------------------------------------------- account states
const STATES = [
  { id: "EOA", code: undefined, sig: "ecdsa" },
  { id: "7702 0xef0100", code: concat(["0xef0100", AD.dlg]), sig: "ecdsa" },
  { id: "7851 0xef0101", code: concat(["0xef0101", AD.pq]), sig: "wallet" },
  { id: "smart account", code: code.ecdsa1271, sig: "ecdsa" },
];
const SUPP_7702_1271 = { id: "7702 0xef0100, ECDSA-1271 delegate", code: concat(["0xef0100", AD.ecdsa1271]), sig: "ecdsa" };

const cells = {};
for (const mode of MODES) for (const s of STATES) {
  const o = overrides(s.code, { tokenAmount: mode === "DELEGATE" ? 100_000_000n : 10n ** 18n });
  const b = await build(mode, o, s.sig);
  cells[mode + "|" + s.id] = await call(AD.fwd, b.data, o);
}
const supp = {};
for (const mode of ["PERMIT", "PERMIT2"]) {
  const o = overrides(SUPP_7702_1271.code, { tokenAmount: 10n ** 18n });
  const b = await build(mode, o, "ecdsa");
  supp[mode] = await call(AD.fwd, b.data, o);
}

// ---------------------------------------------------------------- vouch rows (0xef0101 + relayable-vouches account, one relayer tx through MatrixDriver)
const vouchAbi = parseAbi(["function vouch((bytes32 hash,uint8 v,bytes32 r,bytes32 s)[] vouches,uint256 deadline,bytes authorization)", "function vouchAuthorizationHash((bytes32 hash,uint8 v,bytes32 r,bytes32 s)[] vouches,uint256 deadline) view returns (bytes32)"]);
const driverAbi = A.driver.abi;
const migratedCode = concat(["0xef0101", AD.pq]);
async function vouchRun(mode, pick, authKey = AUTH_KEY, deadline = DEADLINE) {
  const o = overrides(migratedCode, { tokenAmount: 10n ** 18n });
  const b = await build(mode, o, "wallet");
  const vouches = pick(b.vouchInputs); if (process.env.DBG) console.error(mode, JSON.stringify(b.vouchInputs, (k, v) => typeof v === "bigint" ? String(v) : v));
  const ah = await view(stealthAcc.address, encodeFunctionData({ abi: vouchAbi, functionName: "vouchAuthorizationHash", args: [vouches, deadline] }), o);
  const auth = rawSig(await signRaw(authKey, ah));
  const vdata = encodeFunctionData({ abi: vouchAbi, functionName: "vouch", args: [vouches, deadline, auth] });
  const data = encodeFunctionData({ abi: driverAbi, functionName: "run", args: [stealthAcc.address, vdata, AD.fwd, b.data] });
  return call(AD.driver, data, o);
}
const vouchRows = [
  ["vouch(withdrawal sig, permit sig), then PERMIT withdraw", await vouchRun("PERMIT", (v) => v)],
  ["control: vouch only the permit sig, then PERMIT withdraw", await vouchRun("PERMIT", (v) => [v[1]])],
  ["control: vouch only the withdrawal sig, then PERMIT withdraw", await vouchRun("PERMIT", (v) => [v[0]])],
  ["control: vouch authorized by a key the account does not accept", await vouchRun("PERMIT", (v) => v, pad("0xbad", { size: 32 }))],
  ["control: vouch with an expired deadline", await vouchRun("PERMIT", (v) => v, AUTH_KEY, 1n)],
  ["extra: vouch(withdrawal sig), then PERMIT2 with the wallet's ERC-1271 signature", await vouchRun("PERMIT2", (v) => [v[0]])],
];

// ---------------------------------------------------------------- signerClass.ts vs the client's own ecrecover
const probeAbi = A.probe.abi;
const probeRows = [];
{
  const hash = keccak256(toBytes("probe"));
  const sg = await signRaw(STEALTH_KEY, hash);
  for (const s of STATES) {
    const o = overrides(s.code, { tokenAmount: 1n });
    // eth_call from the stealth address is not needed: the probe asks the client to recover the stealth key's signature
    const raw = await view(AD.probe, encodeFunctionData({ abi: probeAbi, functionName: "recover", args: [hash, Number(sg.v ?? 27n + BigInt(sg.yParity)), sg.r, sg.s] }), o);
    const rec = getAddress("0x" + raw.slice(26));
    const cls = classifySignerCode(s.code);
    const allowedOnClient = rec === stealthAcc.address;
    probeRows.push({ state: s.id, cls, predicted: ecrecoverAllowed(cls), onClient: allowedOnClient, rec: rec === stealthAcc.address ? "stealth address" : rec });
  }
}

// ---------------------------------------------------------------- local revm reference
let local = {}, localNote = "";
try {
  const out = execFileSync(FORGE, ["test", "--offline", "--match-contract", "DevnetMatrixRefTest", "-vv"], { cwd: ROOT, encoding: "utf8", stdio: ["ignore", "pipe", "ignore"] });
  for (const l of out.split("\n")) { const m = l.match(/CELL\|([^|]+)\|([^|]+)\|(.*)$/); if (m) local[m[1] + "|" + m[2]] = m[3].trim().replace(/Panic\(0x0*([0-9a-f]+)\)/, "Panic(0x$1)"); }
} catch (err) { localNote = "forge not run: " + String(err.message).split("\n")[0]; }
const diffs = [];
for (const k of Object.keys(cells)) if (local[k] !== undefined && local[k] !== cells[k]) diffs.push([k, local[k], cells[k]]);

// ---------------------------------------------------------------- pins
const sh = (args) => execFileSync("git", args, { cwd: ROOT, encoding: "utf8" }).trim();
const subs = sh(["ls-tree", "HEAD", "lib/forge-std", "lib/permit2", "lib/solmate"]).split("\n").map((l) => { const [, , h, p] = l.split(/\s+/); return p + " " + h.slice(0, 12); });
const hashes = Object.fromEntries(Object.entries(code).map(([k, v]) => [k, keccak256(v).slice(0, 18)]));

// ---------------------------------------------------------------- RESULTS.md
const shortModes = { PERMIT: "PERMIT (EIP-2612, solmate token)", PERMIT2: "PERMIT2 (batch signature transfer)", DELEGATE: "DELEGATE (7702 StealthDelegate)" };
const table = (hdr, rows) => ["| " + hdr.join(" | ") + " |", "| " + hdr.map(() => "---").join(" | ") + " |", ...rows.map((r) => "| " + r.join(" | ") + " |")].join("\n");
let md = "# StealthForwarder x EIP-8151 on hegota-devnet-0\n\n";
md += "Read only: every cell is one \u0060eth_call\u0060 with state overrides against the devnet client. No transaction, no deploy, no faucet. Runtime code is injected per call and obtained with \u0060eth_call\u0060 without \u0060to\u0060, so immutables are right for this chain (technique: mortezashojaei/pqai-signature-paths).\n\n";
md += table(["", ""], [["RPC", RPC], ["Chain id", String(chainId)], ["Client", "\u0060" + clientVersion + "\u0060"], ["Block (pinned)", blockNo + " (" + blk.hash.slice(0, 18) + "..., timestamp " + parseInt(blk.timestamp, 16) + ")"], ["Permit2 code", permit2Src + ", code hash " + hashes.permit2]]) + "\n\n";
md += "## Matrix: StealthForwarder.withdraw, three pull modes x four stealth account states\n\n";
md += "The stealth key signs the Withdrawal; the relayer sends it with fee 1% of the amount. Migrated payers present the wallet's own signature where the mode takes one (PERMIT2), ECDSA elsewhere.\n\n";
md += table(["Pull mode", ...STATES.map((s) => s.id)], MODES.map((m) => [shortModes[m], ...STATES.map((s) => cells[m + "|" + s.id])])) + "\n\n";
md += "Reading it: the forwarder verifies the Withdrawal with ecrecover first. EIP-8151 returns nothing for a recovered account that holds contract code or 0xef0101, so every mode ends in \u0060SignerCodeRestricted\u0060 for those two states, before any token logic runs. DELEGATE on a plain EOA has no code to call and PERMIT2 on 0xef0100 routes to ERC-1271 on StealthDelegate, which has none; both are product limits, not client behaviour.\n\n";
md += "Supplementary, 7702 with an ECDSA-1271 delegate (the shape in thread 30787):\n\n" + table(["Pull mode", SUPP_7702_1271.id], Object.entries(supp).map(([m, v]) => [shortModes[m], v])) + "\n\n";
md += "## Relayable vouch() before PERMIT (0xef0101 payer, vouch per relayable-vouches, EIP-712 with deadline, TSTORE vouch per EIP-8151)\n\n";
md += "One relayer transaction through a batch contract: \u0060vouch(...)\u0060 on the payer, then \u0060withdraw\u0060. Two ecrecover inputs matter: the Withdrawal signature (forwarder) and the permit signature (token).\n\n";
md += table(["Calls", "Result"], vouchRows.map((r) => [r[0], r[1]])) + "\n\n";
md += "A vouch is bound to the exact (hash, v, r, s). With only the Withdrawal vouched, the token permit is swallowed by the forwarder's try/catch and the pull then fails with \u0060TransferFailed\u0060; with only the permit vouched, the forwarder's own check fails first.\n\n";
md += "## Agreement with the local revm reference (test/DevnetMatrixRef.t.sol, harness of test/Eip8151.t.sol)\n\n";
md += localNote ? localNote + "\n\n" : (Object.keys(local).length === 12 ? (diffs.length ? "Differences:\n\n" + table(["Cell", "local", "devnet"], diffs) : "All 12 cells match the local result.") : "Local run returned " + Object.keys(local).length + " cells, expected 12.") + "\n\n";
md += "## client/src/signerClass.ts vs the client's own ecrecover\n\n";
md += table(["State", "signerClass", "ecrecoverAllowed (predicted)", "devnet ecrecover returns the stealth address", "Agrees"], probeRows.map((r) => [r.state, r.cls, String(r.predicted), String(r.onClient) + (r.onClient ? "" : " (" + r.rec + ")"), r.predicted === r.onClient ? "yes" : "NO"])) + "\n\n";
md += "## Pins\n\n- eph-relay base: " + sh(["rev-parse", "--short=12", "8090a18"]) + " (public mainnet-kit; this repo overlays test/DevnetMatrixRef.t.sol, test/mocks/DevnetMatrixMocks.sol and client/devnet on top of it, see reproduce.sh)\n";
md += "- submodules: " + subs.join(", ") + "\n- mortezashojaei/pqai-signature-paths 7fb5b17a3104 (technique), mortezashojaei/relayable-vouches ba7cf71603d4 (src/RelayableVouches.sol vendored in test/mocks/vendor/relayable-vouches, CC0-1.0)\n";
md += "- solc 0.8.28, evm prague, optimizer 10000 runs, via_ir\n- injected runtime code hashes: " + Object.entries(hashes).map(([k, v]) => k + " " + v).join(", ") + "\n\n";
md += "## Reproduce\n\n\u0060\u0060\u0060\n./reproduce.sh --block " + blockNo + "\n\u0060\u0060\u0060\n\nTwo runs with the same \u0060--block\u0060 give an identical file. Keys are public Foundry dev keys; nothing here touches real funds.\n";
mkdirSync(dirname(OUT), { recursive: true });
writeFileSync(OUT, md);
writeFileSync(OUT.replace(/\.md$/, ".json"), JSON.stringify({ rpc: RPC, chainId: String(chainId), clientVersion, block: blockNo, blockHash: blk.hash, cells, supp, vouchRows, probeRows, local, diffs }, null, 1) + "\n");
console.log(md);
