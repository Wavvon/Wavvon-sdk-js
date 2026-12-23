// The control chain (identity-control.md §4-§7): signed, sequence-numbered,
// hash-linked records that say which controller key acts for an identity id.
// The id is the public half of a one-time genesis key that signs record 0 and
// is then dropped. Every signing-bytes function here is pinned by a vector in
// wire-vectors.json (`control_genesis`, `control_transfer`, `control_recovery`,
// `controller_candidate`); `crates/identity/src/control.rs` is the reference.

import { ed25519 } from "@noble/curves/ed25519.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { bytesToHex, concatBytes, hexToBytes, u32le, u64le, utf8, writeStr } from "./bytes.js";
import type { SubkeyCert } from "./auth.js";
import { WavvonError } from "./errors.js";
import type { RecoveryEvidence } from "./recoveryWire.js";
import { verifyRecoveryEvidence } from "./recoveryWire.js";

export type ControlKind = "genesis" | "transfer" | "recovery";

/** One record of an identity's control chain. `evidence` is not signed; `evidence_hash` binds it. */
export interface ControlRecord {
  identity_id: string;
  sequence: number;
  /** Empty for genesis. */
  prev_hash: string;
  kind: ControlKind;
  controller_pubkey: string;
  /** The master device's own subkey. */
  controller_subkey: string;
  /** Subkeys carried into this era: a transfer carries every live one, a recovery none. */
  carried_subkeys: string[];
  /** Hashes of the signed records carried into this era (home hub list, recovery policy, idle policies). */
  carried_records: string[];
  issued_at: number;
  /** Empty unless `kind` is `recovery`. */
  evidence_hash: string;
  signature: string;
  evidence?: RecoveryEvidence | null;
}

/** A key that signs. The secret stays inside. */
export interface Signer {
  readonly publicKey: string;
  sign(message: Uint8Array): Uint8Array;
}

/** A chain that does not verify, or a record that does not extend it. */
export class ControlChainError extends WavvonError {
  override name = "ControlChainError";
}

/**
 * A hub served a chain whose head is below the one this program has seen: the
 * hub is behind, or hiding newer records. Refused; the hub is flagged.
 */
export class ControlRollbackError extends WavvonError {
  override name = "ControlRollbackError";
  constructor(
    readonly identityId: string,
    readonly pinnedSequence: number,
    readonly servedSequence: number,
    readonly hubUrl?: string,
  ) {
    super(`${hubUrl ?? "a hub"} served control sequence ${servedSequence} for ${identityId}, below the ${pinnedSequence} already seen`);
  }
}

/**
 * Two transfers extend the same head: possible only with a stolen controller
 * key. The conversation with this identity is blocked until the user decides
 * (`acceptControlHead`).
 */
export class IdentityConflictError extends WavvonError {
  override name = "IdentityConflictError";
  constructor(
    readonly identityId: string,
    readonly pinnedHead: string,
    readonly fetchedHead: string,
  ) {
    super(`two control records extend the same head of ${identityId}: an identity conflict`);
  }
}

const HEX64 = /^[0-9a-f]{64}$/;
export const isPubkeyHex = (s: unknown): s is string => typeof s === "string" && HEX64.test(s);

/** A u32 LE count, then each string length-prefixed, sorted (`write_sorted_str_vec`). */
export function writeSortedStrVec(v: readonly string[]): Uint8Array {
  const sorted = [...v].sort(compareStr);
  return concatBytes(u32le(sorted.length), ...sorted.map(writeStr));
}

/** Byte order of UTF-8 strings, which is Rust's `str` order (hex and ASCII compare the same way). */
export function compareStr(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0;
}

/** `SHA-256(signing bytes || signature bytes)`, lowercase hex: how chained and carried records are named. */
export function signedRecordHash(signingBytes: Uint8Array, signatureHex: string): string {
  return bytesToHex(sha256(concatBytes(signingBytes, hexToBytes(signatureHex))));
}

export function verifySig(pubkey: string, message: Uint8Array, signatureHex: string): boolean {
  try {
    return ed25519.verify(hexToBytes(signatureHex), message, hexToBytes(pubkey));
  } catch {
    return false;
  }
}

export const signHex = (signer: Signer, message: Uint8Array): string => bytesToHex(signer.sign(message));

/** A signer over a raw 32-byte Ed25519 seed (hex or bytes). */
export function seedSigner(seed: string | Uint8Array): Signer {
  const secret = typeof seed === "string" ? hexToBytes(seed.trim()) : Uint8Array.from(seed);
  if (secret.length !== 32) throw new TypeError("an Ed25519 seed is 32 bytes");
  return { publicKey: bytesToHex(ed25519.getPublicKey(secret)), sign: (m) => ed25519.sign(m, secret) };
}

type Unsigned = Omit<ControlRecord, "signature" | "evidence">;

export function controlRecordSigningBytes(r: Unsigned): Uint8Array {
  return concatBytes(
    utf8("wavvon/identity-control/v1\0"),
    writeStr(r.identity_id),
    u64le(BigInt(r.sequence)),
    writeStr(r.prev_hash),
    writeStr(r.kind),
    writeStr(r.controller_pubkey),
    writeStr(r.controller_subkey),
    writeSortedStrVec(r.carried_subkeys ?? []),
    writeSortedStrVec(r.carried_records ?? []),
    u64le(BigInt(r.issued_at)),
    writeStr(r.evidence_hash ?? ""),
  );
}

/** The record's hash, the next record's `prev_hash`. */
export function controlRecordHash(r: ControlRecord): string {
  return signedRecordHash(controlRecordSigningBytes(r), r.signature);
}

/** Record 0, signed by the genesis key, whose public half is the identity id. */
export function buildGenesisRecord(genesis: Signer, controllerPubkey: string, controllerSubkey: string, issuedAt: number): ControlRecord {
  const body: Unsigned = {
    identity_id: genesis.publicKey,
    sequence: 0,
    prev_hash: "",
    kind: "genesis",
    controller_pubkey: controllerPubkey,
    controller_subkey: controllerSubkey,
    carried_subkeys: [],
    carried_records: [],
    issued_at: issuedAt,
    evidence_hash: "",
  };
  return { ...body, signature: signHex(genesis, controlRecordSigningBytes(body)) };
}

/**
 * A transfer, signed by the outgoing controller. It carries every live subkey
 * (the old and the new master included) and the hashes of the live home hub
 * list, recovery policy and idle policies.
 */
export function buildTransferRecord(opts: {
  prev: ControlRecord;
  outgoing: Signer;
  newControllerPubkey: string;
  newSubkey: string;
  carriedSubkeys: string[];
  carriedRecords: string[];
  issuedAt: number;
}): ControlRecord {
  const body: Unsigned = {
    identity_id: opts.prev.identity_id,
    sequence: opts.prev.sequence + 1,
    prev_hash: controlRecordHash(opts.prev),
    kind: "transfer",
    controller_pubkey: opts.newControllerPubkey,
    controller_subkey: opts.newSubkey,
    carried_subkeys: [...new Set(opts.carriedSubkeys)],
    carried_records: [...new Set(opts.carriedRecords)],
    issued_at: opts.issuedAt,
    evidence_hash: "",
  };
  return { ...body, signature: signHex(opts.outgoing, controlRecordSigningBytes(body)) };
}

/**
 * A recovery, signed by the incoming controller: it carries the home hub list
 * and policy the request was made against and no subkeys, so every device is
 * unlinked. `evidenceHash` is `recoveryEvidenceHash(evidence)`.
 */
export function buildRecoveryRecord(opts: {
  prev: ControlRecord;
  incoming: Signer;
  newSubkey: string;
  evidence: RecoveryEvidence;
  evidenceHash: string;
  issuedAt: number;
}): ControlRecord {
  const body: Unsigned = {
    identity_id: opts.prev.identity_id,
    sequence: opts.prev.sequence + 1,
    prev_hash: controlRecordHash(opts.prev),
    kind: "recovery",
    controller_pubkey: opts.incoming.publicKey,
    controller_subkey: opts.newSubkey,
    carried_subkeys: [],
    carried_records: [opts.evidence.request.home_hubs_hash, opts.evidence.request.policy_hash],
    issued_at: opts.issuedAt,
    evidence_hash: opts.evidenceHash,
  };
  return { ...body, signature: signHex(opts.incoming, controlRecordSigningBytes(body)), evidence: opts.evidence };
}

/** What the fork rule decides for two records extending the same head. */
export type ForkOutcome = "same" | "keep_first" | "keep_second" | "conflict";

/**
 * The fork rule (identity-control.md §6): a recovery wins over a transfer,
 * the lower record hash decides between two recoveries, and two transfers are
 * an identity conflict. Both must extend the same head.
 */
export function forkWinner(a: ControlRecord, b: ControlRecord): ForkOutcome {
  if (a.identity_id !== b.identity_id || a.sequence !== b.sequence || a.prev_hash !== b.prev_hash) {
    throw new ControlChainError("records do not extend the same head");
  }
  const ha = controlRecordHash(a);
  const hb = controlRecordHash(b);
  if (ha === hb) return "same";
  const recovered = (r: ControlRecord) => r.kind === "recovery";
  if (!recovered(a) && !recovered(b)) return "conflict";
  if (recovered(a) !== recovered(b)) return recovered(a) ? "keep_first" : "keep_second";
  return ha < hb ? "keep_first" : "keep_second";
}

const fail = (msg: string): never => {
  throw new ControlChainError(msg);
};

/** A verified chain: `records[i].sequence === i`. Build one with `verifyControlChain`. */
export class ControlChain {
  private constructor(
    readonly identityId: string,
    private readonly recs: ControlRecord[],
  ) {}

  /** Checks a genesis record against the id it names. */
  static fromGenesis(g: ControlRecord): ControlChain {
    if (
      g.kind !== "genesis" ||
      g.sequence !== 0 ||
      g.prev_hash !== "" ||
      (g.carried_subkeys ?? []).length ||
      (g.carried_records ?? []).length ||
      (g.evidence_hash ?? "") !== "" ||
      g.evidence
    ) {
      fail("malformed genesis record");
    }
    if (!isPubkeyHex(g.identity_id) || !isPubkeyHex(g.controller_pubkey) || !isPubkeyHex(g.controller_subkey)) {
      fail("genesis keys must be 64 lowercase hex characters");
    }
    if (g.controller_pubkey === g.identity_id) fail("the controller key must not be the genesis key");
    if (!verifySig(g.identity_id, controlRecordSigningBytes(g), g.signature)) fail("genesis is not signed by the identity id");
    return new ControlChain(g.identity_id, [normalize(g)]);
  }

  /** Appends the next record after checking it against the head (a recovery's evidence included). */
  async push(rec: ControlRecord): Promise<void> {
    const head = this.head;
    if (rec.identity_id !== this.identityId) fail("record is for another identity");
    if (rec.sequence !== head.sequence + 1) fail(`record ${rec.sequence} does not follow ${head.sequence}`);
    if (rec.prev_hash !== controlRecordHash(head)) fail("prev_hash does not match the head");
    if (!isPubkeyHex(rec.controller_pubkey) || !isPubkeyHex(rec.controller_subkey)) fail("keys must be 64 lowercase hex characters");
    if (this.recs.some((r) => r.controller_pubkey === rec.controller_pubkey)) fail("a controller key is never reused");
    const sb = controlRecordSigningBytes(rec);
    const carried = rec.carried_subkeys ?? [];
    if (rec.kind === "genesis") fail("genesis is only record 0");
    else if (rec.kind === "transfer") {
      if ((rec.evidence_hash ?? "") !== "" || rec.evidence) fail("a transfer carries no evidence");
      if (!verifySig(head.controller_pubkey, sb, rec.signature)) fail("transfer is not signed by the outgoing controller");
      if (!carried.includes(rec.controller_subkey) || !carried.includes(head.controller_subkey)) {
        fail("a transfer keeps the new and the old master device linked");
      }
    } else if (rec.kind === "recovery") {
      if (carried.length) fail("a recovery carries no subkeys");
      if (!verifySig(rec.controller_pubkey, sb, rec.signature)) fail("recovery is not signed by the incoming controller");
      if (!rec.evidence) fail("a recovery needs its evidence");
      await verifyRecoveryEvidence(rec.evidence!, rec, this);
    } else fail(`unknown record kind ${String(rec.kind)}`);
    this.recs.push(normalize(rec));
  }

  get records(): readonly ControlRecord[] {
    return this.recs;
  }

  get head(): ControlRecord {
    return this.recs[this.recs.length - 1]!;
  }

  /** The identity's control sequence. */
  get sequence(): number {
    return this.head.sequence;
  }

  get headHash(): string {
    return controlRecordHash(this.head);
  }

  /** The controller key of the era that began at record `seq`. */
  controllerAt(seq: number): string | undefined {
    return this.recs[seq]?.controller_pubkey;
  }

  get headController(): string {
    return this.head.controller_pubkey;
  }

  /** The master device's subkey at the head. */
  get masterSubkey(): string {
    return this.head.controller_subkey;
  }

  /** A signature by the controller of era `controlSeq`, with no liveness check. */
  verifyControllerSignature(controlSeq: number, signingBytes: Uint8Array, signatureHex: string): boolean {
    const controller = this.controllerAt(controlSeq);
    return !!controller && verifySig(controller, signingBytes, signatureHex);
  }

  /** The era rule for a signed record that is not a subkey: signed in the head's era, or carried by the head. */
  isLiveRecord(controlSeq: number, recordHash: string): boolean {
    return controlSeq === this.sequence || (this.head.carried_records ?? []).includes(recordHash);
  }

  /**
   * Whether record `seq` (the head by default) carries this policy: only then
   * can a recovery that extends it use the policy.
   */
  anchorsPolicy(policyHash: string, seq = this.sequence): boolean {
    return (this.recs[seq]?.carried_records ?? []).includes(policyHash);
  }

  isLiveSubkey(controlSeq: number, subkey: string): boolean {
    return controlSeq === this.sequence || (this.head.carried_subkeys ?? []).includes(subkey);
  }

  /** Signed by the controller of `controlSeq` and live at the head. */
  verifySignedRecord(controlSeq: number, signingBytes: Uint8Array, signatureHex: string): boolean {
    return (
      this.verifyControllerSignature(controlSeq, signingBytes, signatureHex) &&
      this.isLiveRecord(controlSeq, signedRecordHash(signingBytes, signatureHex))
    );
  }

  /** A device cert: for this identity, signed by its era's controller, live at the head. `not_after` is the caller's. */
  verifyCert(cert: SubkeyCert): boolean {
    if (!cert || cert.identity_id !== this.identityId) return false;
    return (
      this.verifyControllerSignature(cert.control_seq, subkeyCertBytes(cert), cert.signature) &&
      this.isLiveSubkey(cert.control_seq, cert.subkey_pubkey)
    );
  }

  /** A copy, so a candidate extension can be tried without touching this one. */
  clone(): ControlChain {
    return this.upTo(this.sequence);
  }

  /** The chain as it was at record `seq`. */
  upTo(seq: number): ControlChain {
    return new ControlChain(this.identityId, this.recs.slice(0, seq + 1));
  }
}

function normalize(r: ControlRecord): ControlRecord {
  return {
    ...r,
    carried_subkeys: r.carried_subkeys ?? [],
    carried_records: r.carried_records ?? [],
    evidence_hash: r.evidence_hash ?? "",
  };
}

// Kept here (not imported from auth.ts) so the chain has no cycle through the login code.
function subkeyCertBytes(cert: Omit<SubkeyCert, "signature">): Uint8Array {
  return concatBytes(
    utf8("wavvon/subkey-cert/v2\0"),
    writeStr(cert.identity_id),
    u64le(BigInt(cert.control_seq)),
    writeStr(cert.subkey_pubkey),
    writeStr(cert.device_label),
    u64le(BigInt(cert.issued_at)),
    cert.not_after === null || cert.not_after === undefined ? new Uint8Array([0]) : concatBytes(new Uint8Array([1]), u64le(BigInt(cert.not_after))),
    u32le((cert.fallback_hubs ?? []).length),
    ...(cert.fallback_hubs ?? []).map(writeStr),
  );
}
export { subkeyCertBytes as subkeyCertSigningBytesV2 };

/**
 * Verifies a whole chain: genesis against the id, each `prev_hash`, each
 * transfer against the previous controller, each recovery against its
 * evidence. Throws `ControlChainError`.
 */
export async function verifyControlChain(identityId: string, records: readonly ControlRecord[]): Promise<ControlChain> {
  if (!Array.isArray(records) || !records.length) fail("an empty chain");
  const [first, ...rest] = records;
  const chain = ControlChain.fromGenesis(first!);
  if (chain.identityId !== identityId) fail("chain is for another identity");
  for (const rec of rest) await chain.push(rec);
  return chain;
}

/**
 * Which of two verified chains of one identity to act under: the longer one
 * when one extends the other, else what `forkWinner` says where they part,
 * whatever their length. On a conflict `held` stays.
 */
export function preferredChain(held: ControlChain, other: ControlChain): ControlChain {
  for (let i = 0; i <= Math.min(held.sequence, other.sequence); i++) {
    const [a, b] = [held.records[i]!, other.records[i]!];
    if (controlRecordHash(a) !== controlRecordHash(b)) return forkWinner(a, b) === "keep_second" ? other : held;
  }
  return other.sequence > held.sequence ? other : held;
}

/** What a peer remembers of an identity: the highest control sequence seen and the head hash there. */
export interface ControlPin {
  identity_id: string;
  sequence: number;
  head_hash: string;
}

export type PinVerdict = "same" | "advances" | "fork";

export function pinOf(chain: ControlChain): ControlPin {
  return { identity_id: chain.identityId, sequence: chain.sequence, head_hash: chain.headHash };
}

/**
 * Checks a verified chain against a pin. A chain below the pin throws
 * `ControlRollbackError`, unless it holds a recovery: that one may have
 * replaced a longer branch, so it is a `fork` to settle with `compareChains`
 * against the chain the pin was taken from.
 */
export function checkPin(pin: ControlPin, chain: ControlChain, hubUrl?: string): PinVerdict {
  if (chain.identityId !== pin.identity_id) fail("chain is for another identity");
  if (chain.sequence < pin.sequence && chain.records.some((r) => r.kind === "recovery")) return "fork";
  if (chain.sequence < pin.sequence) throw new ControlRollbackError(pin.identity_id, pin.sequence, chain.sequence, hubUrl);
  const at = chain.records[pin.sequence]!;
  if (controlRecordHash(at) !== pin.head_hash) return "fork";
  return chain.sequence > pin.sequence ? "advances" : "same";
}

/** How a fetched chain relates to one already known for the same identity. */
export type ChainComparison =
  /** The same head. */
  | { verdict: "same" }
  /** The fetched chain extends the known one. */
  | { verdict: "advances" }
  /** The fetched chain forks off the known one and wins the fork (it is a recovery), whatever its length. */
  | { verdict: "replaced"; at: number }
  /** The fetched chain forks off and loses: the known one stays, the serving hub is on the losing branch. */
  | { verdict: "loses"; at: number };

/**
 * Compares two verified chains of one identity (identity-control.md §6). A
 * fetched chain that is a strict prefix of the known one throws
 * `ControlRollbackError`; two transfers extending the same record throw
 * `IdentityConflictError`.
 */
export function compareChains(known: ControlChain, fetched: ControlChain, hubUrl?: string): ChainComparison {
  if (known.identityId !== fetched.identityId) fail("chain is for another identity");
  const n = Math.min(known.sequence, fetched.sequence);
  for (let i = 0; i <= n; i++) {
    const a = known.records[i]!;
    const b = fetched.records[i]!;
    if (controlRecordHash(a) === controlRecordHash(b)) continue;
    const outcome = forkWinner(a, b);
    if (outcome === "conflict") throw new IdentityConflictError(known.identityId, controlRecordHash(a), controlRecordHash(b));
    return outcome === "keep_second" ? { verdict: "replaced", at: i } : { verdict: "loses", at: i };
  }
  if (fetched.sequence < known.sequence) throw new ControlRollbackError(known.identityId, known.sequence, fetched.sequence, hubUrl);
  return fetched.sequence > known.sequence ? { verdict: "advances" } : { verdict: "same" };
}

/** A linked device's offer to become the master. Signed by the device's subkey. */
export interface ControllerCandidate {
  identity_id: string;
  head_hash: string;
  candidate_pubkey: string;
  subkey: string;
  signature: string;
}

export function controllerCandidateSigningBytes(c: Omit<ControllerCandidate, "signature">): Uint8Array {
  return concatBytes(
    utf8("wavvon/controller-candidate/v1\0"),
    writeStr(c.identity_id),
    writeStr(c.head_hash),
    writeStr(c.candidate_pubkey),
    writeStr(c.subkey),
  );
}

export function buildControllerCandidate(subkey: Signer, identityId: string, headHash: string, candidatePubkey: string): ControllerCandidate {
  const body = { identity_id: identityId, head_hash: headHash, candidate_pubkey: candidatePubkey, subkey: subkey.publicKey };
  return { ...body, signature: signHex(subkey, controllerCandidateSigningBytes(body)) };
}

/** The signature by `subkey`. That the subkey is a live device of the head is the chain's to say. */
export function verifyControllerCandidate(c: ControllerCandidate): boolean {
  return verifySig(c.subkey, controllerCandidateSigningBytes(c), c.signature);
}
