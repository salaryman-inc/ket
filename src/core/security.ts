import {
  createPrivateKey,
  createPublicKey,
  generateKeyPairSync,
  sign,
  verify,
  type KeyObject,
} from "node:crypto";
import { applyPatchSet, opTargetNodeId } from "./algebra.ts";
import { SemanticGraph } from "./graph.ts";
import type {
  CausalPatch,
  Edge,
  EdgeKind,
  GraphOp,
  NodeID,
  PatchID,
  Principal,
} from "./types.ts";

/**
 * Runtime mirror of the machine-checked Lean 4 `KetSpec.Security` kernel,
 * upgraded with real Ed25519 cryptographic signing & verification.
 */

export interface CapabilityPolicy {
  /** Allowed target NodeIDs; `"*"` permits any node. */
  allowedNodes: NodeID[];
  allowNewNetworkEffect: boolean;
  allowNewDbEffect: boolean;
  protectedWitnesses: string[];
}

export type AuthDecision =
  | { kind: "allowed" }
  | { kind: "denied_out_of_scope"; nodeId: NodeID; allowedNodes?: NodeID[]; hint?: string }
  | { kind: "denied_escalation"; reason: string }
  | { kind: "denied_protected_witness"; witnessId: string }
  | { kind: "denied_invalid_signature"; reason: string };

export interface ActorKeyPair {
  actorId: string;
  algorithm: "ML-DSA-87";
  publicKeyPem: string;
  privateKeyPem: string;
}

export function generateClientKeyPair(actorId: string): ActorKeyPair {
  const { publicKey, privateKey } = generateKeyPairSync("ml-dsa-87");
  return {
    actorId,
    algorithm: "ML-DSA-87",
    publicKeyPem: publicKey.export({ type: "spki", format: "pem" }).toString(),
    privateKeyPem: privateKey.export({ type: "pkcs8", format: "pem" }).toString(),
  };
}

export function signPatchWithPrivateKey(
  patch: CausalPatch,
  principal: Principal,
  privateKeyPem: string,
): CausalPatch {
  const priv = createPrivateKey(privateKeyPem);
  const enriched: CausalPatch = { ...patch, principal };
  const payload = canonicalPatchPayload(enriched);
  const sig = sign(null, Buffer.from(payload, "utf8"), priv).toString("base64");
  return { ...enriched, signature: sig };
}

export class KeyRegistry {
  private readonly publicKeys = new Map<string, KeyObject[]>();
  private readonly privateKeys = new Map<string, KeyObject>();
  private readonly exportedPems = new Map<string, ActorKeyPair>();

  private addPublicKey(actorId: string, key: KeyObject): void {
    const existing = this.publicKeys.get(actorId) ?? [];
    const pem = key.export({ type: "spki", format: "pem" }).toString();
    if (!existing.some((k) => k.export({ type: "spki", format: "pem" }).toString() === pem)) {
      existing.push(key);
    }
    this.publicKeys.set(actorId, existing);
  }

  /** Register an actor with a pure NSA CNSA 2.0 Category 5 ML-DSA-87 (FIPS 204) keypair. */
  registerActor(actorId: string): ActorKeyPair {
    const existing = this.exportedPems.get(actorId);
    if (existing) return existing;

    const { publicKey, privateKey } = generateKeyPairSync("ml-dsa-87");
    const pair: ActorKeyPair = {
      actorId,
      algorithm: "ML-DSA-87",
      publicKeyPem: publicKey.export({ type: "spki", format: "pem" }).toString(),
      privateKeyPem: privateKey.export({ type: "pkcs8", format: "pem" }).toString(),
    };
    this.addPublicKey(actorId, publicKey);
    this.privateKeys.set(actorId, privateKey);
    this.exportedPems.set(actorId, pair);
    return pair;
  }

  importPublicKey(actorId: string, publicKeyPem: string | string[]): void {
    const pems = Array.isArray(publicKeyPem) ? publicKeyPem : [publicKeyPem];
    for (const pem of pems) {
      this.addPublicKey(actorId, createPublicKey(pem));
    }
  }

  importKeyPair(pair: ActorKeyPair): void {
    this.addPublicKey(pair.actorId, createPublicKey(pair.publicKeyPem));
    this.privateKeys.set(pair.actorId, createPrivateKey(pair.privateKeyPem));
    this.exportedPems.set(pair.actorId, pair);
  }

  hasPrivateKey(actorId: string): boolean {
    return this.privateKeys.has(actorId);
  }

  hasPublicKey(actorId: string): boolean {
    return (this.publicKeys.get(actorId)?.length ?? 0) > 0;
  }

  exportPublicKeys(): Record<string, string | string[]> {
    const out: Record<string, string | string[]> = {};
    for (const [id, keys] of this.publicKeys) {
      const pems = keys.map((k) => k.export({ type: "spki", format: "pem" }).toString());
      out[id] = pems.length === 1 ? pems[0]! : pems;
    }
    return out;
  }

  signPatch(patch: CausalPatch, principal: Principal): CausalPatch {
    const priv = this.privateKeys.get(principal.actorId);
    if (!priv) {
      throw new Error(`No private key registered for actor "${principal.actorId}"`);
    }
    const enriched: CausalPatch = { ...patch, principal };
    const payload = canonicalPatchPayload(enriched);
    const sig = sign(null, Buffer.from(payload, "utf8"), priv).toString("base64");
    return { ...enriched, signature: sig };
  }

  verifyPatchSignature(patch: CausalPatch): { valid: boolean; reason?: string } {
    if (!patch.principal) {
      return { valid: false, reason: "Missing principal metadata" };
    }
    if (!patch.signature) {
      return { valid: false, reason: "Missing ML-DSA-87 signature" };
    }
    const pubs = this.publicKeys.get(patch.principal.actorId);
    if (!pubs || pubs.length === 0) {
      return {
        valid: false,
        reason: `Unknown actor "${patch.principal.actorId}" (no ML-DSA-87 public key registered)`,
      };
    }
    const payload = canonicalPatchPayload(patch);
    const sigBuf = Buffer.from(patch.signature, "base64");
    const ok = pubs.some((pub) => verify(null, Buffer.from(payload, "utf8"), pub, sigBuf));
    return ok ? { valid: true } : { valid: false, reason: "ML-DSA-87 signature mismatch (tampered patch)" };
  }
}

export function canonicalPatchPayload(patch: CausalPatch): string {
  return JSON.stringify({
    id: patch.id,
    author: patch.author,
    intent: patch.intent,
    goalId: patch.goalId ?? null,
    baseFrontier: patch.baseFrontier,
    parents: patch.parents,
    assumes: patch.assumes,
    mutates: patch.mutates,
    witnesses: patch.witnesses,
    principal: patch.principal ?? null,
    readDeps: patch.readDeps ?? [],
    removedWitnesses: patch.removedWitnesses ?? [],
    humanCoSigned: Boolean(patch.humanCoSigned),
  });
}

function opEdges(op: GraphOp): Edge[] {
  if (op.kind === "AddNode") return op.node.edges;
  if (op.kind === "MutateBody" || op.kind === "ChangeContract") return op.newEdges;
  if (op.kind === "ResolveSuperposition") return op.unifiedEdges;
  return [];
}

export function introducesEffect(patch: CausalPatch, kind: EdgeKind): boolean {
  return patch.mutates.some((op) => opEdges(op).some((e) => e.kind === kind));
}

export function dropsProtectedWitness(
  policy: CapabilityPolicy,
  patch: CausalPatch,
): boolean {
  const removed = patch.removedWitnesses ?? [];
  return removed.some((w) => policy.protectedWitnesses.includes(w));
}

/**
 * Deterministic Capability & Effect-Escalation Gate matching Lean 4 `KetSpec.authorizePatch` 1:1.
 * Enforced BEFORE projection, compilation, or witness execution!
 */
export function authorizePatch(
  policy: CapabilityPolicy,
  patch: CausalPatch,
  keyRegistry?: KeyRegistry,
): AuthDecision {
  if (keyRegistry) {
    const sigCheck = keyRegistry.verifyPatchSignature(patch);
    if (!sigCheck.valid) {
      return {
        kind: "denied_invalid_signature",
        reason: sigCheck.reason ?? "Invalid signature",
      };
    }
  }

  const wildcard = policy.allowedNodes.includes("*");
  if (!wildcard) {
    const outOfScope = patch.mutates.find((op) => {
      const targetId = opTargetNodeId(op);
      if (policy.allowedNodes.includes(targetId)) return false;
      if (op.kind === "AddNode") {
        if (policy.allowedNodes.includes(`module:${op.node.module}/*`)) {
          return false;
        }
      }
      if (op.kind === "MoveNode") {
        if (policy.allowedNodes.includes(`module:${op.targetModule}/*`)) {
          return false;
        }
      }
      return true;
    });
    if (outOfScope) {
      const delegatedBy = patch.principal?.delegatedBy ?? "operator";
      return {
        kind: "denied_out_of_scope",
        nodeId: opTargetNodeId(outOfScope),
        allowedNodes: [...policy.allowedNodes],
        hint: `Target ${opTargetNodeId(outOfScope)} is outside actor scope [${policy.allowedNodes.join(", ")}]. Request scope expansion from "${delegatedBy}".`,
      };
    }
  }

  const humanCoSigned = Boolean(patch.humanCoSigned);

  if (
    !policy.allowNewNetworkEffect &&
    !humanCoSigned &&
    introducesEffect(patch, "effect_net")
  ) {
    return {
      kind: "denied_escalation",
      reason: "new_network_effect_requires_human_cosign",
    };
  }

  if (
    !policy.allowNewDbEffect &&
    !humanCoSigned &&
    introducesEffect(patch, "effect_db")
  ) {
    return {
      kind: "denied_escalation",
      reason: "new_db_effect_requires_human_cosign",
    };
  }

  if (!humanCoSigned && dropsProtectedWitness(policy, patch)) {
    const badW = (patch.removedWitnesses ?? []).find((w) =>
      policy.protectedWitnesses.includes(w),
    );
    return {
      kind: "denied_protected_witness",
      witnessId: badW ?? "unknown",
    };
  }

  return { kind: "allowed" };
}

// ============================================================================
// Post-Compromise Causal Taint Tracing & Malicious Excision (M / T / C)
// Exact mirror of Lean 4 `KetSpec.taintClosure` & `partitionForExcision`!
// ============================================================================

function patchActorId(patch: CausalPatch): string {
  return patch.principal?.actorId ?? patch.author;
}

function patchSupersedes(patch: CausalPatch): PatchID[] {
  const out: PatchID[] = [];
  for (const op of patch.mutates) {
    if (op.kind === "ResolveSuperposition") {
      for (const sid of op.supersedes) out.push(sid);
    }
  }
  return out;
}

function patchReadNodes(patch: CausalPatch): NodeID[] {
  const nodes = new Set<NodeID>(patch.readDeps ?? []);
  for (const a of patch.assumes) {
    if (a.kind === "contract" || a.kind === "behavior_tag") {
      nodes.add(a.nodeId);
    }
  }
  return [...nodes];
}

export function computeTaintClosure(
  log: CausalPatch[],
  badActorId: string,
): Set<PatchID> {
  const tainted = new Set<PatchID>(
    log.filter((p) => patchActorId(p) === badActorId).map((p) => p.id),
  );

  let changed = true;
  while (changed) {
    changed = false;
    const taintedNodes = new Set<NodeID>();
    for (const p of log) {
      if (!tainted.has(p.id)) continue;
      for (const op of p.mutates) taintedNodes.add(opTargetNodeId(op));
    }

    for (const p of log) {
      if (tainted.has(p.id)) continue;
      const depParent = p.parents.some((pid) => tainted.has(pid));
      const depSupersede = patchSupersedes(p).some((sid) => tainted.has(sid));
      const depRead = patchReadNodes(p).some((nid) => taintedNodes.has(nid));
      if (depParent || depSupersede || depRead) {
        tainted.add(p.id);
        changed = true;
      }
    }
  }

  return tainted;
}

export interface ExcisionPartitionResult {
  malicious: CausalPatch[];
  tainted: CausalPatch[];
  clean: CausalPatch[];
  rebuiltCleanGraph: SemanticGraph;
}

/**
 * Partition immutable patch history into Malicious (M), Tainted (T), and Clean (C),
 * and algebraically rebuild `F_clean = F(T0) + C` with zero revert conflicts!
 */
export function exciseMaliciousActor(
  baseGraphBeforeCompromise: SemanticGraph,
  logSinceCompromise: CausalPatch[],
  badActorId: string,
): ExcisionPartitionResult {
  const closure = computeTaintClosure(logSinceCompromise, badActorId);

  const malicious: CausalPatch[] = [];
  const tainted: CausalPatch[] = [];
  const clean: CausalPatch[] = [];

  for (const p of logSinceCompromise) {
    if (patchActorId(p) === badActorId) {
      malicious.push(p);
    } else if (closure.has(p.id)) {
      tainted.push(p);
    } else {
      clean.push(p);
    }
  }

  const rebuilt = applyPatchSet(baseGraphBeforeCompromise, clean);
  return {
    malicious,
    tainted,
    clean,
    rebuiltCleanGraph: rebuilt.graph,
  };
}
