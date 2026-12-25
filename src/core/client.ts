import { createHash } from "node:crypto";
import { applyPatchSet } from "./algebra.ts";
import { LensSession } from "./assumptions.ts";
import { bindTypeScriptWitness } from "./binder.ts";
import { SemanticGraph } from "./graph.ts";
import {
  canonicalPatchPayload,
  generateClientKeyPair,
  signPatchWithPrivateKey,
  type ActorKeyPair,
} from "./security.ts";
import type {
  CausalPatch,
  FrontierID,
  ModuleName,
  NodeID,
  Principal,
  SemanticNode,
  Witness,
} from "./types.ts";

export interface OfflineSnapshot {
  frontier: FrontierID;
  logTipSha512: string | null;
  nodes: SemanticNode[];
}

export interface RpcToolResponse {
  isError: boolean;
  payload: Record<string, unknown>;
}

/**
 * Offline Local Lens:
 * Works 100% disconnected from the central Frontier server (e.g., on an airplane or local sandbox).
 * Accumulates client-signed ML-DSA-87 CausalPatches locally, then pushes them back to the
 * central Frontier daemon where Patch Algebra commutes or superposes them cleanly!
 */
export class OfflineKetLens {
  readonly baseFrontier: FrontierID;
  readonly logTipSha512: string | null;
  readonly session: LensSession;
  private localGraph: SemanticGraph;
  private readonly principal: Principal;
  private readonly privateKeyPem: string;
  private readonly pendingSignedPatches: CausalPatch[] = [];
  private localCounter = 0;

  constructor(
    snapshot: OfflineSnapshot,
    principal: Principal,
    privateKeyPem: string,
  ) {
    this.principal = principal;
    this.privateKeyPem = privateKeyPem;
    this.baseFrontier = snapshot.frontier;
    this.logTipSha512 = snapshot.logTipSha512;
    this.localGraph = new SemanticGraph(snapshot.nodes.map((n) => [n.id, n]));
    this.session = new LensSession(
      snapshot.frontier,
      this.localGraph,
      principal.actorId,
    );
  }

  readNode(nodeId: NodeID): string {
    return this.session.readNode(nodeId);
  }

  getLocalGraph(): SemanticGraph {
    return this.localGraph.clone();
  }

  getBufferedPatches(): CausalPatch[] {
    return [...this.pendingSignedPatches];
  }

  /**
   * Author a 100% normal TypeScript edit + optional plain-TS witnesses completely offline,
   * bind via local ts.TypeChecker, and sign locally with the actor's ML-DSA-87 private key!
   */
  editOffline(input: {
    module: ModuleName;
    code: string;
    targetNodeId?: NodeID;
    intent: string;
    goalId?: string;
    witnesses?: { id: string; description?: string; code: string }[];
  }): { signedPatch: CausalPatch; targetNodeIds: NodeID[] } {
    this.localCounter += 1;
    const patchId = `p_offline_${this.principal.actorId}_${this.localCounter}_${Date.now().toString(36)}`;

    const { patch: rawNoW } = this.session.createPatchFromCode({
      id: patchId,
      intent: input.intent,
      goalId: input.goalId,
      module: input.module,
      code: input.code,
      targetNodeId: input.targetNodeId,
      witnesses: [],
    });

    const candidateGraph = applyPatchSet(this.localGraph, [rawNoW]).graph;
    const boundWitnesses: Witness[] = [];
    for (const rw of input.witnesses ?? []) {
      const bw = bindTypeScriptWitness(candidateGraph, {
        id: rw.id,
        description: rw.description,
        code: rw.code,
        targetNodes: input.targetNodeId ? [input.targetNodeId] : [],
      });
      if (bw.typeErrors.length > 0) {
        throw new Error(`Offline witness ${rw.id} typecheck failed: ${bw.typeErrors.join("; ")}`);
      }
      boundWitnesses.push(bw.witness);
    }

    const parentIds =
      this.pendingSignedPatches.length > 0
        ? [this.pendingSignedPatches[this.pendingSignedPatches.length - 1]!.id]
        : [];

    const unsignedPatch: CausalPatch = {
      ...rawNoW,
      parents: parentIds,
      witnesses: boundWitnesses,
      readDeps: this.session.getStrongReadSet().map((r) => r.nodeId),
    };

    const signedPatch = signPatchWithPrivateKey(
      unsignedPatch,
      this.principal,
      this.privateKeyPem,
    );

    this.localGraph = candidateGraph;
    this.pendingSignedPatches.push(signedPatch);

    const targetNodeIds = signedPatch.mutates.map((o) =>
      o.kind === "AddNode" ? o.node.id : o.nodeId,
    );
    return { signedPatch, targetNodeIds };
  }

  /** Reconnect and push all locally signed offline patches to the central Frontier server. */
  async pushTo(
    client: KetZeroTrustClient,
    solveMode: "queue" | "component" | "all" = "component",
  ): Promise<RpcToolResponse[]> {
    const results: RpcToolResponse[] = [];
    for (const patch of this.pendingSignedPatches) {
      const res = await client.submitSignedPatch(patch, solveMode);
      results.push(res);
    }
    this.pendingSignedPatches.length = 0;
    return results;
  }
}

/**
 * Zero-Trust `ket` Client SDK:
 * Generates & keeps the actor's NSA CNSA 2.0 ML-DSA-87 private key 100% client-side.
 * The central Frontier server NEVER sees the private key — it receives ONLY the public key
 * and verifies every submitted patch cryptographically before capability & solver checks.
 */
export class KetZeroTrustClient {
  readonly serverUrl: string;
  readonly principal: Principal;
  readonly keyPair: ActorKeyPair;
  private rpcId = 0;

  constructor(options: {
    serverUrl: string;
    actorId: string;
    actorType?: Principal["actorType"];
    delegatedBy?: string;
    keyPair?: ActorKeyPair;
  }) {
    this.serverUrl = options.serverUrl.replace(/\/$/, "");
    this.principal = {
      actorId: options.actorId,
      actorType: options.actorType ?? "agent",
      delegatedBy: options.delegatedBy ?? "human-operator",
    };
    this.keyPair = options.keyPair ?? generateClientKeyPair(options.actorId);
  }

  async callTool(
    name: string,
    args: Record<string, unknown>,
  ): Promise<RpcToolResponse> {
    this.rpcId += 1;
    const res = await fetch(`${this.serverUrl}/rpc`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: this.rpcId,
        method: "tools/call",
        params: { name, arguments: args },
      }),
    });
    const json = (await res.json()) as {
      result?: { isError?: boolean; content: [{ text: string }] };
      error?: { code: number; message: string };
    };
    if (json.error) {
      return {
        isError: true,
        payload: { ok: false, errorCode: "RPC_ERROR", message: json.error.message },
      };
    }
    return {
      isError: Boolean(json.result?.isError),
      payload: JSON.parse(json.result!.content[0].text) as Record<string, unknown>,
    };
  }

  /** Register ONLY the client's ML-DSA-87 public key with the central Frontier server. */
  async registerPublicKey(): Promise<RpcToolResponse> {
    return this.callTool("ket_register_public_key", {
      actorId: this.principal.actorId,
      publicKeyPem: this.keyPair.publicKeyPem,
      delegatedBy: this.principal.delegatedBy,
    });
  }

  /**
   * Zero-Trust 2-Step Edit:
   * 1. Ask server to bind plain TS + witnesses into an `unsignedPatch` (`ket_prepare_edit`).
   * 2. Independently verify the SHA-512 canonical payload digest client-side and sign with
   *    the local ML-DSA-87 private key (which the server never possesses!).
   * 3. Submit the signed patch to `ket_submit_signed_patch`.
   */
  async editAndSubmit(input: {
    module: ModuleName;
    code: string;
    targetNodeId?: NodeID;
    intent: string;
    goalId?: string;
    witnesses?: { id: string; description?: string; code: string }[];
    solveMode?: "queue" | "component" | "all";
    humanCoSigned?: boolean;
  }): Promise<RpcToolResponse> {
    const prep = await this.callTool("ket_prepare_edit", {
      actorId: this.principal.actorId,
      delegatedBy: this.principal.delegatedBy,
      module: input.module,
      code: input.code,
      targetNodeId: input.targetNodeId,
      intent: input.intent,
      goalId: input.goalId,
      witnesses: input.witnesses,
      humanCoSigned: input.humanCoSigned,
    });
    if (prep.isError || prep.payload.ok === false) {
      return prep;
    }

    const unsignedPatch = prep.payload.unsignedPatch as CausalPatch;
    const expectedSha512 = String(prep.payload.payloadSha512 ?? "");
    const localCanonical = canonicalPatchPayload({
      ...unsignedPatch,
      principal: this.principal,
    });
    const localSha512 = createHash("sha512").update(localCanonical).digest("hex");
    if (expectedSha512 && localSha512 !== expectedSha512) {
      throw new Error("Client-side SHA-512 verification failed against server prepare payload");
    }

    const signedPatch = signPatchWithPrivateKey(
      unsignedPatch,
      this.principal,
      this.keyPair.privateKeyPem,
    );
    return this.submitSignedPatch(signedPatch, input.solveMode ?? "component");
  }

  async submitSignedPatch(
    signedPatch: CausalPatch,
    solveMode: "queue" | "component" | "all" = "component",
  ): Promise<RpcToolResponse> {
    return this.callTool("ket_submit_signed_patch", {
      patch: signedPatch,
      solveMode,
    });
  }

  /** Pull a snapshot of the current Blessed Frontier for 100% offline local Lens editing. */
  async pullOfflineLens(): Promise<OfflineKetLens> {
    const res = await this.callTool("ket_pull_snapshot", {});
    if (res.isError || res.payload.ok === false) {
      throw new Error(`Failed to pull offline snapshot: ${JSON.stringify(res.payload)}`);
    }
    const snapshot: OfflineSnapshot = {
      frontier: String(res.payload.frontier),
      logTipSha512: (res.payload.logTipSha512 as string | null) ?? null,
      nodes: res.payload.nodes as SemanticNode[],
    };
    return new OfflineKetLens(snapshot, this.principal, this.keyPair.privateKeyPem);
  }
}
