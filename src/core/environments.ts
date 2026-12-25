import { applyPatchSet } from "./algebra.ts";
import type { SemanticGraph } from "./graph.ts";
import { resolveTemplate } from "./projector.ts";
import type {
  CausalConflict,
  CausalPatch,
  NodeID,
  PatchID,
  SuperpositionNode,
  VerificationResult,
  Witness,
} from "./types.ts";
import { verifyLens } from "./verifier.ts";
import type { PersistedEnvState } from "./workspace-config.ts";

export type ReleaseEnvName = "dev" | "staging" | "prod";

export interface ReleaseEnvironment {
  name: ReleaseEnvName;
  url: string;
  version: number;
  frontierLabel: string;
  patchIds: PatchID[];
  updatedAt: string;
  promotedBy: string;
  graph: SemanticGraph;
  witnesses: Witness[];
  gatesPassed: string[];
}

export type PreviewStatus =
  | "ready"
  | "needs_approval"
  | "superposition"
  | "causal_conflict"
  | "failed"
  | "promoted";

export interface PreviewGates {
  algebraClean: boolean;
  typecheckOk: boolean;
  witnessesOk: boolean;
  humanApproved: boolean;
}

export interface PreviewCodeDiff {
  nodeId: NodeID;
  module: string;
  nodeName: string;
  opKind: string;
  beforeCode?: string;
  afterCode?: string;
}

export interface PreviewEnvironment {
  slug: string;
  url: string;
  goalId?: string;
  author: string;
  baseEnv: ReleaseEnvName;
  baseFrontierAtBuild: string;
  patchIds: PatchID[];
  status: PreviewStatus;
  gates: PreviewGates;
  approvedBy?: string;
  promotedTo?: ReleaseEnvName;
  createdAt: string;
  refreshedAt: string;
  autoRefreshCount: number;
  superpositions: { nodeId: NodeID; variantPatchIds: PatchID[] }[];
  causalConflicts: CausalConflict[];
  typeErrors: string[];
  witnessResults: VerificationResult["witnessResults"];
  changes: PreviewCodeDiff[];
}

export interface EnvSnapshotForUI {
  environments: {
    name: ReleaseEnvName;
    url: string;
    frontierLabel: string;
    patchCount: number;
    patchIds: PatchID[];
    updatedAt: string;
    promotedBy: string;
    gatesPassed: string[];
  }[];
  previews: PreviewEnvironment[];
}

/**
 * Multi-Environment Promotion & Multi-Preview Lens Manager:
 *
 * - Maintains `dev`, `staging`, and `prod` as verified Frontier cuts over ONE shared Patch DAG.
 * - Supports N concurrent Vercel-style Preview Environments (`preview:<slug>`), each backed by
 *   a live algebraic Lens (`F_base + candidatePatches`).
 * - Promoting ANY preview directly to `prod` patches `F_prod`, commutes the exact same `PatchID`s
 *   cleanly into `staging` and `dev`, and **auto-refreshes every remaining open preview** against
 *   the new `F_prod` (zero manual "Update branch" clicks!).
 * - Supports emergency `hotfixProd(patch)` landing straight on `prod` WITHOUT pulling unpromoted
 *   `staging` work, while commuting the same patch into `staging` & `dev`.
 */
export class EnvironmentManager {
  private readonly envs = new Map<ReleaseEnvName, ReleaseEnvironment>();
  private readonly previews = new Map<string, PreviewEnvironment>();
  private readonly patchCatalog = new Map<PatchID, CausalPatch>();
  private readonly seedGraph: SemanticGraph;
  private readonly seedWitnesses: Witness[];
  private readonly sourceDir?: string;

  constructor(
    initialGraph: SemanticGraph,
    initialWitnesses: Witness[] = [],
    options?: { sourceDir?: string; domain?: string },
  ) {
    this.seedGraph = initialGraph.clone();
    this.seedWitnesses = [...initialWitnesses];
    this.sourceDir = options?.sourceDir;
    const domain = options?.domain ?? "ket.app";
    const now = new Date().toISOString();

    for (const name of ["dev", "staging", "prod"] as const) {
      this.envs.set(name, {
        name,
        url: name === "prod" ? `https://${domain}` : `https://${name}.${domain}`,
        version: 0,
        frontierLabel: `${name}@F0`,
        patchIds: [],
        updatedAt: now,
        promotedBy: "system",
        graph: initialGraph.clone(),
        witnesses: [...initialWitnesses],
        gatesPassed: ["seed"],
      });
    }
  }

  registerPatch(patch: CausalPatch): void {
    this.patchCatalog.set(patch.id, patch);
  }

  getEnvironment(name: ReleaseEnvName): ReleaseEnvironment {
    return this.envs.get(name)!;
  }

  getPreview(slug: string): PreviewEnvironment | undefined {
    return this.previews.get(slug);
  }

  listPreviews(): PreviewEnvironment[] {
    return [...this.previews.values()];
  }

  /** Sync a patch that already collapsed on `dev` into the `dev` environment cut. */
  recordDevPatch(patch: CausalPatch): ReleaseEnvironment {
    this.registerPatch(patch);
    const dev = this.envs.get("dev")!;
    if (!dev.patchIds.includes(patch.id)) {
      const nextIds = [...dev.patchIds, patch.id];
      const rebuilt = this.materializeCut(nextIds);
      dev.patchIds = nextIds;
      dev.graph = rebuilt.graph;
      dev.witnesses = rebuilt.witnesses;
      dev.version += 1;
      dev.frontierLabel = `dev@F${dev.version}`;
      dev.updatedAt = new Date().toISOString();
      dev.promotedBy = patch.author;
      dev.gatesPassed = ["loop1:algebra", "loop1:tsc", "loop1:witnesses"];
    }
    return dev;
  }

  /**
   * Create (or rebuild) an ephemeral Vercel-style Preview Environment (`preview:<slug>`)
   * as an algebraic Lens `F_<baseEnv> + patchIds`.
   */
  async createPreview(input: {
    slug: string;
    patchIds: PatchID[];
    author: string;
    goalId?: string;
    baseEnv?: ReleaseEnvName;
    requireApproval?: boolean;
  }): Promise<PreviewEnvironment> {
    const baseEnv = input.baseEnv ?? "prod";
    const now = new Date().toISOString();
    const existing = this.previews.get(input.slug);
    const preview = await this.evaluatePreview({
      slug: input.slug,
      goalId: input.goalId ?? existing?.goalId,
      author: input.author,
      baseEnv,
      patchIds: [...new Set(input.patchIds)],
      approvedBy: existing?.approvedBy,
      createdAt: existing?.createdAt ?? now,
      autoRefreshCount: existing ? existing.autoRefreshCount : 0,
      requireApproval: input.requireApproval ?? true,
    });
    this.previews.set(input.slug, preview);
    return preview;
  }

  /**
   * Compose MULTIPLE open Preview Environments into one combined Preview Lens
   * (`F_prod + previewA + previewB`) to test cross-feature interaction before either ships!
   */
  async composePreviews(input: {
    slug: string;
    fromSlugs: string[];
    author: string;
    baseEnv?: ReleaseEnvName;
  }): Promise<PreviewEnvironment> {
    const combinedPatchIds: PatchID[] = [];
    for (const s of input.fromSlugs) {
      const p = this.previews.get(s);
      if (!p) throw new Error(`Unknown preview environment "${s}"`);
      for (const pid of p.patchIds) {
        if (!combinedPatchIds.includes(pid)) combinedPatchIds.push(pid);
      }
    }
    return this.createPreview({
      slug: input.slug,
      patchIds: combinedPatchIds,
      author: input.author,
      goalId: `COMPOSE(${input.fromSlugs.join("+")})`,
      baseEnv: input.baseEnv ?? "prod",
    });
  }

  /** Approve a Preview Environment's human/release gate. */
  approvePreview(slug: string, approverId: string): PreviewEnvironment {
    const pv = this.previews.get(slug);
    if (!pv) throw new Error(`Unknown preview environment "${slug}"`);
    pv.approvedBy = approverId;
    pv.gates.humanApproved = true;
    if (
      pv.status === "needs_approval" &&
      pv.gates.algebraClean &&
      pv.gates.typecheckOk &&
      pv.gates.witnessesOk
    ) {
      pv.status = "ready";
    }
    return pv;
  }

  /**
   * Promote a passing Preview Environment directly into `staging` or `prod`!
   * - Patches `targetEnv` with ONLY this preview's patches (independent of other unpromoted work!).
   * - Commutes the exact same `PatchID`s cleanly into downstream envs (`staging`, `dev`).
   * - Auto-refreshes ALL remaining open Preview Environments against the newly updated base!
   */
  async promotePreview(
    slug: string,
    targetEnv: "staging" | "prod",
    promotedBy: string,
    options?: { requireApprovalForProd?: boolean },
  ): Promise<{
    ok: boolean;
    error?: string;
    preview: PreviewEnvironment;
    target: ReleaseEnvironment;
    refreshedPreviews: { slug: string; status: PreviewStatus; baseFrontier: string }[];
  }> {
    const pv = this.previews.get(slug);
    if (!pv) throw new Error(`Unknown preview environment "${slug}"`);

    // Always re-verify against the latest targetEnv cut before promoting!
    const fresh = await this.evaluatePreview({
      slug: pv.slug,
      goalId: pv.goalId,
      author: pv.author,
      baseEnv: targetEnv,
      patchIds: pv.patchIds,
      approvedBy: pv.approvedBy,
      createdAt: pv.createdAt,
      autoRefreshCount: pv.autoRefreshCount,
      requireApproval: targetEnv === "prod" && (options?.requireApprovalForProd ?? true),
    });
    this.previews.set(slug, fresh);

    if (!fresh.gates.algebraClean || !fresh.gates.typecheckOk || !fresh.gates.witnessesOk) {
      return {
        ok: false,
        error: `Preview "${slug}" failed verification gates (${fresh.status})`,
        preview: fresh,
        target: this.envs.get(targetEnv)!,
        refreshedPreviews: [],
      };
    }

    if (
      targetEnv === "prod" &&
      (options?.requireApprovalForProd ?? true) &&
      !fresh.gates.humanApproved
    ) {
      return {
        ok: false,
        error: `Preview "${slug}" requires approval before promoting to prod`,
        preview: fresh,
        target: this.envs.get(targetEnv)!,
        refreshedPreviews: [],
      };
    }

    // Apply this preview's patches onto targetEnv AND commute same PatchIDs into staging/dev!
    const cascadeTargets: ReleaseEnvName[] =
      targetEnv === "prod" ? ["prod", "staging", "dev"] : ["staging", "dev"];

    for (const envName of cascadeTargets) {
      const env = this.envs.get(envName)!;
      const mergedIds = [...env.patchIds];
      for (const pid of fresh.patchIds) {
        if (!mergedIds.includes(pid)) mergedIds.push(pid);
      }
      if (mergedIds.length !== env.patchIds.length) {
        const rebuilt = this.materializeCut(mergedIds);
        env.patchIds = mergedIds;
        env.graph = rebuilt.graph;
        env.witnesses = rebuilt.witnesses;
        env.version += 1;
        env.frontierLabel = `${envName}@F${env.version}`;
        env.updatedAt = new Date().toISOString();
        env.promotedBy = promotedBy;
        env.gatesPassed =
          envName === "prod"
            ? ["loop1:algebra", "loop1:tsc", "loop1:witnesses", "loop3:approved"]
            : ["loop1:algebra", "loop1:tsc", "loop1:witnesses", "loop2:settled"];
      }
    }

    fresh.status = "promoted";
    fresh.promotedTo = targetEnv;
    fresh.refreshedAt = new Date().toISOString();

    // Auto-refresh every remaining open preview environment against the new base Frontier!
    const refreshedPreviews = await this.refreshOpenPreviews(slug);

    return {
      ok: true,
      preview: fresh,
      target: this.envs.get(targetEnv)!,
      refreshedPreviews,
    };
  }

  /**
   * Standard environment promotion (`dev -> staging` or `staging -> prod`).
   */
  async promoteEnvironment(
    fromEnv: "dev" | "staging",
    toEnv: "staging" | "prod",
    promotedBy: string,
  ): Promise<{
    ok: boolean;
    error?: string;
    from: ReleaseEnvironment;
    to: ReleaseEnvironment;
    promotedPatchIds: PatchID[];
    refreshedPreviews: { slug: string; status: PreviewStatus; baseFrontier: string }[];
  }> {
    const src = this.envs.get(fromEnv)!;
    const dst = this.envs.get(toEnv)!;
    const deltaIds = src.patchIds.filter((id) => !dst.patchIds.includes(id));
    if (deltaIds.length === 0) {
      return {
        ok: true,
        from: src,
        to: dst,
        promotedPatchIds: [],
        refreshedPreviews: [],
      };
    }

    const mergedIds = [...dst.patchIds, ...deltaIds];
    const rebuilt = this.materializeCut(mergedIds);
    const check = await verifyLens(rebuilt.graph, rebuilt.witnesses, {
      sourceDir: this.sourceDir,
    });
    if (!check.ok) {
      return {
        ok: false,
        error: `Promotion ${fromEnv} -> ${toEnv} failed verification: ${check.typeErrors.join("; ")}`,
        from: src,
        to: dst,
        promotedPatchIds: [],
        refreshedPreviews: [],
      };
    }

    dst.patchIds = mergedIds;
    dst.graph = rebuilt.graph;
    dst.witnesses = rebuilt.witnesses;
    dst.version += 1;
    dst.frontierLabel = `${toEnv}@F${dst.version}`;
    dst.updatedAt = new Date().toISOString();
    dst.promotedBy = promotedBy;
    dst.gatesPassed =
      toEnv === "prod"
        ? ["loop1:algebra", "loop1:tsc", "loop1:witnesses", "loop2:settled", "loop3:promoted"]
        : ["loop1:algebra", "loop1:tsc", "loop1:witnesses", "loop2:settled"];

    const refreshedPreviews =
      toEnv === "prod" || toEnv === "staging" ? await this.refreshOpenPreviews() : [];

    return {
      ok: true,
      from: src,
      to: dst,
      promotedPatchIds: deltaIds,
      refreshedPreviews,
    };
  }

  /**
   * Emergency Production Hotfix:
   * Lands a single signed `CausalPatch` directly onto `prod` WITHOUT pulling unpromoted
   * `staging`/`dev` patches, AND commutes the EXACT SAME `PatchID` cleanly into `staging` & `dev`
   * + auto-refreshes all open Preview Environments!
   */
  async hotfixProd(
    patch: CausalPatch,
    promotedBy: string,
  ): Promise<{
    ok: boolean;
    error?: string;
    prod: ReleaseEnvironment;
    staging: ReleaseEnvironment;
    dev: ReleaseEnvironment;
    commutedInto: ReleaseEnvName[];
    refreshedPreviews: { slug: string; status: PreviewStatus; baseFrontier: string }[];
  }> {
    this.registerPatch(patch);
    const prod = this.envs.get("prod")!;
    const staging = this.envs.get("staging")!;
    const dev = this.envs.get("dev")!;

    const prodIds = prod.patchIds.includes(patch.id)
      ? prod.patchIds
      : [...prod.patchIds, patch.id];
    const prodApplied = this.materializeCut(prodIds);
    if (
      prodApplied.superpositions.length > 0 ||
      prodApplied.causalConflicts.length > 0 ||
      prodApplied.structuralConflicts.length > 0
    ) {
      return {
        ok: false,
        error: "Hotfix conflicted against prod Frontier",
        prod,
        staging,
        dev,
        commutedInto: [],
        refreshedPreviews: [],
      };
    }
    const prodCheck = await verifyLens(prodApplied.graph, prodApplied.witnesses, {
      sourceDir: this.sourceDir,
    });
    if (!prodCheck.ok) {
      return {
        ok: false,
        error: `Hotfix failed prod verification: ${prodCheck.typeErrors.join("; ") || prodCheck.witnessResults.filter((w) => !w.passed).map((w) => w.error).join("; ")}`,
        prod,
        staging,
        dev,
        commutedInto: [],
        refreshedPreviews: [],
      };
    }

    const now = new Date().toISOString();
    prod.patchIds = prodIds;
    prod.graph = prodApplied.graph;
    prod.witnesses = prodApplied.witnesses;
    prod.version += 1;
    prod.frontierLabel = `prod@F${prod.version}`;
    prod.updatedAt = now;
    prod.promotedBy = promotedBy;
    prod.gatesPassed = ["hotfix:algebra", "hotfix:tsc", "hotfix:witnesses"];

    const commutedInto: ReleaseEnvName[] = ["prod"];
    for (const target of [staging, dev]) {
      const nextIds = target.patchIds.includes(patch.id)
        ? target.patchIds
        : [...target.patchIds, patch.id];
      const nextApplied = this.materializeCut(nextIds);
      if (
        nextApplied.superpositions.length === 0 &&
        nextApplied.structuralConflicts.length === 0
      ) {
        const nextCheck = await verifyLens(nextApplied.graph, nextApplied.witnesses, {
          sourceDir: this.sourceDir,
        });
        if (nextCheck.ok) {
          target.patchIds = nextIds;
          target.graph = nextApplied.graph;
          target.witnesses = nextApplied.witnesses;
          target.version += 1;
          target.frontierLabel = `${target.name}@F${target.version}`;
          target.updatedAt = now;
          target.promotedBy = `${promotedBy} (auto-commuted hotfix)`;
          commutedInto.push(target.name);
        }
      }
    }

    const refreshedPreviews = await this.refreshOpenPreviews();
    return {
      ok: true,
      prod,
      staging,
      dev,
      commutedInto,
      refreshedPreviews,
    };
  }

  getSnapshotForUI(): EnvSnapshotForUI {
    return {
      environments: (["dev", "staging", "prod"] as const).map((name) => {
        const e = this.envs.get(name)!;
        return {
          name: e.name,
          url: e.url,
          frontierLabel: e.frontierLabel,
          patchCount: e.patchIds.length,
          patchIds: [...e.patchIds],
          updatedAt: e.updatedAt,
          promotedBy: e.promotedBy,
          gatesPassed: [...e.gatesPassed],
        };
      }),
      previews: [...this.previews.values()],
    };
  }

  /** Export durable JSON state for `.ket/state.json` (survives daemon restarts & reboots). */
  exportPersistedState(): PersistedEnvState {
    return {
      version: 1,
      updatedAt: new Date().toISOString(),
      environments: (["dev", "staging", "prod"] as const).map((name) => {
        const e = this.envs.get(name)!;
        return {
          name: e.name,
          version: e.version,
          patchIds: [...e.patchIds],
          updatedAt: e.updatedAt,
          promotedBy: e.promotedBy,
          gatesPassed: [...e.gatesPassed],
        };
      }),
      previews: [...this.previews.values()].map((p) => ({
        slug: p.slug,
        goalId: p.goalId,
        author: p.author,
        baseEnv: p.baseEnv,
        patchIds: [...p.patchIds],
        approvedBy: p.approvedBy,
        promotedTo: p.promotedTo,
        status: p.status,
        createdAt: p.createdAt,
        refreshedAt: p.refreshedAt,
        autoRefreshCount: p.autoRefreshCount,
      })),
      patchCatalog: [...this.patchCatalog.values()],
    };
  }

  /** Hydrate persisted environments & open previews from `.ket/state.json` on startup! */
  restorePersistedState(state: PersistedEnvState): void {
    for (const p of state.patchCatalog ?? []) {
      this.patchCatalog.set(p.id, p);
    }
    for (const saved of state.environments) {
      const env = this.envs.get(saved.name);
      if (!env) continue;
      const rebuilt = this.materializeCut(saved.patchIds);
      env.version = saved.version;
      env.frontierLabel = `${saved.name}@F${saved.version}`;
      env.patchIds = [...saved.patchIds];
      env.updatedAt = saved.updatedAt;
      env.promotedBy = saved.promotedBy;
      env.gatesPassed = [...saved.gatesPassed];
      env.graph = rebuilt.graph;
      env.witnesses = rebuilt.witnesses;
    }

    this.previews.clear();
    for (const sp of state.previews) {
      const base = this.envs.get(sp.baseEnv)!;
      const candidatePatches = sp.patchIds
        .filter((id) => !base.patchIds.includes(id))
        .map((id) => this.patchCatalog.get(id))
        .filter((p): p is CausalPatch => Boolean(p));
      const applied = applyPatchSet(base.graph, candidatePatches);
      const changes: PreviewCodeDiff[] = [];
      const touchedIds = new Map<NodeID, string>();
      for (const p of candidatePatches) {
        for (const op of p.mutates) {
          touchedIds.set(op.kind === "AddNode" ? op.node.id : op.nodeId, op.kind);
        }
      }
      for (const [nid, opKind] of touchedIds) {
        const b = base.graph.getNode(nid);
        const a = applied.graph.getNode(nid);
        changes.push({
          nodeId: nid,
          module: a?.module ?? b?.module ?? "unknown",
          nodeName: a?.name ?? b?.name ?? nid,
          opKind,
          beforeCode: b ? resolveTemplate(b.body, base.graph, b) : undefined,
          afterCode: a ? resolveTemplate(a.body, applied.graph, a) : undefined,
        });
      }

      this.previews.set(sp.slug, {
        slug: sp.slug,
        url: `https://${sp.slug}.preview.ket.app`,
        goalId: sp.goalId,
        author: sp.author,
        baseEnv: sp.baseEnv,
        baseFrontierAtBuild: base.frontierLabel,
        patchIds: [...sp.patchIds],
        status: sp.status as PreviewStatus,
        gates: {
          algebraClean: applied.superpositions.length === 0 && applied.causalConflicts.length === 0,
          typecheckOk: sp.status !== "failed",
          witnessesOk: sp.status !== "failed",
          humanApproved: Boolean(sp.approvedBy),
        },
        approvedBy: sp.approvedBy,
        promotedTo: sp.promotedTo,
        createdAt: sp.createdAt,
        refreshedAt: sp.refreshedAt,
        autoRefreshCount: sp.autoRefreshCount,
        superpositions: applied.superpositions.map((s) => ({
          nodeId: s.nodeId,
          variantPatchIds: s.variants.map((v) => v.patchId),
        })),
        causalConflicts: applied.causalConflicts,
        typeErrors: [],
        witnessResults: [],
        changes,
      });
    }
  }

  private async refreshOpenPreviews(
    excludeSlug?: string,
  ): Promise<{ slug: string; status: PreviewStatus; baseFrontier: string }[]> {
    const refreshed: { slug: string; status: PreviewStatus; baseFrontier: string }[] = [];
    for (const [slug, pv] of this.previews) {
      if (slug === excludeSlug || pv.status === "promoted") continue;
      const updated = await this.evaluatePreview({
        slug: pv.slug,
        goalId: pv.goalId,
        author: pv.author,
        baseEnv: pv.baseEnv,
        patchIds: pv.patchIds,
        approvedBy: pv.approvedBy,
        createdAt: pv.createdAt,
        autoRefreshCount: pv.autoRefreshCount + 1,
        requireApproval: !pv.gates.humanApproved,
      });
      this.previews.set(slug, updated);
      refreshed.push({
        slug,
        status: updated.status,
        baseFrontier: updated.baseFrontierAtBuild,
      });
    }
    return refreshed;
  }

  private materializeCut(patchIds: PatchID[]) {
    let curGraph = this.seedGraph.clone();
    const witnessesById = new Map<string, Witness>();
    for (const w of this.seedWitnesses) witnessesById.set(w.id, w);

    const patches = patchIds
      .map((id) => this.patchCatalog.get(id))
      .filter((p): p is CausalPatch => Boolean(p));

    // Apply in sequential admission order for base cuts so successive edits on the same node layer cleanly
    let lastSuperpositions: SuperpositionNode[] = [];
    let lastCausal: CausalConflict[] = [];
    let lastStructural: ReturnType<typeof applyPatchSet>["structuralConflicts"] = [];

    for (const p of patches) {
      const res = applyPatchSet(curGraph, [p]);
      curGraph = res.graph;
      lastSuperpositions = res.superpositions;
      lastCausal = res.causalConflicts;
      lastStructural = res.structuralConflicts;
      for (const w of p.witnesses) witnessesById.set(w.id, w);
    }

    return {
      graph: curGraph,
      witnesses: [...witnessesById.values()],
      superpositions: lastSuperpositions,
      causalConflicts: lastCausal,
      structuralConflicts: lastStructural,
    };
  }

  private async evaluatePreview(params: {
    slug: string;
    goalId?: string;
    author: string;
    baseEnv: ReleaseEnvName;
    patchIds: PatchID[];
    approvedBy?: string;
    createdAt: string;
    autoRefreshCount: number;
    requireApproval: boolean;
  }): Promise<PreviewEnvironment> {
    const base = this.envs.get(params.baseEnv)!;
    const candidatePatches = params.patchIds
      .filter((id) => !base.patchIds.includes(id))
      .map((id) => this.patchCatalog.get(id))
      .filter((p): p is CausalPatch => Boolean(p));

    // Apply candidate patches simultaneously against base.graph to detect true A ⊕ B collisions cleanly!
    const applied = applyPatchSet(base.graph, candidatePatches);
    const witnessesById = new Map<string, Witness>();
    for (const w of base.witnesses) witnessesById.set(w.id, w);
    for (const p of candidatePatches) {
      for (const w of p.witnesses) witnessesById.set(w.id, w);
    }

    const algebraClean =
      applied.superpositions.length === 0 &&
      applied.causalConflicts.length === 0 &&
      applied.structuralConflicts.length === 0;

    const verification = algebraClean
      ? await verifyLens(applied.graph, [...witnessesById.values()], {
          sourceDir: this.sourceDir,
        })
      : null;

    const typecheckOk = Boolean(algebraClean && verification && verification.typeErrors.length === 0);
    const witnessesOk = Boolean(algebraClean && verification && verification.ok);
    const humanApproved = Boolean(params.approvedBy);

    let status: PreviewStatus;
    if (applied.superpositions.length > 0) {
      status = "superposition";
    } else if (applied.causalConflicts.length > 0) {
      status = "causal_conflict";
    } else if (!algebraClean || !typecheckOk || !witnessesOk) {
      status = "failed";
    } else if (params.requireApproval && !humanApproved) {
      status = "needs_approval";
    } else {
      status = "ready";
    }

    // Build concrete before/after code diffs against base.graph for every touched node
    const touchedIds = new Map<NodeID, string>();
    for (const p of candidatePatches) {
      for (const op of p.mutates) {
        const nid = op.kind === "AddNode" ? op.node.id : op.nodeId;
        touchedIds.set(nid, op.kind);
      }
    }

    const changes: PreviewCodeDiff[] = [];
    for (const [nid, opKind] of touchedIds) {
      const beforeNode = base.graph.getNode(nid);
      const afterNode = applied.graph.getNode(nid);
      changes.push({
        nodeId: nid,
        module: afterNode?.module ?? beforeNode?.module ?? "unknown",
        nodeName: afterNode?.name ?? beforeNode?.name ?? nid,
        opKind,
        beforeCode: beforeNode ? resolveTemplate(beforeNode.body, base.graph, beforeNode) : undefined,
        afterCode: afterNode ? resolveTemplate(afterNode.body, applied.graph, afterNode) : undefined,
      });
    }

    return {
      slug: params.slug,
      url: `https://${params.slug}.preview.ket.app`,
      goalId: params.goalId,
      author: params.author,
      baseEnv: params.baseEnv,
      baseFrontierAtBuild: base.frontierLabel,
      patchIds: [...params.patchIds],
      status,
      gates: {
        algebraClean,
        typecheckOk,
        witnessesOk,
        humanApproved,
      },
      approvedBy: params.approvedBy,
      createdAt: params.createdAt,
      refreshedAt: new Date().toISOString(),
      autoRefreshCount: params.autoRefreshCount,
      superpositions: applied.superpositions.map((sp) => ({
        nodeId: sp.nodeId,
        variantPatchIds: sp.variants.map((v) => v.patchId),
      })),
      causalConflicts: applied.causalConflicts,
      typeErrors: verification?.typeErrors ?? [],
      witnessResults: verification?.witnessResults ?? [],
      changes,
    };
  }
}
