import { opTargetNodeId } from "./algebra.ts";
import type { CausalPatch, NodeID, PatchID, Witness } from "./types.ts";

export type LedgerEvent =
  | {
      kind: "patch_collapsed";
      patch: CausalPatch;
      frontierLabel: string;
    }
  | {
      kind: "superposition_synthesized";
      goalId: string;
      nodeId: NodeID;
      variants: PatchID[];
      resolutionPatchId: PatchID;
      rationale: string;
    }
  | {
      kind: "patch_excised";
      goalId: string;
      patchId: PatchID;
      reason: string;
      counterexampleWitness: Witness;
    }
  | {
      kind: "frontier_settled";
      goalId: string;
      settledId: string;
      patchIds: PatchID[];
    };

export interface GoalNarrative {
  goalId: string;
  authors: string[];
  finalityStatus: "settled" | "tentative" | "partially_excised";
  patchesLanded: { id: PatchID; author: string; intent: string }[];
  patchesExcised: { id: PatchID; reason: string; witnessId: string }[];
  nodeChanges: {
    added: NodeID[];
    renamed: string[];
    moved: string[];
    mutated: NodeID[];
  };
  superpositionsResolved: {
    nodeId: NodeID;
    variants: PatchID[];
    rationale: string;
  }[];
  verifiedWitnessIds: string[];
}

/**
 * Gap #6 Prototype: Intent-Grouped Narrative Projector ("Synthetic PRs").
 *
 * Projects a branchless, high-velocity Patch DAG by `goalId` into a clean,
 * human-readable semantic story showing what changed, which superpositions were
 * synthesized, what async probes excised, and which witnesses prove correctness.
 */
export class NarrativeLedger {
  private readonly events: LedgerEvent[] = [];

  record(event: LedgerEvent): void {
    this.events.push(event);
  }

  projectGoalStory(goalId: string): GoalNarrative {
    const authors = new Set<string>();
    const patchesLanded: GoalNarrative["patchesLanded"] = [];
    const patchesExcised: GoalNarrative["patchesExcised"] = [];
    const added = new Set<NodeID>();
    const renamed: string[] = [];
    const moved: string[] = [];
    const mutated = new Set<NodeID>();
    const superpositionsResolved: GoalNarrative["superpositionsResolved"] = [];
    const witnessIds = new Set<string>();
    let settled = false;

    for (const evt of this.events) {
      if (evt.kind === "patch_collapsed" && evt.patch.goalId === goalId) {
        authors.add(evt.patch.author);
        patchesLanded.push({
          id: evt.patch.id,
          author: evt.patch.author,
          intent: evt.patch.intent,
        });
        for (const w of evt.patch.witnesses) witnessIds.add(w.id);
        for (const op of evt.patch.mutates) {
          if (op.kind === "AddNode") added.add(op.node.id);
          else if (op.kind === "RenameSymbol")
            renamed.push(`${op.nodeId} → ${op.newName}`);
          else if (op.kind === "MoveNode")
            moved.push(`${op.nodeId} → ${op.targetModule}`);
          else mutated.add(opTargetNodeId(op));
        }
      } else if (evt.kind === "superposition_synthesized" && evt.goalId === goalId) {
        superpositionsResolved.push({
          nodeId: evt.nodeId,
          variants: evt.variants,
          rationale: evt.rationale,
        });
      } else if (evt.kind === "patch_excised" && evt.goalId === goalId) {
        patchesExcised.push({
          id: evt.patchId,
          reason: evt.reason,
          witnessId: evt.counterexampleWitness.id,
        });
        witnessIds.add(evt.counterexampleWitness.id);
      } else if (evt.kind === "frontier_settled" && evt.goalId === goalId) {
        settled = true;
      }
    }

    const excisedSet = new Set(patchesExcised.map((e) => e.id));
    const survivingLanded = patchesLanded.filter((p) => !excisedSet.has(p.id));

    const finalityStatus: GoalNarrative["finalityStatus"] =
      patchesExcised.length > 0 && !settled
        ? "partially_excised"
        : settled
          ? "settled"
          : "tentative";

    return {
      goalId,
      authors: [...authors].sort(),
      finalityStatus,
      patchesLanded: survivingLanded,
      patchesExcised,
      nodeChanges: {
        added: [...added].sort(),
        renamed,
        moved,
        mutated: [...mutated].sort(),
      },
      superpositionsResolved,
      verifiedWitnessIds: [...witnessIds].sort(),
    };
  }

  renderSyntheticPR(goalId: string): string {
    const s = this.projectGoalStory(goalId);
    const lines: string[] = [
      `┌─ Synthetic PR [Goal: ${s.goalId}] ────────────────────────────────────`,
      `│ Status:   ${s.finalityStatus.toUpperCase()}`,
      `│ Authors:  ${s.authors.join(", ") || "(none)"}`,
      `│ Patches:  ${s.patchesLanded.length} settled, ${s.patchesExcised.length} excised by Loop-2 probes`,
    ];

    if (s.patchesLanded.length > 0) {
      lines.push("│ Landed Intents:");
      for (const p of s.patchesLanded) {
        lines.push(`│   ✓ [${p.id}] (${p.author}): ${p.intent}`);
      }
    }
    if (s.patchesExcised.length > 0) {
      lines.push("│ Caught & Excised Before Finality:");
      for (const e of s.patchesExcised) {
        lines.push(`│   ✗ [${e.id}] ${e.reason} (captured as ${e.witnessId})`);
      }
    }
    if (s.superpositionsResolved.length > 0) {
      lines.push("│ Superpositions Synthesized:");
      for (const sp of s.superpositionsResolved) {
        lines.push(`│   ⊕ ${sp.nodeId} (${sp.variants.join(" ⊕ ")}): ${sp.rationale}`);
      }
    }
    lines.push(
      `│ Semantic Delta: +${s.nodeChanges.added.length} added, ~${s.nodeChanges.mutated.length} mutated, ${s.nodeChanges.renamed.length} renamed, ${s.nodeChanges.moved.length} moved`,
    );
    lines.push(
      `│ Proof Witnesses (${s.verifiedWitnessIds.length}): ${s.verifiedWitnessIds.join(", ") || "(none)"}`,
    );
    lines.push("└──────────────────────────────────────────────────────────────────────");
    return lines.join("\n");
  }
}
