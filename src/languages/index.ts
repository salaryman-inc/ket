import { LanguageRegistry } from "../core/language-adapter.ts";
import { linkTauriCommands } from "./tauri-bridge.ts";

/**
 * Create the default lazy-loading ket LanguageRegistry.
 *
 * Tier-1 built-in adapters (`ts`, `py`, `svelte`, `rs`) are registered via dynamic `import()`
 * loaders so a pure TypeScript repo never loads Rust/Python/Svelte code at startup, while
 * polyglot repos (such as Tauri: Rust + Svelte + TS) automatically detect, load, and unify
 * all present languages into ONE SemanticGraph with cross-language IPC resource edges!
 */
export function createDefaultLanguageRegistry(): LanguageRegistry {
  const registry = new LanguageRegistry();

  registry.registerLazy("ts", [".ts", ".tsx"], async () => {
    const mod = await import("./typescript-adapter.ts");
    return mod.createTypeScriptAdapter();
  });

  registry.registerLazy("py", [".py"], async () => {
    const mod = await import("./python-adapter.ts");
    return mod.createPythonAdapter();
  });

  registry.registerLazy("svelte", [".svelte"], async () => {
    const mod = await import("./svelte-adapter.ts");
    return mod.createSvelteAdapter();
  });

  registry.registerLazy("rs", [".rs"], async () => {
    const mod = await import("./rust-adapter.ts");
    return mod.createRustAdapter();
  });

  // Cross-language Tauri `#[tauri::command]` <-> `invoke()` resource linker
  registry.registerResourceLinker(linkTauriCommands);

  return registry;
}

export { LanguageRegistry, verifyExternalPluginDigest } from "../core/language-adapter.ts";
export type {
  ExternalLanguagePluginPin,
  LanguageAdapter,
  LanguageBindRequest,
  LanguageBindResult,
  LanguageIngestOutput,
  PolyglotResourceLinkResult,
} from "../core/language-adapter.ts";
export { extractTauriInvokeCalls, isRustTauriCommandHandler, linkTauriCommands } from "./tauri-bridge.ts";
