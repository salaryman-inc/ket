declare namespace NodeJS {
  interface ProcessEnv {
    [key: string]: string | undefined;
  }
}

declare const process: {
  env: NodeJS.ProcessEnv;
  pid: number;
};

declare class URL {
  constructor(input: string, base?: string);
  readonly protocol: string;
  readonly hostname: string;
  readonly port: string;
  readonly origin: string;
  readonly pathname: string;
  readonly search: string;
  readonly hash: string;
  readonly username: string;
  readonly password: string;
  toString(): string;
}

declare class Buffer extends Uint8Array {
  static from(input: string | Uint8Array, encoding?: string): Buffer;
  static concat(list: ReadonlyArray<Uint8Array>): Buffer;
  static byteLength(input: string, encoding?: string): number;
  indexOf(value: string | number | Uint8Array, byteOffset?: number): number;
  subarray(start?: number, end?: number): Buffer;
  toString(encoding?: string, start?: number, end?: number): string;
}

declare module "child_process" {
  export interface WritableStreamLike {
    write(chunk: string | Uint8Array): boolean;
    end(): void;
  }
  export interface ReadableStreamLike {
    on(event: "data", listener: (chunk: Buffer) => void): this;
    on(event: "close" | "end", listener: () => void): this;
  }
  export interface ChildProcess {
    stdin: WritableStreamLike | null;
    stdout: ReadableStreamLike | null;
    stderr: ReadableStreamLike | null;
    killed: boolean;
    kill(): boolean;
    on(event: "exit", listener: (code: number | null) => void): this;
    on(event: "error", listener: (err: Error) => void): this;
  }
  export interface SpawnOptions {
    cwd?: string;
    env?: NodeJS.ProcessEnv;
    stdio?: "pipe";
    shell?: boolean;
  }
  export function spawn(
    command: string,
    args?: ReadonlyArray<string>,
    options?: SpawnOptions
  ): ChildProcess;
}

declare module "fs" {
  export function existsSync(path: string): boolean;
  export function readFileSync(path: string, encoding: "utf8"): string;
}

declare module "path" {
  export function join(...paths: string[]): string;
  export function dirname(p: string): string;
  export function basename(p: string): string;
}

declare module "vscode" {
  export interface Disposable {
    dispose(): void;
  }

  export class Uri {
    readonly scheme: string;
    readonly fsPath: string;
    toString(skipEncoding?: boolean): string;
    static parse(value: string, strict?: boolean): Uri;
    static file(path: string): Uri;
  }

  export class Position {
    readonly line: number;
    readonly character: number;
    constructor(line: number, character: number);
  }

  export class Range {
    readonly start: Position;
    readonly end: Position;
    constructor(start: Position, end: Position);
    constructor(startLine: number, startChar: number, endLine: number, endChar: number);
  }

  export enum DiagnosticSeverity {
    Error = 0,
    Warning = 1,
    Information = 2,
    Hint = 3
  }

  export class Diagnostic {
    range: Range;
    message: string;
    severity: DiagnosticSeverity;
    source?: string;
    code?: string | number;
    constructor(range: Range, message: string, severity?: DiagnosticSeverity);
  }

  export interface DiagnosticCollection extends Disposable {
    set(uri: Uri, diagnostics: ReadonlyArray<Diagnostic> | undefined): void;
    delete(uri: Uri): void;
    clear(): void;
  }

  export class MarkdownString {
    value: string;
    isTrusted?: boolean;
    constructor(value?: string, supportThemeIcons?: boolean);
  }

  export class Hover {
    contents: MarkdownString | ReadonlyArray<MarkdownString>;
    range?: Range;
    constructor(contents: MarkdownString | ReadonlyArray<MarkdownString>, range?: Range);
  }

  export interface Command {
    title: string;
    command: string;
    arguments?: unknown[];
  }

  export class CodeLens {
    range: Range;
    command?: Command;
    constructor(range: Range, command?: Command);
  }

  export class CodeActionKind {
    static readonly QuickFix: CodeActionKind;
  }

  export class CodeAction {
    title: string;
    kind?: CodeActionKind;
    command?: Command;
    constructor(title: string, kind?: CodeActionKind);
  }

  export interface TextDocument {
    readonly uri: Uri;
    readonly languageId: string;
    readonly version: number;
    getText(): string;
  }

  export interface TextDocumentChangeEvent {
    readonly document: TextDocument;
  }

  export interface WorkspaceFolder {
    readonly uri: Uri;
    readonly name: string;
    readonly index: number;
  }

  export interface ConfigurationInspect<T> {
    key: string;
    defaultValue?: T;
    globalValue?: T;
    workspaceValue?: T;
    workspaceFolderValue?: T;
  }

  export interface WorkspaceConfiguration {
    get<T>(section: string, defaultValue: T): T;
    inspect?<T>(section: string): ConfigurationInspect<T> | undefined;
  }

  export enum StatusBarAlignment {
    Left = 1,
    Right = 2
  }

  export class ThemeColor {
    constructor(id: string);
  }

  export interface StatusBarItem extends Disposable {
    text: string;
    tooltip?: string;
    command?: string;
    backgroundColor?: ThemeColor;
    show(): void;
    hide(): void;
  }

  export interface Terminal extends Disposable {
    show(preserveFocus?: boolean): void;
    sendText(text: string, addNewLine?: boolean): void;
  }

  export interface OutputChannel extends Disposable {
    appendLine(value: string): void;
    show(preserveFocus?: boolean): void;
  }

  export interface ExtensionContext {
    readonly subscriptions: Disposable[];
  }

  export interface CancellationToken {
    readonly isCancellationRequested: boolean;
  }

  export interface CodeActionContext {
    readonly diagnostics: ReadonlyArray<Diagnostic>;
  }

  export type DocumentSelector = ReadonlyArray<{ scheme: string }>;

  export enum TaskScope {
    Global = 1,
    Workspace = 2
  }

  export enum TaskRevealKind {
    Always = 1,
    Silent = 2,
    Never = 3
  }

  export enum TaskPanelKind {
    Shared = 1,
    Dedicated = 2,
    New = 3
  }

  export interface TaskDefinition {
    readonly type: string;
    [name: string]: unknown;
  }

  export interface TaskPresentationOptions {
    reveal?: TaskRevealKind;
    focus?: boolean;
    panel?: TaskPanelKind;
    showReuseMessage?: boolean;
    clear?: boolean;
  }

  export interface ProcessExecutionOptions {
    cwd?: string;
    env?: { [key: string]: string };
  }

  export class ProcessExecution {
    readonly process: string;
    readonly args: string[];
    readonly options?: ProcessExecutionOptions;
    constructor(process: string, args: string[], options?: ProcessExecutionOptions);
  }

  export class Task {
    presentationOptions: TaskPresentationOptions;
    constructor(
      taskDefinition: TaskDefinition,
      scope: WorkspaceFolder | TaskScope,
      name: string,
      source: string,
      execution?: ProcessExecution
    );
  }

  export interface TaskExecution {
    readonly task: Task;
    terminate(): void;
  }

  export namespace tasks {
    export function executeTask(task: Task): Promise<TaskExecution>;
  }

  export namespace workspace {
    export const isTrusted: boolean;
    export const workspaceFolders: ReadonlyArray<WorkspaceFolder> | undefined;
    export const textDocuments: ReadonlyArray<TextDocument>;
    export function getConfiguration(section?: string): WorkspaceConfiguration;
    export function onDidGrantWorkspaceTrust(listener: () => void): Disposable;
    export function onDidOpenTextDocument(listener: (doc: TextDocument) => void): Disposable;
    export function onDidChangeTextDocument(
      listener: (ev: TextDocumentChangeEvent) => void
    ): Disposable;
    export function onDidSaveTextDocument(listener: (doc: TextDocument) => void): Disposable;
    export function onDidCloseTextDocument(listener: (doc: TextDocument) => void): Disposable;
  }

  export namespace languages {
    export function createDiagnosticCollection(name?: string): DiagnosticCollection;
    export function registerHoverProvider(
      selector: DocumentSelector,
      provider: {
        provideHover(
          document: TextDocument,
          position: Position,
          token: CancellationToken
        ): Promise<Hover | undefined>;
      }
    ): Disposable;
    export function registerCodeLensProvider(
      selector: DocumentSelector,
      provider: {
        provideCodeLenses(
          document: TextDocument,
          token: CancellationToken
        ): Promise<CodeLens[]>;
      }
    ): Disposable;
    export function registerCodeActionsProvider(
      selector: DocumentSelector,
      provider: {
        provideCodeActions(
          document: TextDocument,
          range: Range,
          context: CodeActionContext,
          token: CancellationToken
        ): Promise<CodeAction[]>;
      }
    ): Disposable;
  }

  export namespace window {
    export function createStatusBarItem(
      alignment?: StatusBarAlignment,
      priority?: number
    ): StatusBarItem;
    export function createOutputChannel(name: string): OutputChannel;
    export function createTerminal(name: string): Terminal;
    export function showInformationMessage(message: string): Promise<string | undefined>;
    export function showWarningMessage(message: string): Promise<string | undefined>;
    export function showErrorMessage(message: string): Promise<string | undefined>;
  }

  export namespace commands {
    export function registerCommand(
      command: string,
      callback: (...args: unknown[]) => unknown
    ): Disposable;
  }

  export namespace env {
    export function openExternal(target: Uri): Promise<boolean>;
  }
}
