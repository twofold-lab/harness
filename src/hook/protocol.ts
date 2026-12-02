export interface HookCommonInput {
  conversationId: string;
  workspacePaths?: string[];
  transcriptPath?: string;
  artifactDirectoryPath?: string;
  modelName?: string;
  lastUserInput?: string;
  hookEventName:
    | "SessionStart"
    | "PreToolUse"
    | "PostToolUse"
    | "PreInvocation"
    | "PostInvocation"
    | "Stop";
  cwd: string;
}

export interface HookToolCall {
  id: string;
  name: string;
  args: Record<string, unknown>;
}

export interface PreToolUseInput extends HookCommonInput {
  hookEventName: "PreToolUse";
  toolCall: HookToolCall;
  stepIdx: number;
}

export interface PostToolUseInput extends HookCommonInput {
  hookEventName: "PostToolUse";
  toolCall: HookToolCall;
  stepIdx: number;
  error?: string;
}

export interface PreInvocationInput extends HookCommonInput {
  hookEventName: "PreInvocation";
  invocationNum: number;
  initialNumSteps?: number;
}

export interface PostInvocationInput extends HookCommonInput {
  hookEventName: "PostInvocation";
  invocationNum: number;
  initialNumSteps?: number;
}

export interface StopHookInput extends HookCommonInput {
  hookEventName: "Stop";
  executionNum: number;
  terminationReason: string;
  error?: string;
  fullyIdle: boolean;
  continuationActive: boolean;
}

export type AnyHookInput =
  | (HookCommonInput & { hookEventName: "SessionStart" })
  | PreToolUseInput
  | PostToolUseInput
  | PreInvocationInput
  | PostInvocationInput
  | StopHookInput;

export interface InjectedStep {
  systemMessage?: {
    systemMessage: string;
    metadata?: Record<string, unknown>;
  };
  userMessage?: string;
  errorMessage?: {
    userMessage: string;
  };
}

export interface HookOutput {
  decision?: "allow" | "deny" | "ask" | "force_ask" | "continue";
  reason?: string;
  overwrite?: Record<string, unknown>;
  permissionOverrides?: string[];
  injectSteps?: InjectedStep[];
  terminationBehavior?: "terminate" | "force_continue" | "";
}
