/** Which LLM SDKs a file uses, and which local names are bound to them. */
import type { N } from './ast';
import { walk, patternNames, stringValue } from './ast';

export const LLM_MODULE_RE =
  /^(?:openai(?:\/.*)?|@anthropic-ai\/(?:sdk|bedrock-sdk|vertex-sdk)(?:\/.*)?|ai|@ai-sdk\/[\w.-]+|langchain(?:\/.*)?|@langchain\/[\w.-]+(?:\/.*)?|@google\/generative-ai|@google\/genai|@mistralai\/[\w.-]+|groq-sdk|ollama(?:\/.*)?|@modelcontextprotocol\/sdk(?:\/.*)?|@openrouter\/[\w.-]+|cohere-ai|@huggingface\/inference|@azure\/openai)$/;

export const PY_LLM_RE = /^\s*(?:import|from)\s+(?:openai|anthropic|langchain(?:_[\w]+)?|litellm|google\.generativeai|mistralai|groq|ollama|cohere)\b/m;

export function pyUsesLlm(source: string): boolean {
  return PY_LLM_RE.test(source);
}

export interface JsSdkInfo {
  /** Local names bound to an LLM SDK import (named, default, namespace, require). */
  names: Set<string>;
  /** Local name -> module specifier. */
  modules: Map<string, string>;
  /** Local names of identifiers imported from a local module that looks like an LLM client holder. */
  localClients: Set<string>;
  /** child_process / shell helper names. */
  cp: Set<string>;
  /** Local names bound to the fs module (namespace) and directly imported fs functions. */
  fsNs: Set<string>;
  fsFns: Set<string>;
  /** Names bound to `vm`. */
  vm: Set<string>;
  /** True when the file imports any LLM SDK (or a local LLM client module). */
  usesLlm: boolean;
}

const LOCAL_CLIENT_RE = /^(?:openai|anthropic|groq|mistral|gemini|genai|llm|ollama)(?:client)?$/i;
const LOCAL_MOD_RE = /^(?:\.|@\/|~\/|\$lib\/|src\/)/;
const CP_MODULE_RE = /^(?:node:)?child_process$|^execa$|^shelljs$|^cross-spawn$/;
const FS_MODULE_RE = /^(?:node:)?fs(?:\/promises)?$|^fs-extra$/;

function bindImportSpecifiers(decl: N, mod: string, info: JsSdkInfo): void {
  for (const s of decl.specifiers ?? []) {
    const local = s.local?.name as string | undefined;
    if (!local) continue;
    record(local, s.type === 'ImportSpecifier' ? (s.imported.name ?? s.imported.value) : s.type === 'ImportNamespaceSpecifier' ? '*' : 'default', mod, info);
  }
}

function record(local: string, imported: string, mod: string, info: JsSdkInfo): void {
  if (LLM_MODULE_RE.test(mod)) {
    info.names.add(local);
    info.modules.set(local, mod);
    info.usesLlm = true;
  } else if (CP_MODULE_RE.test(mod)) {
    info.cp.add(local);
  } else if (FS_MODULE_RE.test(mod)) {
    if (imported === '*' || imported === 'default' || imported === 'promises') info.fsNs.add(local);
    else info.fsFns.add(local);
  } else if (/^(?:node:)?vm$/.test(mod)) {
    info.vm.add(local);
  } else if (LOCAL_MOD_RE.test(mod) && LOCAL_CLIENT_RE.test(local)) {
    info.localClients.add(local);
    info.usesLlm = true;
  }
}

export function jsSdkInfo(program: N): JsSdkInfo {
  const info: JsSdkInfo = { names: new Set(), modules: new Map(), localClients: new Set(), cp: new Set(), fsNs: new Set(), fsFns: new Set(), vm: new Set(), usesLlm: false };
  walk(program, (n) => {
    if (n.type === 'ImportDeclaration') {
      bindImportSpecifiers(n, n.source.value, info);
      return false;
    }
    if (n.type === 'VariableDeclarator' && n.init) {
      // const x = require('m') / const { a } = require('m') / const x = await import('m')
      let init = n.init;
      if (init.type === 'AwaitExpression') init = init.argument;
      if (init.type === 'CallExpression' && init.callee.type === 'Identifier' && init.callee.name === 'promisify' && init.arguments[0]?.type === 'Identifier' && info.cp.has(init.arguments[0].name) && n.id.type === 'Identifier') {
        info.cp.add(n.id.name);
      }
      const isRequire = init.type === 'CallExpression' && init.callee.type === 'Identifier' && init.callee.name === 'require';
      const isImport = init.type === 'CallExpression' && init.callee.type === 'Import';
      if ((isRequire || isImport) && init.arguments.length > 0) {
        const mod = stringValue(init.arguments[0]);
        if (mod) {
          if (n.id.type === 'Identifier') record(n.id.name, '*', mod, info);
          else for (const name of patternNames(n.id)) record(name, name, mod, info);
        }
      }
    }
    return true;
  });
  return info;
}
