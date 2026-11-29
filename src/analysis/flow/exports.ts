/**
 * Exported callables of a JS/TS module, for the cross-file flow check (0.7.1).
 *
 * Export forms understood: `export function f`, `export async function f`, `export const f = (...) => ...`,
 * `export default function`, `export default f`, `export { f, g as h }`, `module.exports = { f, g }`,
 * `module.exports.f = ...`, `exports.f = ...`, `module.exports = f`, plus methods: `this.m = function` inside an
 * exported constructor function, `Ctor.prototype.m = ...`, methods of an exported class, properties of an exported
 * object literal. A method is keyed `Export.m` (`default.m` for a default export).
 */
import { chainOf, childNodes, isFunctionNode, unwrap, type N } from '../web/taint';

export interface Callable {
  /** `f`, `default`, `UserDAO`, `UserDAO.getUserByUserName`, `default.m`. */
  exportPath: string;
  fn: N;
  /** Ancestors of `fn` (Program first), as the walk helpers provide them. */
  ancestors: N[];
}

interface Entity {
  kind: 'fn' | 'class' | 'obj';
  node: N;
  anc: N[];
  local: string | null;
}

/** Depth-first walk that starts from `base` ancestors, so scope chains of nested nodes stay complete. */
export function walkFrom(root: N, base: N[], visit: (node: N, ancestors: N[]) => boolean | void): void {
  const ancestors = [...base];
  const go = (node: N): void => {
    if (visit(node, ancestors) === false) return;
    ancestors.push(node);
    for (const c of childNodes(node)) go(c);
    ancestors.pop();
  };
  go(root);
}

function asEntity(expr: N, anc: N[], local: string | null): Entity | null {
  const x = unwrap(expr);
  if (!x) return null;
  if (x.type === 'FunctionDeclaration' || x.type === 'FunctionExpression' || x.type === 'ArrowFunctionExpression') return { kind: 'fn', node: x, anc, local };
  if (x.type === 'ClassDeclaration' || x.type === 'ClassExpression') return { kind: 'class', node: x, anc, local };
  if (x.type === 'ObjectExpression') return { kind: 'obj', node: x, anc, local };
  return null;
}

function propKey(p: N): string | null {
  if (p.type !== 'ObjectProperty' && p.type !== 'ObjectMethod') return null;
  if (p.computed) return null;
  if (p.key.type === 'Identifier') return p.key.name;
  if (p.key.type === 'StringLiteral') return p.key.value;
  return null;
}

const isFnExpr = (x: N): boolean => !!x && (x.type === 'FunctionExpression' || x.type === 'ArrowFunctionExpression');

export function collectCallables(file: N): Callable[] {
  const program = file.program ?? file;
  const body: N[] = program.body ?? [];
  const decls = new Map<string, Entity>();
  const declare = (name: string, expr: N, anc: N[]): void => {
    const e = asEntity(expr, anc, name);
    if (e) decls.set(name, e);
  };
  for (const s of body) {
    const wrapped = s.type === 'ExportNamedDeclaration' || s.type === 'ExportDefaultDeclaration';
    const stmt = wrapped ? s.declaration : s;
    const anc = wrapped ? [program, s] : [program];
    if (!stmt) continue;
    if ((stmt.type === 'FunctionDeclaration' || stmt.type === 'ClassDeclaration') && stmt.id) declare(stmt.id.name, stmt, anc);
    else if (stmt.type === 'VariableDeclaration') {
      for (const d of stmt.declarations) if (d.id.type === 'Identifier' && d.init) declare(d.id.name, d.init, [...anc, stmt, d]);
    }
  }

  const exported: Array<{ name: string; entity: Entity }> = [];
  const addExport = (name: string, entity: Entity | null): void => {
    if (entity) exported.push({ name, entity });
  };
  const fromExpr = (expr: N, anc: N[]): Entity | null => {
    const x = unwrap(expr);
    if (x?.type === 'Identifier') return decls.get(x.name) ?? null;
    return asEntity(x, anc, null);
  };
  for (const s of body) {
    if (s.type === 'ExportNamedDeclaration') {
      if (s.declaration) {
        const d = s.declaration;
        if ((d.type === 'FunctionDeclaration' || d.type === 'ClassDeclaration') && d.id) addExport(d.id.name, decls.get(d.id.name) ?? null);
        else if (d.type === 'VariableDeclaration') for (const dec of d.declarations) if (dec.id.type === 'Identifier') addExport(dec.id.name, decls.get(dec.id.name) ?? null);
      } else if (!s.source) {
        for (const sp of s.specifiers ?? []) {
          if (sp.type !== 'ExportSpecifier') continue;
          addExport(sp.exported.name ?? sp.exported.value, decls.get(sp.local.name) ?? null);
        }
      }
    } else if (s.type === 'ExportDefaultDeclaration') {
      const d = s.declaration;
      if ((d.type === 'FunctionDeclaration' || d.type === 'ClassDeclaration') && d.id) addExport('default', decls.get(d.id.name) ?? asEntity(d, [program, s], d.id.name));
      else addExport('default', fromExpr(d, [program, s]));
    } else if (s.type === 'ExpressionStatement' && unwrap(s.expression)?.type === 'AssignmentExpression') {
      const a = unwrap(s.expression);
      if (a.operator !== '=') continue;
      const left = chainOf(a.left);
      if (!left) continue;
      const anc = [program, s, a];
      if (left.length === 2 && left[0] === 'module' && left[1] === 'exports') {
        const right = unwrap(a.right);
        if (right?.type === 'ObjectExpression') {
          for (const p of right.properties) {
            const key = propKey(p);
            if (!key) continue;
            if (p.type === 'ObjectMethod') addExport(key, { kind: 'fn', node: p, anc: [...anc, right], local: null });
            else addExport(key, fromExpr(p.value, [...anc, right, p]));
          }
        } else addExport('default', fromExpr(right, anc));
      } else if ((left.length === 3 && left[0] === 'module' && left[1] === 'exports') || (left.length === 2 && left[0] === 'exports')) {
        addExport(left[left.length - 1]!, fromExpr(a.right, anc));
      }
    }
  }

  const out: Callable[] = [];
  const seen = new Set<string>();
  const add = (exportPath: string, fn: N, ancestors: N[]): void => {
    const key = `${exportPath}@${fn.start}`;
    if (seen.has(key) || !fn.body) return;
    seen.add(key);
    out.push({ exportPath, fn, ancestors });
  };
  for (const { name, entity } of exported) expand(name, entity, body, program, decls, add);
  return out;
}

function expand(name: string, entity: Entity, body: N[], program: N, decls: Map<string, Entity>, add: (path: string, fn: N, anc: N[]) => void): void {
  if (entity.kind === 'fn') {
    const ctor = entity.node;
    add(name, ctor, entity.anc);
    if (!ctor.body || ctor.body.type !== 'BlockStatement') return;
    // constructor function: `this.m = function () {}` / `this.m = localFn`
    const base = [...entity.anc, ctor];
    const locals = new Map<string, { fn: N; anc: N[] }>();
    walkFrom(ctor.body, base, (n, anc) => {
      if (n !== ctor.body && isFnExpr(n)) return false;
      if (n.type === 'FunctionDeclaration' && n.id) {
        locals.set(n.id.name, { fn: n, anc: [...anc] });
        return false;
      }
      if (n.type === 'VariableDeclarator' && n.id.type === 'Identifier' && n.init && isFnExpr(unwrap(n.init))) locals.set(n.id.name, { fn: unwrap(n.init), anc: [...anc, n] });
      return undefined;
    });
    walkFrom(ctor.body, base, (n, anc) => {
      if (n !== ctor.body && (isFnExpr(n) || n.type === 'FunctionDeclaration')) return false;
      if (n.type !== 'AssignmentExpression' || n.operator !== '=') return undefined;
      const left = chainOf(n.left);
      if (!left || left.length !== 2 || left[0] !== 'this') return undefined;
      const right = unwrap(n.right);
      if (isFnExpr(right)) add(`${name}.${left[1]}`, right, [...anc, n]);
      else if (right?.type === 'Identifier' && locals.has(right.name)) add(`${name}.${left[1]}`, locals.get(right.name)!.fn, locals.get(right.name)!.anc);
      return undefined;
    });
    // `Ctor.prototype.m = function` and static `Ctor.m = function`
    if (entity.local) {
      for (const s of body) {
        const e = s.type === 'ExpressionStatement' ? unwrap(s.expression) : null;
        if (!e || e.type !== 'AssignmentExpression' || e.operator !== '=') continue;
        const left = chainOf(e.left);
        if (!left || left[0] !== entity.local) continue;
        const m = left.length === 3 && left[1] === 'prototype' ? left[2] : left.length === 2 && left[1] !== 'prototype' ? left[1] : null;
        const right = unwrap(e.right);
        if (m && isFnExpr(right)) add(`${name}.${m}`, right, [program, s, e]);
      }
    }
  } else if (entity.kind === 'class') {
    const cls = entity.node;
    for (const m of cls.body?.body ?? []) {
      if ((m.type === 'ClassMethod' || m.type === 'ClassPrivateMethod') && m.key?.type === 'Identifier' && m.kind === 'method') add(`${name}.${m.key.name}`, m, [...entity.anc, cls, cls.body]);
      else if (m.type === 'ClassProperty' && m.key?.type === 'Identifier' && m.value && isFnExpr(unwrap(m.value))) add(`${name}.${m.key.name}`, unwrap(m.value), [...entity.anc, cls, cls.body, m]);
    }
  } else {
    for (const p of entity.node.properties) {
      const key = propKey(p);
      if (!key) continue;
      if (p.type === 'ObjectMethod') {
        add(`${name}.${key}`, p, [...entity.anc, entity.node]);
        continue;
      }
      const v = unwrap(p.value);
      if (isFnExpr(v)) add(`${name}.${key}`, v, [...entity.anc, entity.node, p]);
      else if (v?.type === 'Identifier' && decls.get(v.name)?.kind === 'fn') add(`${name}.${key}`, decls.get(v.name)!.node, decls.get(v.name)!.anc);
    }
  }
}
