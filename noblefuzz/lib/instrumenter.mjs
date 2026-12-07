import { parse } from 'acorn';

const BITMAP_BITS = 22;
const BITMAP_MASK = (1 << BITMAP_BITS) - 1;

function featureId(filename, kind, offset) {
  const value = `${filename}\0${kind}\0${offset}`;
  let hash = 0x811c9dc5;
  for (let index = 0; index < value.length; index++) {
    hash ^= value.charCodeAt(index);
    hash = Math.imul(hash, 0x01000193);
  }
  return hash >>> 0 & BITMAP_MASK;
}

function walk(node, visit) {
  if (node === null || typeof node !== 'object') return;
  if (typeof node.type === 'string') visit(node);
  for (const [key, value] of Object.entries(node)) {
    if (key === 'start' || key === 'end' || key === 'loc' || key === 'range') continue;
    if (Array.isArray(value)) {
      for (const child of value) walk(child, visit);
    } else if (value !== null && typeof value === 'object') {
      walk(value, visit);
    }
  }
}

function directiveEnd(block) {
  let position = block.start + 1;
  for (const statement of block.body) {
    if (statement.type !== 'ExpressionStatement' || typeof statement.directive !== 'string') break;
    position = statement.end;
  }
  return position;
}

export function instrumentSource(source, filename = 'source.js') {
  const ast = parse(source, {
    ecmaVersion: 'latest',
    sourceType: 'module',
    allowHashBang: true,
    allowAwaitOutsideFunction: true,
  });
  const openEdits = new Map();
  const closeEdits = new Map();
  const instrumented = new Set();
  const insertOpen = (position, text) => {
    const list = openEdits.get(position) ?? [];
    list.push(text);
    openEdits.set(position, list);
  };
  const insertClose = (position, text) => {
    const list = closeEdits.get(position) ?? [];
    // LIFO so inner nodes close before outer nodes that end at the exact same offset.
    list.unshift(text);
    closeEdits.set(position, list);
  };
  const hitExpression = (kind, position) => `globalThis.__noblefuzzHit(${featureId(filename, kind, position)})`;
  const hit = (kind, position) => `${hitExpression(kind, position)};`;
  const blockEntry = (block, kind, directives = false) => {
    const key = `${kind}:${block.start}`;
    if (instrumented.has(key)) return;
    instrumented.add(key);
    insertOpen(directives ? directiveEnd(block) : block.start + 1, hit(kind, block.start));
  };
  const destination = (statement, kind, trailing = '') => {
    if (statement === null) return;
    if (statement.type === 'BlockStatement') {
      blockEntry(statement, kind);
      if (trailing.length > 0) insertClose(statement.end, trailing);
    } else {
      insertOpen(statement.start, `{${hit(kind, statement.start)}`);
      insertClose(statement.end, `}${trailing}`);
    }
  };
  const expressionDestination = (expression, kind) => {
    insertOpen(expression.start, `(${hitExpression(kind, expression.start)},`);
    insertClose(expression.end, ')');
  };

  walk(ast, (node) => {
    switch (node.type) {
      case 'FunctionDeclaration':
      case 'FunctionExpression':
      case 'ArrowFunctionExpression':
        if (node.body.type === 'BlockStatement') blockEntry(node.body, 'function', true);
        else expressionDestination(node.body, 'function-expression');
        break;
      case 'IfStatement':
        if (node.alternate === null) {
          destination(node.consequent, 'if-true', ` else {${hit('if-false', node.start)}}`);
        } else {
          destination(node.consequent, 'if-true');
          destination(node.alternate, 'if-false');
        }
        break;
      case 'ForStatement':
      case 'ForInStatement':
      case 'ForOfStatement':
      case 'WhileStatement':
      case 'DoWhileStatement':
        destination(node.body, 'loop-body');
        break;
      case 'ConditionalExpression':
        expressionDestination(node.consequent, 'conditional-true');
        expressionDestination(node.alternate, 'conditional-false');
        break;
      case 'LogicalExpression':
        expressionDestination(node.right, `logical-${node.operator}`);
        break;
      case 'SwitchCase': {
        const searchStart = node.test === null ? node.start + 7 : node.test.end;
        const searchEnd = node.consequent[0]?.start ?? node.end;
        const colon = source.indexOf(':', searchStart);
        if (colon !== -1 && colon < searchEnd) insertOpen(colon + 1, hit(node.test === null ? 'switch-default' : 'switch-case', node.start));
        break;
      }
      case 'CatchClause':
        blockEntry(node.body, 'catch');
        break;
      case 'TryStatement':
        if (node.finalizer !== null) blockEntry(node.finalizer, 'finally');
        break;
    }
  });

  const positions = [...new Set([...openEdits.keys(), ...closeEdits.keys()])].sort((a, b) => b - a);
  let result = source;
  for (const position of positions) {
    const closing = closeEdits.get(position)?.join('') ?? '';
    const opening = openEdits.get(position)?.join('') ?? '';
    result = `${result.slice(0, position)}${closing}${opening}${result.slice(position)}`;
  }
  return result;
}

function hitBucket(count) {
  if (count <= 1) return 0;
  if (count === 2) return 1;
  if (count === 3) return 2;
  if (count <= 7) return 3;
  if (count <= 15) return 4;
  if (count <= 31) return 5;
  if (count <= 127) return 6;
  return 7;
}

export class GuidanceTracker {
  constructor() {
    this.marks = new Uint16Array(1 << BITMAP_BITS);
    this.counts = new Uint8Array(1 << BITMAP_BITS);
    this.epoch = 0;
    this.prev = 0;
    this.active = false;
    this.touched = [];
    this.hit = (id) => {
      if (!this.active) return;
      const edge = ((this.prev >>> 1) ^ id) & BITMAP_MASK;
      this.prev = id;
      if (this.marks[edge] !== this.epoch) {
        this.marks[edge] = this.epoch;
        this.counts[edge] = 1;
        this.touched.push(edge);
      } else if (this.counts[edge] < 255) {
        this.counts[edge]++;
      }
    };
  }

  begin() {
    if (++this.epoch > 0xffff) {
      this.marks.fill(0);
      this.epoch = 1;
    }
    this.prev = 0;
    this.touched.length = 0;
    this.active = true;
  }

  finish() {
    this.active = false;
    return this.touched.map((edge) => `js:${edge.toString(16)}:${hitBucket(this.counts[edge])}`);
  }
}
