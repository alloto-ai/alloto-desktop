import { createHash, randomUUID } from 'node:crypto';
import { existsSync, lstatSync, mkdirSync, readdirSync, readFileSync, renameSync, rmSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { lineOffset, parse, Visitor } from '@fluent/syntax';

export function ensure(ok, message) {
  if (!ok) throw new Error(message);
}

export function read(path) {
  ensure(lstatSync(path).isFile(), `Expected a regular file at ${path}`);
  return readFileSync(path, 'utf8').replace(/\r\n/g, '\n');
}

export function save(path, text) {
  if (existsSync(path) && read(path) === text) return;
  mkdirSync(dirname(path), { recursive: true });
  const temporary = path + '.' + randomUUID();
  try {
    writeFileSync(temporary, text, { flag: 'wx' });
    renameSync(temporary, path);
  } finally {
    rmSync(temporary, { force: true });
  }
}

// Compact fingerprints keep a one-message edit on a single line in reviews.json.
export function digest(...values) {
  return createHash('sha256').update(JSON.stringify(values)).digest('base64url').slice(0, 22);
}

// Both applications pass variables directly and use Fluent's built-in selectors.
// Reject references and functions that are not registered in both runtimes.
class Variables extends Visitor {
  names = new Set();
  visitVariableReference(node) { this.names.add(node.id.name); }
  visitMessageReference() { throw new Error('Message references are not supported'); }
  visitTermReference() { throw new Error('Term references are not supported'); }
  visitFunctionReference() { throw new Error('Function references are not supported'); }

  visitPattern(node) {
    ensure(node.elements.some(item => {
      if (item.type === 'TextElement') return item.value.trim();
      return item.expression.type !== 'StringLiteral' || item.expression.parse().value.trim();
    }), 'Empty pattern');
    this.genericVisit(node);
  }

  visitSelectExpression(node) {
    const keys = node.variants.map(v => v.key.name ?? v.key.value);
    ensure(new Set(keys).size === keys.length, 'Duplicate selector variant');
    this.genericVisit(node);
  }
}

function parseModule(contents, file, tag, messages) {
  let section = '';
  let description = '';
  for (const node of parse(contents).body) {
    if (node.type === 'ResourceComment') description = node.content;
    if (node.type === 'GroupComment') section = node.content;
    if (node.type.endsWith('Comment')) continue;
    try {
      if (node.type === 'Junk') {
        const { code, message } = node.annotations[0];
        throw new Error(`${code}: ${message}`);
      }
      const id = node.id.name;
      ensure(node.type === 'Message' && node.value && !node.attributes.length, 'Expected a message without attributes');
      ensure(!messages.has(id), `Duplicate message ID ${id}`);
      const variables = new Variables();
      variables.visit(node);
      messages.set(id, {
        id, file,
        context: [description, section, node.comment?.content].filter(Boolean).join('\n'),
        variables: [...variables.names].sort(),
        text: contents.slice(node.value.span.start, node.value.span.end),
        start: node.value.span.start, end: node.value.span.end,
      });
    } catch (error) {
      const line = lineOffset(contents, node.span.start) + 1;
      throw new Error(`${tag}/${file}:${line}: ${error.message}`);
    }
  }
}

// Validate a submitted *pattern*, never an arbitrary replacement file.
export function validatePattern(source, text) {
  const { file, id } = source;
  ensure(typeof text === 'string' && text && text.trim() === text && !text.includes('\r'), `Invalid translation for ${id}`);
  const entries = new Map();
  parseModule(`${id} = ${text}\n`, file, 'import', entries);
  const target = entries.get(id);
  ensure(entries.size === 1 && target?.text === text, `Expected a single pattern for ${id}`);
  ensure(target.variables.join() === source.variables.join(), `Variables must match for ${id}: ${source.variables.join()}`);
}

export function catalog(root, tag) {
  const dir = join(root, tag);
  const messages = new Map();
  const files = new Map();
  if (existsSync(dir)) {
    ensure(lstatSync(dir).isDirectory(), `Expected a language directory at ${dir}`);
    for (const file of readdirSync(dir).filter(name => name.endsWith('.ftl')).sort()) {
      const text = read(join(dir, file));
      parseModule(text, file, tag, messages);
      files.set(file, text);
    }
  }
  return { messages, files };
}

export function revision(source, target, tag) {
  return digest(tag, source.file, source.id, source.context, source.text, target?.text);
}

export function problem(source, target, tag, reviews) {
  if (!target) return 'missing';
  if (target.file !== source.file) return `expected in ${source.file}, found in ${target.file}`;
  if (target.variables.join() !== source.variables.join()) {
    return `variables: expected [${source.variables}], found [${target.variables}]`;
  }
  if (reviews && reviews[source.id]?.[tag] !== revision(source, target, tag)) return 'needs review';
  return null;
}

export function serializeReviews(reviews) {
  const rows = Object.keys(reviews).sort().map(id => {
    const entry = Object.fromEntries(Object.keys(reviews[id]).sort().map(tag => [tag, reviews[id][tag]]));
    return `  ${JSON.stringify(id)}:${JSON.stringify(entry)}`;
  });
  return '{\n' + rows.join(',\n') + '\n}\n';
}
