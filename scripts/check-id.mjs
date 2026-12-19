import { existsSync, readdirSync, readFileSync } from 'node:fs';
import { basename, dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import ts from 'typescript';
import { directoryHealth, hardcodedCodes, readDirectory, recordHealth, writeDirectory } from '@0001-labs/id-1';

const NS = 'PR';
const root = join(dirname(fileURLToPath(import.meta.url)), '..');
const read = (path) => readFileSync(join(root, path), 'utf8');
const files = (folder, pattern) => existsSync(join(root, folder)) ? readdirSync(join(root, folder)).filter((name) => pattern.test(name)).sort().map((name) => `${folder}/${name}`) : [];

const text = read('.id');
const directory = readDirectory(text);
const pattern = new Map(directory.taxonomies.map((entry) => [entry.name, entry.pattern]));
const wanted = new Map();
const want = (key, taxonomy, parent) => wanted.has(key) || wanted.set(key, { key, pattern: pattern.get(taxonomy), parent });

const library = files('src', /\.ts$/);
const scripts = files('scripts', /\.mjs$/);
const moduleKey = (path) => path.startsWith('src/') ? basename(path, '.ts') : path.replace(/\.[^.]+$/, '').replace('/', '-');
for (const path of [...library, ...scripts]) want(moduleKey(path), 'Module');

const manifest = JSON.parse(read('package.json'));
const entries = Object.values(manifest.exports).map((target) => join(root, 'src', basename(target.default, '.js') + '.ts'));
const config = ts.parseJsonConfigFileContent(ts.readConfigFile(join(root, 'tsconfig.json'), ts.sys.readFile).config, ts.sys, root);
const program = ts.createProgram(entries, config.options);
const checker = program.getTypeChecker();
const literals = (node) => !node ? [] : ts.isTypeLiteralNode(node) ? [node] : ts.isIntersectionTypeNode(node) || ts.isUnionTypeNode(node) ? node.types.flatMap(literals) : [];
const named = (node) => node.name && ts.isIdentifier(node.name) ? node.name.text : undefined;
const hidden = (node) => ts.getCombinedModifierFlags(node) & (ts.ModifierFlags.Private | ts.ModifierFlags.Protected | ts.ModifierFlags.Static) || node.name && ts.isPrivateIdentifier(node.name);
for (const entry of entries) {
  for (let symbol of checker.getExportsOfModule(checker.getSymbolAtLocation(program.getSourceFile(entry)))) {
    if (symbol.flags & ts.SymbolFlags.Alias) symbol = checker.getAliasedSymbol(symbol);
    const node = symbol.declarations?.[0];
    const owner = basename(node.getSourceFile().fileName, '.ts');
    const name = symbol.getName();
    if (ts.isFunctionDeclaration(node)) want(name, 'Function', owner);
    else if (ts.isVariableDeclaration(node)) want(name, checker.getTypeOfSymbolAtLocation(symbol, node).getCallSignatures().length ? 'Function' : 'Constant', owner);
    else if (ts.isTypeAliasDeclaration(node) || ts.isInterfaceDeclaration(node) || ts.isClassDeclaration(node)) {
      want(name, 'Type', owner);
      const members = ts.isTypeAliasDeclaration(node) ? literals(node.type).flatMap((literal) => literal.members) : node.members;
      for (const member of members) {
        if (ts.isConstructorDeclaration(member) || hidden(member) || !named(member)) continue;
        want(`${name}.${named(member)}`, ts.isMethodDeclaration(member) || ts.isMethodSignature(member) ? 'Function' : 'Field', name);
      }
    } else throw new Error(`${name} in ${owner}: give its kind a taxonomy in scripts/check-id.mjs`);
  }
}

for (const path of library) {
  const source = read(path);
  for (const match of source.matchAll(/CREATE TABLE IF NOT EXISTS (\w+)/g)) want(`table-${match[1]}`, 'Table', basename(path, '.ts'));
  for (const match of source.matchAll(/createObjectStore\((\w+)\)/g)) {
    const store = source.match(new RegExp(`const ${match[1]} = "([^"]+)"`))?.[1];
    want(`object-store-${store ?? match[1]}`, 'Table', basename(path, '.ts'));
  }
}
for (const name of Object.keys(manifest.scripts)) want(`run-${name}`, 'Command');

const claims = new Map(directory.allocations.filter((entry) => entry.namespace === NS).map((entry) => [entry.key, entry.code]));
const problems = [...directoryHealth(directory), ...(directory.unread ?? []).map((line) => `Unread line in .id: ${line}`)];
if (text !== writeDirectory(directory)) problems.push('.id holds five shape lines, then the namespace, taxonomies, IDs and junctions, without blank lines');
const list = [...wanted.values()];
problems.push(...list.filter(({ key }) => !claims.has(key)).map(({ key, pattern }) => `Run system id allocate ${NS} ${key} ${pattern}`));
problems.push(...recordHealth(directory, list.filter(({ key }) => claims.has(key)).map(({ key, pattern }) => ({ key, code: claims.get(key), namespace: NS, pattern }))));
const junctions = new Set((directory.junctions ?? []).filter((entry) => entry.namespace === NS).map((entry) => entry.chain.join(' ')));
for (const { key, parent } of list) {
  const line = parent && claims.has(key) && claims.has(parent) ? `${claims.get(parent)} ${claims.get(key)}` : undefined;
  if (line && !junctions.has(line)) problems.push(`Add the junction line ${NS} ${line} to .id (${parent} holds ${key})`);
}
const code = Object.fromEntries([...library, ...scripts, ...files('test', /\.ts$/)].map((path) => [path, read(path)]));
problems.push(...hardcodedCodes(code).map((found) => `${found.path}:${found.line} writes ${found.code} into source: read it from .id`));

if (problems.length) {
  console.error(problems.join('\n'));
  process.exit(1);
}
console.log(`.id: ${list.length} modules, functions, types, fields, constants, tables and commands have IDs; healthy.`);
