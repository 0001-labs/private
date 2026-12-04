#!/usr/bin/env node
import { spawnSync } from 'node:child_process'
import { mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'

const args = process.argv.slice(2).filter((arg) => arg !== '--')
const dryRun = args.includes('--dry-run')
const bump = args.find((arg) => !arg.startsWith('--'))
const usage = 'Usage: vp run release patch|minor|major|alpha|current|<version> [--dry-run]'

const root = process.cwd()
const pkgPath = resolve(root, 'package.json')
const pkgText = readFileSync(pkgPath, 'utf8')
const pkg = JSON.parse(pkgText)

function run(command, commandArgs, { env, quiet, cwd = root } = {}) {
  const result = spawnSync(command, commandArgs, {
    cwd,
    stdio: quiet ? 'pipe' : 'inherit',
    encoding: 'utf8',
    env: { ...process.env, ...env },
  })
  return { ok: result.status === 0, out: (result.stdout ?? '').trim(), err: (result.stderr ?? '').trim() }
}

function must(command, commandArgs, options) {
  const result = run(command, commandArgs, options)
  if (!result.ok) throw new Error(`${command} ${commandArgs.join(' ')} failed${result.err ? `:\n${result.err}` : ''}`)
  return result.out
}

const SEMVER = /^(\d+)\.(\d+)\.(\d+)(?:-([0-9A-Za-z.-]+))?$/

function next(version, kind) {
  const match = SEMVER.exec(version)
  if (!match) throw new Error(`package.json has no semantic version: ${version}`)
  const [major, minor, patch] = match.slice(1, 4).map(Number)
  const pre = match[4]
  if (kind === 'current') return version
  if (SEMVER.test(kind)) return kind
  if (kind === 'major') return pre && minor === 0 && patch === 0 ? `${major}.0.0` : `${major + 1}.0.0`
  if (kind === 'minor') return pre && patch === 0 ? `${major}.${minor}.0` : `${major}.${minor + 1}.0`
  if (kind === 'patch') return pre ? `${major}.${minor}.${patch}` : `${major}.${minor}.${patch + 1}`
  if (kind === 'alpha') {
    const count = /^alpha\.(\d+)$/.exec(pre ?? '')
    if (count) return `${major}.${minor}.${patch}-alpha.${Number(count[1]) + 1}`
    return pre ? `${major}.${minor}.${patch}-alpha.0` : `${major}.${minor}.${patch + 1}-alpha.0`
  }
  throw new Error(usage)
}

function compare(a, b) {
  const [, ...x] = SEMVER.exec(a)
  const [, ...y] = SEMVER.exec(b)
  for (let i = 0; i < 3; i++) if (Number(x[i]) !== Number(y[i])) return Number(x[i]) - Number(y[i])
  if (!x[3] || !y[3]) return (x[3] ? -1 : 0) + (y[3] ? 1 : 0)
  return x[3].localeCompare(y[3], 'en', { numeric: true })
}

function step(title) {
  console.log(`\n→ ${title}`)
}

function fail(message) {
  console.error(`\n✗ ${message}`)
  process.exit(1)
}

if (!bump) {
  console.log(`${pkg.name} is at ${pkg.version}.\n${usage}`)
  process.exit(1)
}

const from = pkg.version
let to
try {
  to = next(from, bump)
} catch (error) {
  fail(error.message)
}
if (compare(to, from) < 0) fail(`${to} is lower than ${from}`)
if (from.startsWith('0.') && to.split('.').slice(0, 2).join('.') !== from.split('.').slice(0, 2).join('.') && !args.includes('--allow-minor')) fail(`Before 1.0 every release is a patch: ${from} → ${next(from, 'patch')}. A minor or major needs Joachim's word; then pass --allow-minor.`)
const pre = SEMVER.exec(to)[4]
const tag = pre ? pre.split('.')[0] : 'latest'
if (!/^[a-z][a-z0-9-]*$/i.test(tag)) fail(`Invalid npm distribution tag: ${tag}`)

const gitTag = `v${to}`
const tagRef = `refs/tags/${gitTag}`

console.log(`${pkg.name}: ${from} → ${to} (npm tag ${tag})${dryRun ? ', dry run' : ''}`)

step('Checking')
if (resolve(must('git', ['rev-parse', '--show-toplevel'], { quiet: true })) !== root) {
  fail('Run the release from the package repository root.')
}
if (must('git', ['branch', '--show-current'], { quiet: true }) !== 'main') {
  fail('Release from main.')
}
if (must('git', ['status', '--porcelain'], { quiet: true })) {
  fail('The repository has uncommitted changes. Commit them before preparing a release.')
}
const tagged = run('git', ['rev-parse', '-q', '--verify', `${tagRef}^{commit}`], { quiet: true })
const head = must('git', ['rev-parse', 'HEAD'], { quiet: true })
if (tagged.ok) {
  const tagMessage = must('git', ['for-each-ref', '--format=%(contents)', tagRef], { quiet: true })
  const legacyMessage = must('git', ['log', '-1', '--format=%B', tagged.out], { quiet: true })
  const source = `Source commit: ${head}`
  if (to !== from || ![tagMessage, legacyMessage].some((message) => message.split('\n').includes(source))) {
    fail(`The tag ${gitTag} already points to another release. Check the tag and its GitHub Actions run.`)
  }
}

const registry = 'https://registry.npmjs.org'
try {
  const response = await globalThis.fetch(`${registry}/${encodeURIComponent(pkg.name)}/${to}`, {
    signal: globalThis.AbortSignal.timeout(15000),
  })
  if (response.ok) fail(`${pkg.name}@${to} is already on npm`)
  if (response.status !== 404) fail(`npm returned HTTP ${response.status} while checking ${pkg.name}@${to}.`)
} catch (error) {
  fail(`Could not check ${pkg.name}@${to} on npm: ${error.message}`)
}

function prepareRelease() {
  const archiveDirectory = mkdtempSync(join(tmpdir(), 'npm-release-'))
  const changedFiles = () => must('git', ['diff', '--name-only', '-z'], { quiet: true }).split('\0').filter(Boolean)
  let touched = []
  try {
    if (to !== from) {
      step(`Writing ${to}`)
      pkg.version = to
      writeFileSync(pkgPath, JSON.stringify(pkg, null, 2) + (pkgText.endsWith('\n') ? '\n' : ''))
      touched = ['package.json']
    }
    const env = { CI: 'true', RELEASE_FROM: from, RELEASE_TO: to }
    if (pkg.scripts?.['release:sync']) {
      step('vp run release:sync')
      try {
        must('vp', ['run', 'release:sync'], { env })
      } finally {
        touched = changedFiles()
      }
    }
    const check = pkg.scripts?.['release:check'] ? 'release:check' : 'check'
    for (const script of [check, 'test', 'build', 'prepublishOnly']) {
      if (!pkg.scripts?.[script]) continue
      step(`vp run ${script}`)
      must('vp', ['run', script], { env })
    }
    step(`Packing ${pkg.name}@${to}`)
    must('pnpm', ['pack', '--pack-destination', archiveDirectory])
    const archives = readdirSync(archiveDirectory).filter(file => file.endsWith('.tgz'))
    if (archives.length !== 1) throw new Error('Packing must produce exactly one npm archive.')

    if (dryRun) return
    const subject = `release ${pkg.name} ${to}`.toLowerCase()
    if (touched.length) {
      step(`Committing ${to}`)
      must('git', ['commit', '-m', subject, '--', ...touched])
      const message = must('git', ['log', '-1', '--format=%B'], { quiet: true })
      if (/^Co-authored-by:/im.test(message)) throw new Error('Remove the Co-authored-by trailer before continuing.')
    }

    const index = { quiet: true, env: { GIT_INDEX_FILE: join(archiveDirectory, 'index') } }
    const workflow = '.github/workflows/release.yml'
    const archive = must('git', ['hash-object', '-w', '--no-filters', join(archiveDirectory, archives[0])], index)
    const revision = must('git', ['rev-parse', 'HEAD'], index)
    const workflowBlob = must('git', ['rev-parse', `${revision}:${workflow}`], index)
    must('git', ['update-index', '--add', '--cacheinfo', `100644,${archive},package.tgz`], index)
    must('git', ['update-index', '--add', '--cacheinfo', `100644,${workflowBlob},${workflow}`], index)
    const tree = must('git', ['write-tree'], index)
    const release = must('git', ['commit-tree', tree, '-m', subject], index)
    must('git', ['tag', '-a', gitTag, release, '-m', `${pkg.name} ${to}`, '-m', `Source commit: ${revision}`])
  } finally {
    rmSync(archiveDirectory, { recursive: true, force: true })
    if (touched.length) must('git', ['restore', '--worktree', '--', ...touched])
  }
}

try {
  if (!tagged.ok || dryRun) prepareRelease()
} catch (error) {
  fail(error.message)
}

if (dryRun) {
  console.log(`\n✓ Dry run passed. \`vp run release ${bump}\` queues ${pkg.name}@${to} for publishing.`)
  process.exit(0)
}

try {
  step(`Pushing ${gitTag}`)
  must('git', ['push', '--no-follow-tags', 'origin', tagRef])
} catch (error) {
  fail(`${error.message}\nAfter fixing the error, retry with \`vp run release current\`.`)
}

console.log(`\n✓ Pushed ${gitTag}. GitHub Actions publishes ${pkg.name}@${to} under "${tag}".`)
console.log(`  Watch the publish: gh run list --workflow release.yml --branch ${gitTag}`)
console.log(`  Verify the version: npm view ${pkg.name}@${to} version`)
