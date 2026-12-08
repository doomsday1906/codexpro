#!/usr/bin/env node
import { createHash } from "node:crypto";
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import os from "node:os";
import { t as tarList } from "tar";
import { fileURLToPath } from "node:url";
import { assertExactCleanSource, buildIdentityMatches, restorePriorPackage } from "./deploy-transaction.mjs";

const SOURCE_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const PACKAGE_NAME = "codexpro";
const npmExecutable = process.platform === "win32" ? "npm.cmd" : "npm";
const npmExecPath = process.env.npm_execpath;
let interruptedBy = null;
for (const signal of ["SIGINT", "SIGTERM"]) process.on(signal, () => { interruptedBy = signal; });

function fail(message) { throw new Error(message); }

function run(command, args, options = {}) {
  const result = spawnSync(command, args, { encoding: "utf8", maxBuffer: 16 * 1024 * 1024, ...options });
  if (result.error) fail(`Could not run ${command}: ${result.error.message}`);
  return result;
}

function npm(args, options = {}) {
  const command = npmExecPath ? process.execPath : npmExecutable;
  const npmArgs = npmExecPath ? [npmExecPath, ...args] : args;
  return run(command, npmArgs, options);
}

function realpath(filePath) {
  try { return fs.realpathSync(filePath); }
  catch { return path.resolve(filePath); }
}

function packageRootForExecutable(executable) {
  const resolved = realpath(executable);
  let cursor = path.dirname(resolved);
  while (true) {
    const manifestPath = path.join(cursor, "package.json");
    try {
      const manifest = JSON.parse(fs.readFileSync(manifestPath, "utf8"));
      if (manifest.name === PACKAGE_NAME && manifest.bin?.codexpro) return { packageRoot: realpath(cursor), executable: resolved, version: manifest.version };
    } catch { /* continue walking toward the install root */ }
    const parent = path.dirname(cursor);
    if (parent === cursor) return null;
    cursor = parent;
  }
}

export function pathExecutables(pathValue = process.env.PATH ?? "") {
  const matches = [];
  const names = process.platform === "win32" ? ["codexpro", "codexpro.cmd", "codexpro.exe"] : ["codexpro"];
  for (const pathEntry of pathValue.split(path.delimiter)) {
    const directory = pathEntry || process.cwd();
    for (const name of names) {
      const candidate = path.resolve(directory, name);
      try {
        const stat = fs.statSync(candidate);
        if (stat.isFile()) {
          if (process.platform !== "win32") fs.accessSync(candidate, fs.constants.X_OK);
          matches.push(candidate);
        }
      } catch { /* absent PATH entry */ }
    }
  }
  return matches;
}

export function discoverOrdinaryTarget({ pathValue = process.env.PATH ?? "", globalModulesRoot } = {}) {
  const commands = pathExecutables(pathValue);
  if (!commands.length) fail("No codexpro executable is present on PATH.");
  const targets = commands.map((executable) => {
    const target = packageRootForExecutable(executable);
    if (!target) fail(`Cannot resolve codexpro package metadata for PATH executable ${executable}.`);
    return { ...target, pathEntry: executable };
  });
  const roots = new Set(targets.map((target) => target.packageRoot));
  if (roots.size !== 1) fail(`PATH contains conflicting codexpro installations: ${[...roots].join(", ")}`);
  const target = targets[0];
  if (globalModulesRoot && realpath(path.dirname(target.packageRoot)) !== realpath(globalModulesRoot)) {
    fail(`The ordinary codexpro executable resolves to ${target.packageRoot}, but npm's global package root is ${globalModulesRoot}.`);
  }
  if (target.packageRoot === realpath(SOURCE_ROOT)) fail("The installed codexpro executable points into the active source checkout; local deployment refuses live npm-link coupling.");
  return { ...target, commands: targets.map((entry) => entry.pathEntry) };
}


function discoverMissingPathTarget({ globalModulesRoot, prefix, sourceRoot = SOURCE_ROOT }) {
  const root = path.resolve(globalModulesRoot);
  const packagePath = path.join(root, PACKAGE_NAME);
  let packageStat;
  try { packageStat = fs.lstatSync(packagePath); }
  catch { fail("Missing npm global package at the verified root: " + packagePath); }
  if (!packageStat.isDirectory() || packageStat.isSymbolicLink()) fail("The npm global package path is not a real package directory: " + packagePath);
  const packageRoot = fs.realpathSync(packagePath);
  if (path.dirname(packageRoot) !== root || packageRoot === realpath(sourceRoot)) {
    fail("The npm global package path is coupled to the source checkout or escapes npm's verified global root.");
  }
  let manifest;
  try { manifest = JSON.parse(fs.readFileSync(path.join(packageRoot, "package.json"), "utf8")); }
  catch { fail("Missing or invalid installed package manifest: " + packagePath); }
  if (manifest.name !== PACKAGE_NAME || typeof manifest.version !== "string") fail("The npm global package metadata does not identify codexpro.");
  const binPath = typeof manifest.bin === "string" ? manifest.bin : manifest.bin?.codexpro;
  if (typeof binPath !== "string" || !binPath) fail("The installed package metadata has no codexpro executable entry.");
  const executable = path.resolve(packageRoot, binPath);
  if (executable === packageRoot || !executable.startsWith(packageRoot + path.sep)) fail("The installed codexpro executable escapes its package root.");
  const isContained = (candidate) => {
    const relative = path.relative(packageRoot, candidate);
    return relative === "" || (relative !== ".." && !relative.startsWith(".." + path.sep) && !path.isAbsolute(relative));
  };
  const parent = path.dirname(executable);
  try {
    const resolvedParent = fs.realpathSync(parent);
    if (!isContained(resolvedParent)) fail("The installed codexpro executable parent resolves outside its package root.");
  } catch (error) {
    if (error?.code !== "ENOENT" && error?.code !== "ENOTDIR") throw error;
  }
  let executablePresent = false;
  try {
    const executableStat = fs.lstatSync(executable);
    if (executableStat.isSymbolicLink()) {
      const linkTarget = path.resolve(parent, fs.readlinkSync(executable));
      if (!isContained(linkTarget)) fail("The installed codexpro executable link escapes its package root.");
      try {
        const resolvedLink = fs.realpathSync(executable);
        if (!isContained(resolvedLink)) fail("The installed codexpro executable link resolves outside its package root.");
        executablePresent = fs.statSync(resolvedLink).isFile();
      } catch (error) {
        if (error?.code !== "ENOENT" && error?.code !== "ENOTDIR") throw error;
      }
    } else {
      if (!executableStat.isFile()) fail("The installed codexpro executable entry is not a file.");
      const resolvedExecutable = fs.realpathSync(executable);
      if (!isContained(resolvedExecutable)) fail("The installed codexpro executable resolves outside its package root.");
      executablePresent = true;
    }
  } catch (error) {
    if (error?.code !== "ENOENT" && error?.code !== "ENOTDIR") throw error;
  }
  const expectedEntry = process.platform === "win32" ? path.join(prefix, "codexpro.cmd") : path.join(prefix, "bin", "codexpro");
  return { packageRoot, executable, executablePresent, version: manifest.version, pathEntry: expectedEntry, commands: [] };
}

export function discoverDeploymentTarget({ globalModulesRoot, prefix, pathValue = process.env.PATH ?? "", recoverMissingPath = false, sourceRoot = SOURCE_ROOT } = {}) {
  const commands = pathExecutables(pathValue);
  if (commands.length === 0 && recoverMissingPath) {
    return { target: discoverMissingPathTarget({ globalModulesRoot, prefix, sourceRoot }), recoveryUsed: true };
  }
  return { target: discoverOrdinaryTarget({ pathValue, globalModulesRoot }), recoveryUsed: false };
}

function git(args) {
  const result = run("git", args, { cwd: SOURCE_ROOT });
  if (result.status !== 0) fail(`git ${args.join(" ")} failed: ${(result.stderr || result.stdout).trim()}`);
  return result.stdout.trim();
}

function sha256(filePath) {
  return createHash("sha256").update(fs.readFileSync(filePath)).digest("hex");
}

function treeDigest(root) {
  const entries = [];
  const visit = (directory, relative = "") => {
    for (const entry of fs.readdirSync(directory, { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name))) {
      const absolute = path.join(directory, entry.name);
      const rel = path.posix.join(relative.split(path.sep).join("/"), entry.name);
      if (entry.isDirectory()) visit(absolute, rel);
      else if (entry.isSymbolicLink()) entries.push(`${rel}\0link\0${fs.readlinkSync(absolute)}`);
      else if (entry.isFile()) entries.push(`${rel}\0file\0${sha256(absolute)}`);
      else fail(`Unsupported package entry while verifying installation: ${absolute}`);
    }
  };
  visit(root);
  entries.sort((a, b) => a.localeCompare(b));
  return createHash("sha256").update(entries.join("\n")).digest("hex");
}

export async function installedPackageMatchesArchive(packageRoot, archive) {
  return treeDigest(packageRoot) === await packageArchiveDigest(archive);
}

export async function packageArchiveDetails(archive) {
  const entries = [];
  const seen = new Set();
  let buildIdentityText = null;
  const bundledManifests = [];
  await tarList({ file: archive, onentry(entry) {
    const archivePath = entry.path;
    if (!archivePath.startsWith("package/")) fail(`Unexpected npm archive path: ${archivePath}`);
    const rel = archivePath.slice("package/".length).replace(/\/$/u, "");
    if (!rel || entry.type === "Directory") return;
    if (seen.has(rel)) fail(`Duplicate package archive path: ${rel}`);
    seen.add(rel);
    if (entry.type === "SymbolicLink") {
      entries.push(`${rel}\0link\0${entry.linkpath}`);
      entry.resume();
      return;
    }
    if (entry.type !== "File") fail(`Unsupported npm archive entry type ${entry.type}: ${rel}`);
    const hash = createHash("sha256");
    let contentChunks = null;
    let contentSize = 0;
    if (rel === "dist/build-identity.json" || /(?:^|\/)node_modules\/(?:@[^/]+\/)?[^/]+\/package\.json$/u.test(rel)) contentChunks = [];
    entry.on("data", (chunk) => {
      hash.update(chunk);
      if (contentChunks) {
        contentSize += chunk.length;
        if (contentSize > 262144) fail(`Package metadata is too large: ${rel}`);
        contentChunks.push(chunk);
      }
    });
    entry.on("end", () => {
      entries.push(`${rel}\0file\0${hash.digest("hex")}`);
      if (contentChunks) {
        const content = Buffer.concat(contentChunks).toString("utf8");
        if (rel === "dist/build-identity.json") buildIdentityText = content;
        else bundledManifests.push({ rel, content });
      }
    });
  } });
  const generatedBins = {};
  if (process.platform !== "win32") {
    for (const { rel, content } of bundledManifests) {
      let manifest;
      try { manifest = JSON.parse(content); }
      catch { fail(`Invalid bundled dependency manifest: ${rel}`); }
      let bins = manifest.bin;
      if (typeof bins === "string") bins = { [path.posix.basename(manifest.name ?? "")]: bins };
      if (!bins || typeof bins !== "object" || Array.isArray(bins)) continue;
      const packageDir = path.posix.dirname(rel);
      const nestedModules = rel.lastIndexOf("/node_modules/");
      const modulesDir = nestedModules === -1 ? "node_modules" : `${rel.slice(0, nestedModules)}/node_modules`;
      for (const [name, targetValue] of Object.entries(bins)) {
        if (!name || name.includes("/") || name.includes("\\\\") || typeof targetValue !== "string") fail(`Invalid bundled bin declaration in ${rel}.`);
        const target = path.posix.normalize(path.posix.join(packageDir, targetValue));
        if (target.startsWith("../") || !seen.has(target)) fail(`Bundled bin target is absent or escapes the package: ${rel} -> ${targetValue}`);
        const binDir = `${modulesDir}/.bin`;
        const archivePath = `${binDir}/${name}`;
        if (seen.has(archivePath)) fail(`npm archive already contains generated bin path: ${archivePath}`);
        generatedBins[binDir] ??= {};
        const linkTarget = path.posix.relative(binDir, target);
        if (generatedBins[binDir][name]) {
          if (generatedBins[binDir][name] !== linkTarget) fail(`Conflicting bundled bin declarations for ${archivePath}.`);
          continue;
        }
        generatedBins[binDir][name] = linkTarget;
        entries.push(`${archivePath}\0link\0${linkTarget}`);
      }
    }
  }
  entries.sort((a, b) => a.localeCompare(b));
  let buildIdentity = null;
  if (buildIdentityText !== null) {
    try { buildIdentity = JSON.parse(buildIdentityText); }
    catch { fail("Candidate archive has an invalid embedded build identity."); }
  }
  return {
    contentDigest: createHash("sha256").update(entries.join("\n")).digest("hex"),
    buildIdentity,
    generatedBins
  };
}

export async function packageArchiveDigest(archive) {
  return (await packageArchiveDetails(archive)).contentDigest;
}

function report(phase, details = "") {
  console.log(`[local deploy] ${phase}${details ? ` — ${details}` : ""}`);
}

function checkedNpm(args, options = {}) {
  const result = npm(args, options);
  if (result.status !== 0) fail(`npm ${args.join(" ")} failed (${result.status ?? result.signal}): ${(result.stderr || result.stdout).trim()}`);
  return result.stdout.trim();
}

function pack(cwd, destination) {
  const output = checkedNpm(["pack", "--ignore-scripts", "--json", `--pack-destination=${destination}`], { cwd });
  let metadata;
  try { metadata = JSON.parse(output)[0]; }
  catch { fail("npm pack did not return its JSON package manifest."); }
  if (metadata?.name !== PACKAGE_NAME || !metadata.filename) fail(`Unexpected npm pack result for ${cwd}.`);
  const archive = path.join(destination, metadata.filename);
  if (!fs.existsSync(archive)) fail(`npm pack did not create ${archive}.`);
  return { archive, metadata, archiveSha256: sha256(archive) };
}

function readBuildIdentity(packageRoot) {
  const identityPath = path.join(packageRoot, "dist", "build-identity.json");
  try { return JSON.parse(fs.readFileSync(identityPath, "utf8")); }
  catch { fail(`Missing or invalid package build identity: ${identityPath}`); }
}

function install(archive, prefix) {
  return npm(["install", "--global", "--prefix", prefix, "--ignore-scripts", archive], { cwd: SOURCE_ROOT });
}

export async function deployExactCommit(commit, { recoverMissingPath = false } = {}) {
  report("checking exact source");
  const head = git(["rev-parse", "--verify", "HEAD"]);
  const dirty = git(["status", "--porcelain", "--untracked-files=normal"]);
  assertExactCleanSource({ requestedCommit: commit, headCommit: head, dirtyStatus: dirty });

  const globalRootText = checkedNpm(["root", "-g"]);
  const globalModulesRoot = realpath(globalRootText);
  const prefix = checkedNpm(["prefix", "-g"]);
  const npmRootFromPrefix = realpath(checkedNpm(["root", "-g", "--prefix", prefix]));
  if (npmRootFromPrefix !== globalModulesRoot) fail(`npm global prefix discovery was inconsistent (${globalModulesRoot} vs ${npmRootFromPrefix}).`);
  const { target, recoveryUsed } = discoverDeploymentTarget({ globalModulesRoot, prefix, recoverMissingPath });
  if (recoveryUsed) report("using explicit recovery for missing PATH executable", target.packageRoot);

  const packageJson = JSON.parse(fs.readFileSync(path.join(SOURCE_ROOT, "package.json"), "utf8"));
  report("building candidate");
  const build = run(process.execPath, [path.join(SOURCE_ROOT, "scripts/build.mjs")], { cwd: SOURCE_ROOT });
  if (build.status !== 0) fail(`Build failed (${build.status ?? build.signal}).`);
  const builtIdentity = readBuildIdentity(SOURCE_ROOT);
  if (!buildIdentityMatches(builtIdentity, { commit, version: packageJson.version })) {
    fail(`Build identity did not bind to the requested clean source commit: ${JSON.stringify(builtIdentity)}.`);
  }
  if (git(["status", "--porcelain", "--untracked-files=normal"])) fail("Build changed tracked or untracked source state; refusing to package an ambiguous result.");

  const workspace = fs.mkdtempSync(path.join(os.tmpdir(), "codexpro-local-deploy-"));
  const oldArchiveDir = path.join(workspace, "previous");
  const candidateArchiveDir = path.join(workspace, "candidate");
  fs.mkdirSync(oldArchiveDir);
  fs.mkdirSync(candidateArchiveDir);
  try {
    const candidate = pack(SOURCE_ROOT, candidateArchiveDir);
    const candidateDetails = await packageArchiveDetails(candidate.archive);
    if (!buildIdentityMatches(candidateDetails.buildIdentity, { commit, version: packageJson.version })) {
      fail(`Packaged build identity did not bind to the requested clean source commit: ${JSON.stringify(candidateDetails.buildIdentity)}.`);
    }
    report("candidate packed", `${candidate.metadata.size} packed bytes; ${candidate.metadata.unpackedSize ?? "unknown"} unpacked bytes`);
    const windowsCompatibility = process.platform === "win32";
    let candidateDigest = candidateDetails.contentDigest;
    if (windowsCompatibility) {
      const stagingPrefix = path.join(workspace, "staging");
      const candidateStageInstall = npm(["install", "--prefix", stagingPrefix, "--ignore-scripts", candidate.archive], { cwd: SOURCE_ROOT });
      if (candidateStageInstall.status !== 0) fail(`Candidate staging install failed: ${(candidateStageInstall.stderr || candidateStageInstall.stdout).trim()}`);
      const stagedPackageRoot = path.join(stagingPrefix, "node_modules", PACKAGE_NAME);
      const stagedIdentity = readBuildIdentity(stagedPackageRoot);
      if (JSON.stringify(stagedIdentity) !== JSON.stringify(builtIdentity)) fail("npm package staging changed the embedded build identity.");
      candidateDigest = treeDigest(stagedPackageRoot);
      report("Windows staging verified", `${candidate.metadata.unpackedSize ?? "unknown"} unpacked bytes`);
    }

    report("saving previous package");
    const before = pack(target.packageRoot, oldArchiveDir);
    report("previous package saved", `${before.metadata.size} packed bytes; ${before.metadata.unpackedSize ?? "unknown"} unpacked bytes`);
    const previousInstalledDigest = treeDigest(target.packageRoot);
    let previousStageDigest = null;
    let previousStageRoot = null;
    if (recoveryUsed) {
      if (windowsCompatibility) {
        const previousStage = path.join(workspace, "previous-stage");
        const stagedPrevious = npm(["install", "--prefix", previousStage, "--ignore-scripts", before.archive], { cwd: SOURCE_ROOT });
        previousStageRoot = path.join(previousStage, "node_modules", PACKAGE_NAME);
        if (stagedPrevious.status !== 0 || treeDigest(previousStageRoot) !== previousInstalledDigest) {
          fail("The existing package does not match a verifiable npm rollback archive; refusing missing-PATH recovery.");
        }
        previousStageDigest = treeDigest(previousStageRoot);
      } else {
        const previousDetails = await packageArchiveDetails(before.archive);
        if (previousDetails.contentDigest !== previousInstalledDigest) {
          fail("The existing package does not match its npm rollback archive; refusing missing-PATH recovery.");
        }
      }
    }
    report("starting installed package mutation");
    const update = install(candidate.archive, prefix);
    let updateFailure = interruptedBy
      ? `Deployment was interrupted by ${interruptedBy}.`
      : update.status === 0 ? null : `npm global install failed (${update.status ?? update.signal}): ${(update.stderr || update.stdout).trim()}`;

    const installedRoot = path.join(globalModulesRoot, PACKAGE_NAME);
    let finalTarget;
    let finalIdentity;
    try {
      finalTarget = discoverOrdinaryTarget({ globalModulesRoot });
      if (finalTarget.packageRoot !== installedRoot) fail("The ordinary codexpro PATH target changed during deployment.");
      const installedIdentity = readBuildIdentity(finalTarget.packageRoot);
      const packageMatches = treeDigest(finalTarget.packageRoot) === candidateDigest;
      if (update.status !== 0 || JSON.stringify(installedIdentity) !== JSON.stringify(builtIdentity) || !packageMatches) {
        updateFailure ??= "Installed package did not match the exact candidate archive.";
      }
      finalIdentity = installedIdentity;
    } catch (error) {
      updateFailure ??= error instanceof Error ? error.message : String(error);
    }

    if (updateFailure) {
      report("restoring previous package", updateFailure);
      await restorePriorPackage({
        reason: recoveryUsed && !target.executablePresent
          ? updateFailure + " The prior package's declared executable was already missing, so restoring its content does not restore a usable installation."
          : updateFailure,
        packageRoot: target.packageRoot,
        installPrevious: () => install(before.archive, prefix).status === 0,
        verifyPrevious: async () => {
          if (!windowsCompatibility) return treeDigest(target.packageRoot) === previousInstalledDigest;
          if (previousStageDigest !== null) return treeDigest(target.packageRoot) === previousStageDigest;
          const previousStage = path.join(workspace, "previous-stage");
          fs.mkdirSync(previousStage);
          const stagedRollback = npm(["install", "--prefix", previousStage, "--ignore-scripts", before.archive], { cwd: SOURCE_ROOT });
          const previousPackage = path.join(previousStage, "node_modules", PACKAGE_NAME);
          return stagedRollback.status === 0 && treeDigest(target.packageRoot) === treeDigest(previousPackage);
        }
      });
    }

    report("installed package verified");
    if (!finalTarget || !finalIdentity || finalIdentity.source_commit !== commit || finalIdentity.source_state !== "clean") fail("Final installed package readback does not match the requested exact build.");
    return {
      source_commit: commit,
      source_package_root: SOURCE_ROOT,
      installed_package_root: finalTarget.packageRoot,
      resolved_codexpro_executable: finalTarget.executable,
      normal_codexpro_path_entry: finalTarget.pathEntry,
      installed_version: finalIdentity.package_version,
      installed_build_identity: finalIdentity,
      package_content_matches_candidate: true,
      missing_path_recovery_used: recoveryUsed,
      candidate_archive_sha256: candidate.archiveSha256,
      previous_archive_sha256: before.archiveSha256,
      restart_required: true,
      runtime_restarted: false
    };
  } finally {
    // This temporary directory is one exact task-owned child under the OS temp root.
    fs.rmSync(workspace, { recursive: true, force: true });
  }
}

const isDirect = process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);
if (isDirect) {
  try {
    const args = process.argv.slice(2);
    const commit = args[0];
    const options = args.slice(1);
    if (options.length > 1 || options.some((option) => option !== "--recover-missing-path")) {
      fail("Usage: deploy-local.mjs <full-commit-sha> [--recover-missing-path]");
    }
    const result = await deployExactCommit(commit, { recoverMissingPath: options.includes("--recover-missing-path") });
    console.log("DEPLOYED / READY FOR RESTART");
    console.log(JSON.stringify(result, null, 2));
    console.log("The installed package is prepared. Restart CodexPro manually with your normal `codexpro start` command.");
  } catch (error) {
    console.error(`[local deploy] ${error instanceof Error ? error.message : String(error)}`);
    process.exitCode = 1;
  }
}
