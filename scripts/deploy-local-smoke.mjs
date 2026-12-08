import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import fs from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { createBuildIdentity } from "./build-identity.mjs";
import { assertExactCleanSource, buildIdentityMatches, restorePriorPackage } from "./deploy-transaction.mjs";
import { deployExactCommit, discoverDeploymentTarget, discoverOrdinaryTarget, installedPackageMatchesArchive, packageArchiveDetails, pathExecutables } from "./deploy-local.mjs";
import { pathToFileURL } from "node:url";

function git(cwd, args) {
  const result = spawnSync("git", args, { cwd, encoding: "utf8" });
  assert.equal(result.status, 0, `git ${args.join(" ")} failed: ${result.stderr}`);
  return result.stdout.trim();
}

const temp = await fs.mkdtemp(path.join(os.tmpdir(), "codexpro-deploy-smoke-"));
try {
  const globalModules = path.join(temp, "lib", "node_modules");
  const packageRoot = path.join(globalModules, "codexpro");
  const binDir = path.join(temp, "bin");
  const packageBin = path.join(packageRoot, "scripts", "codexpro.mjs");
  await fs.mkdir(path.dirname(packageBin), { recursive: true });
  await fs.mkdir(binDir, { recursive: true });
  await fs.writeFile(path.join(packageRoot, "package.json"), JSON.stringify({ name: "codexpro", version: "0.31.0", bin: { codexpro: "scripts/codexpro.mjs" } }));
  await fs.writeFile(packageBin, "#!/usr/bin/env node\n");
  await fs.chmod(packageBin, 0o755);
  await fs.symlink(packageBin, path.join(binDir, "codexpro"));

  const target = discoverOrdinaryTarget({ pathValue: binDir, globalModulesRoot: globalModules });
  assert.equal(target.packageRoot, packageRoot);
  assert.equal(target.executable, packageBin);
  assert.deepEqual(pathExecutables(binDir), [path.join(binDir, "codexpro")]);
  const nonExecutableBin = path.join(temp, "non-executable-bin");
  await fs.mkdir(nonExecutableBin, { recursive: true });
  await fs.writeFile(path.join(nonExecutableBin, "codexpro"), "not executable\n", { mode: 0o600 });
  assert.deepEqual(pathExecutables(nonExecutableBin), []);

  const conflictingRoot = path.join(temp, "other", "node_modules", "codexpro");
  const otherBin = path.join(temp, "other-bin");
  const otherPackageBin = path.join(conflictingRoot, "scripts", "codexpro.mjs");
  await fs.mkdir(path.dirname(otherPackageBin), { recursive: true });
  await fs.mkdir(otherBin, { recursive: true });
  await fs.writeFile(path.join(conflictingRoot, "package.json"), JSON.stringify({ name: "codexpro", version: "0.30.0", bin: { codexpro: "scripts/codexpro.mjs" } }));
  await fs.writeFile(otherPackageBin, "#!/usr/bin/env node\n");
  await fs.chmod(otherPackageBin, 0o755);
  await fs.symlink(otherPackageBin, path.join(otherBin, "codexpro"));
  assert.throws(
    () => discoverOrdinaryTarget({ pathValue: [binDir, otherBin].join(path.delimiter) }),
    /conflicting codexpro installations/u
  );
  assert.throws(
    () => discoverOrdinaryTarget({ pathValue: binDir, globalModulesRoot: path.join(temp, "wrong", "node_modules") }),
    /npm's global package root/u
  );
  const recoveryGlobalModules = path.join(temp, "recovery", "lib", "node_modules");
  const recoveryPrefix = path.join(temp, "recovery");
  const recoveryRoot = path.join(recoveryGlobalModules, "codexpro");
  const recoveryBin = path.join(recoveryRoot, "scripts", "codexpro.mjs");
  await fs.mkdir(path.dirname(recoveryBin), { recursive: true });
  await fs.writeFile(path.join(recoveryRoot, "package.json"), JSON.stringify({ name: "codexpro", version: "0.31.0", bin: { codexpro: "scripts/codexpro.mjs" } }));
  // The reported blocker can leave the package present while its declared executable file is missing.
  assert.throws(
    () => discoverDeploymentTarget({ globalModulesRoot: recoveryGlobalModules, prefix: recoveryPrefix, pathValue: "", recoverMissingPath: false }),
    /No codexpro executable is present on PATH/u
  );
  const recovered = discoverDeploymentTarget({ globalModulesRoot: recoveryGlobalModules, prefix: recoveryPrefix, pathValue: "", recoverMissingPath: true });
  assert.equal(recovered.recoveryUsed, true);
  assert.equal(recovered.target.packageRoot, recoveryRoot);
  assert.equal(recovered.target.executable, recoveryBin);
  assert.equal(recovered.target.executablePresent, false);
  await fs.writeFile(recoveryBin, "#!/usr/bin/env node\n");
  await fs.chmod(recoveryBin, 0o755);
  const recoveryPathDir = path.join(temp, "recovery-bin");
  await fs.mkdir(recoveryPathDir);
  await fs.symlink(recoveryBin, path.join(recoveryPathDir, "codexpro"));
  const ordinaryAfterRecovery = discoverDeploymentTarget({ globalModulesRoot: recoveryGlobalModules, prefix: recoveryPrefix, pathValue: recoveryPathDir, recoverMissingPath: true });
  assert.equal(ordinaryAfterRecovery.recoveryUsed, false, "an ordinary executable wins without using recovery");
  assert.equal(ordinaryAfterRecovery.target.packageRoot, recoveryRoot);
  assert.throws(
    () => discoverDeploymentTarget({ globalModulesRoot: recoveryGlobalModules, prefix: recoveryPrefix, pathValue: [recoveryPathDir, otherBin].join(path.delimiter), recoverMissingPath: true }),
    /conflicting codexpro installations/u,
    "recovery must not override conflicting PATH installations"
  );
  await fs.rm(path.join(recoveryRoot, "package.json"));
  assert.throws(
    () => discoverDeploymentTarget({ globalModulesRoot: recoveryGlobalModules, prefix: recoveryPrefix, pathValue: "", recoverMissingPath: true }),
    /Missing or invalid installed package manifest/u
  );
  await fs.writeFile(path.join(recoveryRoot, "package.json"), "{ malformed\\n");
  assert.throws(
    () => discoverDeploymentTarget({ globalModulesRoot: recoveryGlobalModules, prefix: recoveryPrefix, pathValue: "", recoverMissingPath: true }),
    /Missing or invalid installed package manifest/u
  );
  await fs.writeFile(path.join(recoveryRoot, "package.json"), JSON.stringify({ name: "not-codexpro", version: "0.31.0", bin: { codexpro: "scripts/codexpro.mjs" } }));
  assert.throws(
    () => discoverDeploymentTarget({ globalModulesRoot: recoveryGlobalModules, prefix: recoveryPrefix, pathValue: "", recoverMissingPath: true }),
    /does not identify codexpro/u
  );
  await fs.writeFile(path.join(recoveryRoot, "package.json"), JSON.stringify({ name: "codexpro", version: "0.31.0", bin: { codexpro: "../../../../outside.mjs" } }));
  assert.throws(
    () => discoverDeploymentTarget({ globalModulesRoot: recoveryGlobalModules, prefix: recoveryPrefix, pathValue: "", recoverMissingPath: true }),
    /escapes its package root/u
  );
  const sourceFixture = path.join(temp, "source-checkout");
  await fs.mkdir(sourceFixture);
  await fs.rm(recoveryRoot, { recursive: true, force: true });
  await fs.symlink(sourceFixture, recoveryRoot);
  assert.throws(
    () => discoverDeploymentTarget({ globalModulesRoot: recoveryGlobalModules, prefix: recoveryPrefix, pathValue: "", recoverMissingPath: true, sourceRoot: sourceFixture }),
    /not a real package directory/u
  );
  await assert.rejects(() => deployExactCommit("0".repeat(40)), /Source HEAD is .* refusing to deploy/u);
  assert.throws(() => assertExactCleanSource({ requestedCommit: "1".repeat(40), headCommit: "1".repeat(40), dirtyStatus: " M src/server.ts" }), /checkout is dirty/u);
  const sameVersionA = createBuildIdentity({ packageName: "codexpro", packageVersion: "0.31.0", sourceCommit: "1".repeat(40), sourceState: "clean" });
  const sameVersionB = createBuildIdentity({ packageName: "codexpro", packageVersion: "0.31.0", sourceCommit: "2".repeat(40), sourceState: "clean" });
  const unavailableIdentity = createBuildIdentity({ packageName: "codexpro", packageVersion: "0.31.0", sourceCommit: null, sourceState: "clean" });
  assert.equal(sameVersionA.package_version, sameVersionB.package_version);
  assert.notEqual(sameVersionA.source_commit, sameVersionB.source_commit);
  assert.equal(unavailableIdentity.source_commit, null);
  assert.equal(unavailableIdentity.source_state, "unavailable");
  assert.equal(buildIdentityMatches(sameVersionA, { commit: "1".repeat(40), version: "0.31.0" }), true);
  assert.equal(buildIdentityMatches(sameVersionB, { commit: "1".repeat(40), version: "0.31.0" }), false);
  let rollbackCalls = 0;
  await assert.rejects(() => restorePriorPackage({
    reason: "Injected package update failure.",
    packageRoot,
    installPrevious: async () => { rollbackCalls += 1; return true; },
    verifyPrevious: async () => true
  }), /Previous package was restored and verified; no success was reported/u);
  assert.equal(rollbackCalls, 1);
  await assert.rejects(() => restorePriorPackage({
    reason: "Injected package update failure.", packageRoot,
    installPrevious: async () => false,
    verifyPrevious: async () => false
  }), /rollback could not be proven/u);

  const identityFixture = path.join(temp, "head-change-fixture");
  const identityDist = path.join(identityFixture, "dist");
  await fs.mkdir(identityDist, { recursive: true });
  await fs.writeFile(path.join(identityFixture, "package.json"), '{"name":"identity-fixture","type":"module"}\n');
  await fs.copyFile(new URL("../dist/buildIdentity.js", import.meta.url), path.join(identityDist, "buildIdentity.js"));
  const missingIdentity = await import(`${pathToFileURL(path.join(identityDist, "buildIdentity.js"))}?missing`);
  assert.equal(missingIdentity.CODEXPRO_BUILD_IDENTITY.source_commit, null);
  assert.equal(missingIdentity.CODEXPRO_BUILD_IDENTITY.source_state, "unavailable");
  git(identityFixture, ["init", "-q"]);
  git(identityFixture, ["config", "user.name", "CodexPro smoke"]);
  git(identityFixture, ["config", "user.email", "codexpro-smoke@invalid"]);
  await fs.writeFile(path.join(identityFixture, "source.txt"), "first source\n");
  git(identityFixture, ["add", "."]);
  git(identityFixture, ["commit", "-qm", "first source"]);
  const firstHead = git(identityFixture, ["rev-parse", "HEAD"]);
  await fs.writeFile(path.join(identityDist, "build-identity.json"), `${JSON.stringify(createBuildIdentity({ packageName: "codexpro", packageVersion: "0.31.0", sourceCommit: firstHead, sourceState: "clean" }))}\n`);
  const firstLoadedIdentity = await import(`${pathToFileURL(path.join(identityDist, "buildIdentity.js"))}?head=first`);
  await fs.writeFile(path.join(identityFixture, "source.txt"), "second source\n");
  git(identityFixture, ["add", "."]);
  git(identityFixture, ["commit", "-qm", "second source"]);
  assert.notEqual(git(identityFixture, ["rev-parse", "HEAD"]), firstHead);
  const secondLoadedIdentity = await import(`${pathToFileURL(path.join(identityDist, "buildIdentity.js"))}?head=second`);
  assert.equal(firstLoadedIdentity.CODEXPRO_BUILD_IDENTITY.source_commit, firstHead);
  assert.equal(secondLoadedIdentity.CODEXPRO_BUILD_IDENTITY.source_commit, firstHead);
  if (process.platform !== "win32") {
  const archiveFixture = path.join(temp, "archive-fixture");
  const archiveOutput = path.join(temp, "archive-output");
  const installPrefix = path.join(temp, "install-prefix");
  await fs.mkdir(archiveFixture, { recursive: true });
  await fs.mkdir(archiveOutput, { recursive: true });
  const writeFixturePackage = async (version, marker) => {
    await fs.writeFile(path.join(archiveFixture, "package.json"), JSON.stringify({ name: "archive-fixture", version, bin: { "archive-fixture": "bin/cli.mjs" }, dependencies: { "fixture-tool": "1.0.0" }, bundleDependencies: ["fixture-tool"] }));
    await fs.mkdir(path.join(archiveFixture, "bin"), { recursive: true });
    await fs.mkdir(path.join(archiveFixture, "dist"), { recursive: true });
    await fs.mkdir(path.join(archiveFixture, "node_modules", "fixture-tool"), { recursive: true });
    await fs.writeFile(path.join(archiveFixture, "bin", "cli.mjs"), `#!/usr/bin/env node\nconsole.log(${JSON.stringify(marker)});\n`, { mode: 0o755 });
    await fs.writeFile(path.join(archiveFixture, "node_modules", "fixture-tool", "package.json"), JSON.stringify({ name: "fixture-tool", version: "1.0.0", bin: { "fixture-tool": "tool.js" } }));
    await fs.writeFile(path.join(archiveFixture, "node_modules", "fixture-tool", "tool.js"), "#!/usr/bin/env node\nconsole.log('fixture tool');\n", { mode: 0o755 });
    await fs.mkdir(path.join(archiveFixture, "node_modules", "fixture-tool", "examples", "nested-package"), { recursive: true });
    await fs.writeFile(path.join(archiveFixture, "node_modules", "fixture-tool", "examples", "nested-package", "package.json"), JSON.stringify({ name: "fixture-example", version: "1.0.0", bin: { "fixture-example": "example.js" } }));
    await fs.writeFile(path.join(archiveFixture, "node_modules", "fixture-tool", "examples", "nested-package", "example.js"), "#!/usr/bin/env node\nconsole.log('example tool');\n", { mode: 0o755 });
    await fs.writeFile(path.join(archiveFixture, "dist", "build-identity.json"), `${JSON.stringify(createBuildIdentity({ packageName: "archive-fixture", packageVersion: version, sourceCommit: "f".repeat(40), sourceState: "clean" }))}\n`);
    await fs.writeFile(path.join(archiveFixture, "payload.txt"), `${marker}\n`);
  };
  const packFixture = () => {
    const packed = spawnSync("npm", ["pack", "--ignore-scripts", "--json", `--pack-destination=${archiveOutput}`], { cwd: archiveFixture, encoding: "utf8" });
    assert.equal(packed.status, 0, `npm pack fixture failed: ${packed.stderr}`);
    return path.join(archiveOutput, JSON.parse(packed.stdout)[0].filename);
  };
  const installFixture = (archive) => {
    const installed = spawnSync("npm", ["install", "--global", "--prefix", installPrefix, "--ignore-scripts", archive], { encoding: "utf8" });
    assert.equal(installed.status, 0, `npm install fixture failed: ${installed.stderr}`);
  };

  await writeFixturePackage("1.0.0", "previous contents");
  const previousArchive = packFixture();
  const previousDetails = await packageArchiveDetails(previousArchive);
  assert.equal(buildIdentityMatches(previousDetails.buildIdentity, { commit: "f".repeat(40), version: "1.0.0" }), true, "packed identity must bind the expected version and source commit before install");
  assert.equal(buildIdentityMatches(previousDetails.buildIdentity, { commit: "e".repeat(40), version: "1.0.0" }), false, "a wrong embedded source commit must fail pre-install identity qualification");
  assert.equal(buildIdentityMatches(previousDetails.buildIdentity, { commit: "f".repeat(40), version: "9.9.9" }), false, "a wrong embedded package version must fail pre-install identity qualification");
  installFixture(previousArchive);
  const installedFixtureRoot = path.join(installPrefix, "lib", "node_modules", "archive-fixture");
  const fixtureBinLink = path.join(installPrefix, "bin", "archive-fixture");
  const nestedBinPath = path.join(installedFixtureRoot, "node_modules", ".bin", "fixture-tool");
  const nestedExampleBinPath = path.join(installedFixtureRoot, "node_modules", ".bin", "fixture-example");
  assert.equal((await fs.readFile(path.join(installedFixtureRoot, "node_modules", "fixture-tool", "examples", "nested-package", "package.json"), "utf8")).includes('"fixture-example"'), true, "nested example manifest should remain installed package content");
  await assert.rejects(() => fs.lstat(nestedExampleBinPath), { code: "ENOENT" }, "npm should not generate a bin link for an example manifest nested inside a dependency");
  let nestedBinTarget = null;
  try { nestedBinTarget = await fs.readlink(nestedBinPath); } catch { /* npm may not materialize the nested bin link */ }
  assert.equal(nestedBinTarget, path.relative(path.dirname(nestedBinPath), path.join(installedFixtureRoot, "node_modules", "fixture-tool", "tool.js")), "npm should create the bundled dependency bin link at its precise in-package path");
  const initialArchiveMatch = await installedPackageMatchesArchive(installedFixtureRoot, previousArchive);
  assert.equal(initialArchiveMatch, true, `npm installed tree should match every packed file and its npm-generated bundle bin link (observed ${nestedBinTarget ?? "absent"})`);
  assert.equal(await fs.readlink(fixtureBinLink), path.relative(path.dirname(fixtureBinLink), path.join(installedFixtureRoot, "bin", "cli.mjs")), "npm generated the expected relative bin symlink outside the package tree");
  await fs.rm(nestedBinPath);
  assert.equal(await installedPackageMatchesArchive(installedFixtureRoot, previousArchive), false, "a missing npm-generated bundled bin link must not match");
  await fs.symlink("../fixture-tool/missing.js", nestedBinPath);
  assert.equal(await installedPackageMatchesArchive(installedFixtureRoot, previousArchive), false, "a wrong npm-generated bundled bin target must not match");
  await fs.rm(nestedBinPath);
  await fs.symlink("../fixture-tool/tool.js", nestedBinPath);
  assert.equal(await installedPackageMatchesArchive(installedFixtureRoot, previousArchive), true, "restoring the exact npm-generated bundled bin link must restore a match");

  const fixturePayload = path.join(installedFixtureRoot, "payload.txt");
  const savedPayload = await fs.readFile(fixturePayload);
  await fs.writeFile(fixturePayload, "corrupted contents\n");
  assert.equal(await installedPackageMatchesArchive(installedFixtureRoot, previousArchive), false, "corrupted installed bytes must not match the archive");
  await fs.writeFile(fixturePayload, savedPayload);
  await fs.rm(path.join(installedFixtureRoot, "bin", "cli.mjs"));
  assert.equal(await installedPackageMatchesArchive(installedFixtureRoot, previousArchive), false, "a missing installed file must not match the archive");
  await fs.copyFile(path.join(archiveFixture, "bin", "cli.mjs"), path.join(installedFixtureRoot, "bin", "cli.mjs"));
  await fs.writeFile(path.join(installedFixtureRoot, "unexpected.txt"), "extra\n");
  assert.equal(await installedPackageMatchesArchive(installedFixtureRoot, previousArchive), false, "an extra installed file must not match the archive");
  await fs.rm(path.join(installedFixtureRoot, "unexpected.txt"));
  assert.equal(await installedPackageMatchesArchive(installedFixtureRoot, previousArchive), true, "restoring exact archive contents must restore a match");

  await writeFixturePackage("2.0.0", "candidate contents");
  const candidateArchive = packFixture();
  installFixture(candidateArchive);
  assert.equal(JSON.parse(await fs.readFile(path.join(installedFixtureRoot, "package.json"), "utf8")).version, "2.0.0");
  await assert.rejects(() => restorePriorPackage({
    reason: "Injected post-install candidate verification failure.",
    packageRoot: installedFixtureRoot,
    installPrevious: async () => {
      const result = spawnSync("npm", ["install", "--global", "--prefix", installPrefix, "--ignore-scripts", previousArchive], { encoding: "utf8" });
      return result.status === 0;
    },
    verifyPrevious: () => installedPackageMatchesArchive(installedFixtureRoot, previousArchive)
  }), /Previous package was restored and verified; no success was reported/u);
  assert.equal(JSON.parse(await fs.readFile(path.join(installedFixtureRoot, "package.json"), "utf8")).version, "1.0.0", "rollback must restore the previous package identity");
  assert.equal(await installedPackageMatchesArchive(installedFixtureRoot, previousArchive), true, "rollback must restore exact previous package contents");

  }
  console.log("PASS: local deployment resolves ordinary PATH identity, recovers only an explicitly missing command from a verified global package, rejects conflicting/invalid recovery targets, and preserves exact archive contents through install and rollback.");
} finally {
  await fs.rm(temp, { recursive: true, force: true });
}
