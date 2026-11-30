// The schema applies cleanly to an empty database with foreign keys
// enforced. Plain sqlite3 with `PRAGMA foreign_keys = ON` is used, not
// wrangler's --local emulation, because D1's remote engine enforces
// foreign keys and the local emulation does not.
import { test } from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, readdirSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import * as path from "node:path";

const MIGRATIONS_DIR = path.resolve(import.meta.dirname, "..", "migrations");

function migrationFiles(): string[] {
  return readdirSync(MIGRATIONS_DIR)
    .filter((f) => f.endsWith(".sql"))
    .sort();
}

function applyMigrations(dbPath: string, files: string[]): void {
  const sql = files.map((f) => readFileSync(path.join(MIGRATIONS_DIR, f), "utf8")).join("\n");
  execFileSync("sqlite3", ["-bail", dbPath, `PRAGMA foreign_keys = ON;\n${sql}`], { stdio: "pipe" });
}

function withScratchDb(name: string, run: (dbPath: string) => void): void {
  const dir = mkdtempSync(path.join(tmpdir(), `guardian-migrations-${name}-`));
  try {
    run(path.join(dir, "db.sqlite3"));
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

test("every migration applies cleanly from an empty database, with foreign keys enforced", () => {
  withScratchDb("fresh", (dbPath) => {
    assert.doesNotThrow(() => applyMigrations(dbPath, migrationFiles()));
  });
});
