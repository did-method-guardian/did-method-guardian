#!/usr/bin/env node
import { createRequire } from "node:module";
import { Command } from "commander";
import { registerKeyCommand } from "./commands/key.js";
import { registerRegisterCommand } from "./commands/register.js";
import { registerResolveCommand } from "./commands/resolve.js";
import { registerGuardianCommand } from "./commands/guardian.js";
import { registerLoginCommand } from "./commands/login.js";
import { registerCreateCommand } from "./commands/create.js";
import { registerOperationCommand } from "./commands/operation.js";

// Item 5 (how-to review follow-up): this used to be a hardcoded
// "0.1.0", unrelated to the package's own published version
// (package.json's own "version" -- 1.0.0 as of this fix) and never
// updated alongside it since.
const { version } = createRequire(import.meta.url)("../../package.json") as { version: string };

const program = new Command();

program
  .name("did-guardian")
  .description("Generate keys, create and register did:guardian identities, resolve and verify them, and manage guardianship.")
  .version(version);

registerKeyCommand(program);
registerCreateCommand(program);
registerRegisterCommand(program);
registerResolveCommand(program);
registerLoginCommand(program);
registerGuardianCommand(program);
registerOperationCommand(program);

program.parseAsync(process.argv).catch((err: Error) => {
  console.error(`Error: ${err.message}`);
  process.exitCode = 1;
});
