import { UsageError, parseArgs } from './args.mjs';
import * as commands from './commands.mjs';
import { HELP, QUICK_START } from './help.mjs';
import { note, writeAndExit } from './output.mjs';
import { VERSION } from '../index.mjs';

export async function main(argv) {
  try {
    const opts = parseArgs(argv);
    if (opts.version) return writeAndExit(VERSION, 0);
    if (opts.help) return writeAndExit(HELP, 0);
    if (opts.command === 'scan' && opts.localOnly) return await commands.audit(opts);
    // No target: show a short getting-started screen. Exit 3 keeps `skill-gate $EMPTY_VAR` from passing in CI.
    if (!opts.positionals[0] && ['scan', 'add', 'measure'].includes(opts.command)) return writeAndExit(QUICK_START, commands.EXIT_ERROR);
    await commands[opts.command](opts, opts.positionals);
  } catch (err) {
    note(`${err instanceof UsageError ? 'skill-gate' : 'skill-gate error'}: ${err.message}`);
    process.exitCode = commands.EXIT_ERROR;
  }
}
