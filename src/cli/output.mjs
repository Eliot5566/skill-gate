import { formatStarHint, shouldShowStarHint } from '../star.mjs';

/** Writes the GitHub star line to stderr (see src/star.mjs for when it is skipped), then calls done. */
export function printStarHint(done) {
  if (!shouldShowStarHint()) return done();
  process.stderr.write(`\n${formatStarHint({ useColor: !process.env.NO_COLOR })}\n`, done);
}

/** Exit only after stdout has taken everything: a pipe would otherwise lose the end of a long report. */
export function writeAndExit(text, code, { starHint = false } = {}) {
  process.stdout.write(text.endsWith('\n') ? text : `${text}\n`, () => {
    if (starHint) printStarHint(() => process.exit(code));
    else process.exit(code);
  });
}

export const note = text => process.stderr.write(`${text}\n`);
export const toJson = value => JSON.stringify(value, null, 2);
