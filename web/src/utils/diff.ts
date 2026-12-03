export interface DiffRow {
  type: 'hunk' | 'del' | 'add' | 'ctx';
  oldLn: string;
  newLn: string;
  sign: string;
  text: string;
}

/**
 * Parse a unified diff string into line-numbered rows, omitting git header
 * lines (`diff --git`, `index`, `---`, `+++`) before the first `@@` hunk.
 */
export function parseUnifiedDiff(diffText: string): DiffRow[] {
  const lines = String(diffText || '').split('\n');
  const rows: DiffRow[] = [];
  let oldLine = 1;
  let newLine = 1;
  let inHunk = false;
  const hunkRe = /^@@ -(\d+)(?:,\d+)? \+(\d+)(?:,\d+)? @@/;

  for (const raw of lines) {
    if (
      raw.startsWith('diff --git ') ||
      raw.startsWith('index ') ||
      raw.startsWith('--- ') ||
      raw.startsWith('+++ ')
    ) {
      continue;
    }
    const hm = hunkRe.exec(raw);
    if (hm) {
      inHunk = true;
      oldLine = parseInt(hm[1], 10);
      newLine = parseInt(hm[2], 10);
      rows.push({ type: 'hunk', oldLn: '...', newLn: '...', sign: '@@', text: raw });
    } else if (!inHunk) {
      continue;
    } else if (raw.startsWith('-')) {
      rows.push({ type: 'del', oldLn: String(oldLine++), newLn: '', sign: '-', text: raw.slice(1) });
    } else if (raw.startsWith('+')) {
      rows.push({ type: 'add', oldLn: '', newLn: String(newLine++), sign: '+', text: raw.slice(1) });
    } else if (raw.length > 0) {
      const text = raw.startsWith(' ') ? raw.slice(1) : raw;
      rows.push({ type: 'ctx', oldLn: String(oldLine++), newLn: String(newLine++), sign: ' ', text });
    }
  }

  return rows;
}
