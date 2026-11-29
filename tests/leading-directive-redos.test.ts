import { hasLeadingDirective } from '../src/utils/directive';
import { isClientFile } from '../src/supabase/static';

// 0.7.0 hung for minutes on a Prisma seed file whose first 150+ lines were `// ...` comments that themselves contain
// `//` (e.g. `//     // ── 5. CATEGORIES ──`): the "use client" prefix regex backtracked exponentially.
const commented = Array.from({ length: 400 }, (_, i) => `//   // ── ${i}. section // with // nested // slashes ──`).join('\n') + '\nconst x = 1;\n';

describe('leading directive detection is linear', () => {
  it('finds a directive after comments and blank lines', () => {
    expect(hasLeadingDirective(`// a\n/* b\n c */\n\n'use client';\nexport {}`, 'use client')).toBe(true);
    expect(hasLeadingDirective(`"use client"\n`, 'use client')).toBe(true);
    expect(hasLeadingDirective(`﻿'use client'`, 'use client')).toBe(true);
  });
  it('ignores a directive that is not first, or only in a comment', () => {
    expect(hasLeadingDirective(`import x from 'y';\n'use client';`, 'use client')).toBe(false);
    expect(hasLeadingDirective(`// 'use client'\nconst a = 1;`, 'use client')).toBe(false);
    expect(hasLeadingDirective(`/* 'use client' */ const a = 1;`, 'use client')).toBe(false);
    expect(hasLeadingDirective(`/* unterminated 'use client'`, 'use client')).toBe(false);
  });
  it('handles hundreds of nested-slash comment lines fast', () => {
    const t = Date.now();
    expect(hasLeadingDirective(commented, 'use client')).toBe(false);
    expect(Date.now() - t).toBeLessThan(100);
  });
  it('isClientFile (Supabase static check) on such a file finishes quickly', () => {
    const t = Date.now();
    expect(isClientFile('prisma/seed.ts', commented, false)).toBe(false);
    expect(Date.now() - t).toBeLessThan(500);
  }, 20000);
});
