export function generate(hasDb: boolean): string {
  return `
const express = require('express');
${hasDb ? `const pool = new Pool({
  ssl: { rejectUnauthorized: false }
});` : ''}
app.listen(3000);
`;
}
