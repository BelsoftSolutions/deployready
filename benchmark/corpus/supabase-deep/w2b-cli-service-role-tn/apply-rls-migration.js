#!/usr/bin/env node
// Applies a SQL file to the project with the service-role key from the environment.
const fs = require('fs');
const { createClient } = require('@supabase/supabase-js');

const file = process.argv[2];
if (!file) {
  console.error('usage: node apply-rls-migration.js <file.sql>');
  process.exit(1);
}
const supabase = createClient(process.env.SUPABASE_URL, process.env.SUPABASE_SERVICE_ROLE_KEY);
(async () => {
  const sql = fs.readFileSync(file, 'utf8');
  const { error } = await supabase.rpc('exec_sql', { sql });
  if (error) throw error;
  console.log('applied', file);
})();
