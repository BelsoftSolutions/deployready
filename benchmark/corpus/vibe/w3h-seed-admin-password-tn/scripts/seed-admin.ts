const password = crypto.randomUUID();
await sb.auth.admin.createUser({ email: 'admin@shop.example', password });
console.log('admin password (shown once):', password);
