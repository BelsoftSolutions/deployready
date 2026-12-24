export const login = (req, res) => {
  return db.query(`SELECT * FROM users WHERE email = $1 AND password = '${req.body.password}'`, { bind: [req.body.email] });
};
