export default function handler(req, res) {
  const result = eval(req.body.expression);
  res.json({ result });
}
