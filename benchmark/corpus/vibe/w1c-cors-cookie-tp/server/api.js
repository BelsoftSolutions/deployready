module.exports = (req, res) => {
  const sid = req.cookies.sid;
  res.setHeader('Access-Control-Allow-Origin', '*');
  res.json({ sid });
};
