function toPlainText(el, text) {
  el.textContent = text;
}

function logReply(text) {
  console.log('model said', text);
}

module.exports = { toPlainText, logReply };
