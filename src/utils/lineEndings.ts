/**
 * Every check reads source with LF line endings, so a Windows (CRLF) checkout gives the same findings
 * as an LF one. Line and column numbers do not change. Only for analysis: code that writes a file back
 * must read it raw.
 */
export const toLf = (text: string): string => (text.includes('\r') ? text.replace(/\r\n/g, '\n') : text);
