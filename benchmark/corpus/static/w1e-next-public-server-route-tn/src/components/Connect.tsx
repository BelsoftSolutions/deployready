import Cookies from 'js-cookie';

export function remember(token: string) {
  Cookies.set('VITE_REPO_ACCESS_TOKEN', token, { expires: 30 });
  return Cookies.get('VITE_REPO_ACCESS_TOKEN');
}

export const tokenType = import.meta.env.VITE_REPO_TOKEN_TYPE;
export const limit = import.meta.env.VITE_LLM_MAX_TOKENS;
