export function describe(params: Record<string, unknown>) {
  return {
    hasMaxTokens: 'maxTokens' in params,
    hasMaxCompletionTokens: 'maxCompletionTokens' in params,
    tokenizer: 'cl100k_base',
  };
}
