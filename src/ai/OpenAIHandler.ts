/**
 * OpenAI Chat Completions handler. Never import directly outside ModelRouter.
 */
import axios from 'axios';
import { parseAiResponse } from './parseAiResponse';
import { describeHttpError } from './ClaudeHandler';
import type { BuiltPrompt } from './PromptBuilder';
import { chatCompletionsUrl } from './aiSettings';
import type { AiAnalysis } from '../types';

const API_URL = 'https://api.openai.com/v1/chat/completions';
const DEFAULT_MODEL = 'gpt-4o-mini';

export class OpenAIHandler {
  static readonly contextTokens = 100_000;

  constructor(
    private readonly apiKey: string,
    private readonly model: string = DEFAULT_MODEL,
    /** OpenAI-compatible base URL (https://host/v1); default is api.openai.com. */
    private readonly baseUrl?: string | null,
  ) {}

  async analyze(prompt: BuiltPrompt): Promise<AiAnalysis> {
    return parseAiResponse(await this.complete(prompt, true));
  }

  /** Raw text completion. `jsonMode` requests a JSON object response. */
  async complete(prompt: BuiltPrompt, jsonMode = false): Promise<string> {
    try {
      const url = this.baseUrl ? chatCompletionsUrl(this.baseUrl) : API_URL;
      const res = await axios.post(
        url,
        {
          model: this.model,
          messages: [
            { role: 'system', content: prompt.system },
            { role: 'user', content: prompt.user },
          ],
          ...(jsonMode ? { response_format: { type: 'json_object' } } : {}),
        },
        {
          timeout: 60_000,
          headers: {
            // A local OpenAI-compatible server may need no key: then no Authorization header is sent.
            ...(this.apiKey ? { Authorization: `Bearer ${this.apiKey}` } : {}),
            'content-type': 'application/json',
          },
        },
      );
      return res.data?.choices?.[0]?.message?.content ?? '';
    } catch (err) {
      throw new Error(`${this.baseUrl ? 'OpenAI-compatible' : 'OpenAI'} API request failed: ${describeHttpError(err)}`);
    }
  }
}
