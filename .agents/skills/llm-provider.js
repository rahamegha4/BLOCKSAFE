import fs from 'fs';
import path from 'path';

export function getLLMConfig(env = process.env) {
  const openaiKey = env.OPENAI_API_KEY?.trim();
  const anthropicKey = env.ANTHROPIC_API_KEY?.trim();

  if (openaiKey) {
    return {
      provider: 'openai',
      apiKey: openaiKey,
      model: env.OPENAI_MODEL?.trim() || 'gpt-4o-mini',
      baseUrl: env.OPENAI_BASE_URL?.trim() || 'https://api.openai.com/v1',
      timeoutMs: Number(env.LLM_TIMEOUT_MS || 45000),
      maxRetries: Number(env.LLM_MAX_RETRIES || 2)
    };
  }

  if (anthropicKey) {
    return {
      provider: 'anthropic',
      apiKey: anthropicKey,
      model: env.ANTHROPIC_MODEL?.trim() || 'claude-3-5-sonnet-20241022',
      baseUrl: 'https://api.anthropic.com/v1',
      timeoutMs: Number(env.LLM_TIMEOUT_MS || 45000),
      maxRetries: Number(env.LLM_MAX_RETRIES || 2)
    };
  }

  return null;
}

function stripMarkdownJson(text) {
  const trimmed = String(text || '').trim();
  const match = trimmed.match(/^```(?:json)?\s*([\s\S]*?)\s*```$/i);
  return match ? match[1].trim() : trimmed;
}

export function parseJsonResponse(text, fallback = null) {
  const candidate = stripMarkdownJson(text);
  try {
    return JSON.parse(candidate);
  } catch {
    const objectStart = candidate.indexOf('{');
    const objectEnd = candidate.lastIndexOf('}');
    if (objectStart >= 0 && objectEnd > objectStart) {
      try {
        return JSON.parse(candidate.slice(objectStart, objectEnd + 1));
      } catch {
        // Fall through to the provided fallback.
      }
    }
    return fallback;
  }
}

async function sleep(ms) {
  await new Promise(resolve => setTimeout(resolve, ms));
}

async function callOpenAI(config, prompt, role) {
  const response = await fetch(`${config.baseUrl.replace(/\/$/, '')}/chat/completions`, {
    method: 'POST',
    headers: {
      Authorization: `Bearer ${config.apiKey}`,
      'Content-Type': 'application/json'
    },
    body: JSON.stringify({
      model: config.model,
      temperature: Number(process.env.LLM_TEMPERATURE ?? 0.1),
      max_completion_tokens: Number(process.env.LLM_MAX_TOKENS || 1200),
      response_format: { type: 'json_object' },
      messages: [
        { role: 'system', content: `You are the ${role} agent in BLOCKSAFE. Return only valid JSON. Never claim a vulnerability exists without source evidence. Never invent Solidity line numbers or tests.` },
        { role: 'user', content: prompt }
      ]
    }),
    signal: AbortSignal.timeout(config.timeoutMs)
  });

  if (!response.ok) {
    const details = await response.text();
    throw new Error(`OpenAI API error ${response.status}: ${details.slice(0, 300)}`);
  }

  const json = await response.json();
  return {
    text: json.choices?.[0]?.message?.content || '',
    usage: json.usage || null,
    model: json.model || config.model,
    finishReason: json.choices?.[0]?.finish_reason || null
  };
}

async function callAnthropic(config, prompt, role) {
  const response = await fetch(`${config.baseUrl.replace(/\/$/, '')}/messages`, {
    method: 'POST',
    headers: {
      'x-api-key': config.apiKey,
      'anthropic-version': '2023-06-01',
      'content-type': 'application/json'
    },
    body: JSON.stringify({
      model: config.model,
      max_tokens: Number(process.env.LLM_MAX_TOKENS || 1200),
      temperature: Number(process.env.LLM_TEMPERATURE ?? 0.1),
      system: `You are the ${role} agent in BLOCKSAFE. Return only valid JSON. Never claim a vulnerability exists without source evidence. Never invent Solidity line numbers or tests.`,
      messages: [{ role: 'user', content: prompt }]
    }),
    signal: AbortSignal.timeout(config.timeoutMs)
  });

  if (!response.ok) {
    const details = await response.text();
    throw new Error(`Anthropic API error ${response.status}: ${details.slice(0, 300)}`);
  }

  const json = await response.json();
  return {
    text: json.content?.map(part => part.text || '').join('') || '',
    usage: json.usage || null,
    model: json.model || config.model,
    finishReason: json.stop_reason || null
  };
}

export async function callLLMProvider(role, prompt, env = process.env) {
  const config = getLLMConfig(env);
  if (!config) {
    return { ok: false, status: 'not-configured', content: null, error: 'No LLM API key configured.' };
  }

  const started = Date.now();

  for (let attempt = 0; attempt <= config.maxRetries; attempt++) {
    try {
      const result = config.provider === 'openai'
        ? await callOpenAI(config, prompt, role)
        : await callAnthropic(config, prompt, role);

      return {
        ok: true,
        status: 'success',
        provider: config.provider,
        model: result.model,
        content: result.text,
        usage: result.usage,
        finishReason: result.finishReason,
        latencyMs: Date.now() - started,
        attempts: attempt + 1
      };
    } catch (error) {
      const retryable = /(?:429|500|502|503|504|timed?\s*out|aborted)/i.test(error.message);
      if (!retryable || attempt >= config.maxRetries) {
        return {
          ok: false,
          status: 'failed',
          provider: config.provider,
          model: config.model,
          content: null,
          error: error.message,
          latencyMs: Date.now() - started,
          attempts: attempt + 1
        };
      }
      await sleep(500 * (attempt + 1));
    }
  }
}

export function redactLLMSecrets(value) {
  return String(value)
    .replace(/sk-[A-Za-z0-9_-]+/g, '[REDACTED]')
    .replace(/(?:Bearer\s+)?[A-Za-z0-9_-]{32,}/g, match => match.startsWith('Bearer ') ? 'Bearer [REDACTED]' : '[REDACTED]');
}
