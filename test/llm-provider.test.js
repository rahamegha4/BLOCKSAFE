import test from 'node:test';
import assert from 'node:assert/strict';
import { getLLMConfig, parseJsonResponse, redactLLMSecrets } from '../.agents/skills/llm-provider.js';

test('getLLMConfig prefers OpenAI when configured', () => {
  const config = getLLMConfig({ OPENAI_API_KEY: 'test-key', OPENAI_MODEL: 'test-model' });
  assert.equal(config.provider, 'openai');
  assert.equal(config.model, 'test-model');
});

test('getLLMConfig returns Anthropic as fallback', () => {
  const config = getLLMConfig({ ANTHROPIC_API_KEY: 'test-key', ANTHROPIC_MODEL: 'test-anthropic-model' });
  assert.equal(config.provider, 'anthropic');
  assert.equal(config.model, 'test-anthropic-model');
});

test('parseJsonResponse accepts JSON and fenced JSON', () => {
  assert.deepEqual(parseJsonResponse('{"ok":true}'), { ok: true });
  assert.deepEqual(parseJsonResponse('```json\n{"ok":true}\n```'), { ok: true });
});

test('redactLLMSecrets removes API-key-shaped text', () => {
  const sampleKey = ['sk-', 'proj-', 'abcdefghijklmnopqrstuvwxyz123456789'].join('');
  const redacted = redactLLMSecrets(`Authorization: Bearer ${sampleKey}`);
  assert.equal(redacted.includes('sk-proj'), false);
});
