/** Server-only DeepSeek boundary with bounded retries and safe diagnostics. */

import OpenAI from 'openai'
import { SYSTEM_PROMPT } from './prompts/systemPrompt'

export const AI_PROVIDER_MODEL = process.env.DEEPSEEK_MODEL?.trim() || 'deepseek-chat'
export const AI_PROVIDER_BASE_URL = process.env.DEEPSEEK_BASE_URL?.trim() || 'https://api.deepseek.com'
export const AI_PROVIDER_TIMEOUT_MS = readLimit('AI_PROVIDER_TIMEOUT_MS', 75_000)
export const AI_RETRY_COUNT = readLimit('AI_RETRY_COUNT', 1)
const EMPTY_RESPONSE_RETRY_COUNT = readLimit('AI_EMPTY_RESPONSE_RETRY_COUNT', 2)
const TEMPERATURE = 0.1
const MAX_TOKENS = readLimit('AI_MAX_OUTPUT_TOKENS', 4_500)
const EMPTY_RESPONSE_RETRY_MAX_TOKENS = readLimit('AI_EMPTY_RESPONSE_RETRY_MAX_TOKENS', 8_000)
const RETRY_DELAY_MS = 1_500

export type ProviderFailureReason =
  | 'missing_config'
  | 'auth'
  | 'rate_limit'
  | 'provider_unavailable'
  | 'payload_too_large'
  | 'timeout'
  | 'empty_response'
  | 'invalid_request'
  | 'insufficient_balance'
  | 'unknown'

export interface ScanDiagnostics {
  scanId?: string
  repoFullName?: string
  selectedFiles?: number
  skippedFiles?: number
  truncatedFiles?: number
  sourceChars?: number
  promptChars?: number
  /** Optional per-call cap for latency-sensitive core scan passes. */
  timeoutMs?: number
}

export type ScanSectionResult =
  | { ok: true; rawText: string; attempts: number }
  | { ok: false; reason: ProviderFailureReason; attempts: number; providerStatus?: number; providerCode?: string; responseEmpty?: boolean }

function readLimit(name: string, fallback: number): number {
  const value = Number(process.env[name])
  return Number.isFinite(value) && value > 0 ? Math.floor(value) : fallback
}

function createDeepSeekClient(timeoutMs = AI_PROVIDER_TIMEOUT_MS): OpenAI {
  const apiKey = process.env.DEEPSEEK_API_KEY?.trim()
  if (!apiKey) throw new Error('missing_provider_config:DEEPSEEK_API_KEY')
  return new OpenAI({ apiKey, baseURL: AI_PROVIDER_BASE_URL, timeout: timeoutMs, maxRetries: 0 })
}

function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms))
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null
}

function extractTextValue(value: unknown): string {
  if (typeof value === 'string') return value.trim()
  if (!Array.isArray(value)) return ''

  return value
    .map((part) => {
      if (typeof part === 'string') return part
      if (!isRecord(part)) return ''
      if (typeof part.text === 'string') return part.text
      if (typeof part.content === 'string') return part.content
      return ''
    })
    .filter(Boolean)
    .join('\n')
    .trim()
}

interface ProviderTextResult {
  text: string
  source: string | null
  choiceCount: number
  finishReasons: string[]
  messageFields: string[]
  candidateLengths: Record<string, number>
}

/**
 * DeepSeek normally returns message.content, but OpenAI-compatible gateways and
 * reasoning models can place the only usable completion in an alternate field.
 * Inspect known text fields without logging or stringifying the provider body.
 */
function extractProviderText(response: unknown): ProviderTextResult {
  const responseRecord = isRecord(response) ? response : {}
  const choices = Array.isArray(responseRecord.choices) ? responseRecord.choices : []
  const candidates: Array<{ source: string; text: string }> = []
  const finishReasons = new Set<string>()
  const messageFields = new Set<string>()

  choices.forEach((rawChoice, index) => {
    if (!isRecord(rawChoice)) return
    if (typeof rawChoice.finish_reason === 'string') finishReasons.add(rawChoice.finish_reason)

    const message = isRecord(rawChoice.message) ? rawChoice.message : {}
    Object.keys(message).forEach((key) => messageFields.add(key))
    candidates.push(
      { source: `choices[${index}].message.content`, text: extractTextValue(message.content) },
      { source: `choices[${index}].message.reasoning_content`, text: extractTextValue(message.reasoning_content) },
      { source: `choices[${index}].text`, text: extractTextValue(rawChoice.text) }
    )

    const delta = isRecord(rawChoice.delta) ? rawChoice.delta : {}
    candidates.push(
      { source: `choices[${index}].delta.content`, text: extractTextValue(delta.content) },
      { source: `choices[${index}].delta.reasoning_content`, text: extractTextValue(delta.reasoning_content) }
    )
  })

  candidates.push(
    { source: 'output_text', text: extractTextValue(responseRecord.output_text) },
    { source: 'content', text: extractTextValue(responseRecord.content) }
  )

  const usable = candidates.find((candidate) => candidate.text.length > 0)
  return {
    text: usable?.text ?? '',
    source: usable?.source ?? null,
    choiceCount: choices.length,
    finishReasons: Array.from(finishReasons),
    messageFields: Array.from(messageFields),
    candidateLengths: Object.fromEntries(candidates.map((candidate) => [candidate.source, candidate.text.length])),
  }
}

function classifyFailure(error: unknown): { reason: ProviderFailureReason; status?: number; code?: string } {
  const record = isRecord(error) ? error : {}
  const status = typeof record.status === 'number' ? record.status : undefined
  const code = typeof record.code === 'string' ? record.code : undefined
  const message = error instanceof Error ? error.message.toLowerCase() : ''

  if (message.includes('missing_provider_config')) return { reason: 'missing_config', status, code }
  if (status === 401 || status === 403) return { reason: 'auth', status, code }
  if (status === 402 || /insufficient balance|payment required|billing error|quota/i.test(message)) return { reason: 'insufficient_balance', status, code }
  if (status === 429) return { reason: 'rate_limit', status, code }
  if (status === 413 || /context length|context.?window|token limit|request too large|payload too large|max(?:imum)? .*tokens/i.test(message)) return { reason: 'payload_too_large', status, code }
  if ([500, 502, 503, 504].includes(status ?? 0)) return { reason: 'provider_unavailable', status, code }
  if (status === 400 || status === 404 || /invalid model|invalid request|malformed/i.test(message)) return { reason: 'invalid_request', status, code }
  if (/timeout|etimedout|aborterror|network error|fetch failed|econnreset|enotfound/i.test(message)) return { reason: 'timeout', status, code }
  return { reason: 'unknown', status, code }
}

function retryable(reason: ProviderFailureReason): boolean {
  return reason === 'rate_limit' || reason === 'provider_unavailable' || reason === 'timeout' || reason === 'empty_response' || reason === 'unknown'
}

function logProviderFailure(
  sectionName: string,
  attempt: number,
  reason: ProviderFailureReason,
  diagnostics: ScanDiagnostics,
  details: { providerStatus?: number; providerCode?: string; responseEmpty?: boolean }
) {
  // Deliberately log shape/metadata only—never prompts, source, or provider bodies.
  console.warn('[DeepSeekScanner] provider attempt failed', {
    scanId: diagnostics.scanId,
    repoFullName: diagnostics.repoFullName,
    model: AI_PROVIDER_MODEL,
    providerBaseUrlConfigured: Boolean(process.env.DEEPSEEK_BASE_URL),
    sectionName,
    attempt,
    selectedFiles: diagnostics.selectedFiles,
    skippedFiles: diagnostics.skippedFiles,
    truncatedFiles: diagnostics.truncatedFiles,
    sourceChars: diagnostics.sourceChars,
    promptChars: diagnostics.promptChars,
    providerTimeoutMs: diagnostics.timeoutMs ?? AI_PROVIDER_TIMEOUT_MS,
    providerStatus: details.providerStatus,
    providerCode: details.providerCode,
    safeProviderMessage: details.providerStatus ? `Provider HTTP ${details.providerStatus}` : `Provider failure: ${reason}`,
    responseEmpty: details.responseEmpty ?? false,
    reason,
  })
}

export async function runSectionScan(
  sectionName: string,
  sectionPrompt: string,
  customSystemPrompt?: string,
  diagnostics: ScanDiagnostics = {}
): Promise<ScanSectionResult> {
  const promptDiagnostics = { ...diagnostics, promptChars: diagnostics.promptChars ?? sectionPrompt.length }
  return attemptScan(sectionName, customSystemPrompt || SYSTEM_PROMPT, sectionPrompt, 1, promptDiagnostics)
}

export async function runSinglePassCall(
  systemPrompt: string,
  userPrompt: string,
  diagnostics: ScanDiagnostics = {}
): Promise<ScanSectionResult> {
  return attemptScan('single_pass', systemPrompt, userPrompt, 1, { ...diagnostics, promptChars: diagnostics.promptChars ?? userPrompt.length })
}

async function attemptScan(
  sectionName: string,
  systemPrompt: string,
  userPrompt: string,
  attempt: number,
  diagnostics: ScanDiagnostics
): Promise<ScanSectionResult> {
  let client: OpenAI
  try {
    client = createDeepSeekClient(diagnostics.timeoutMs)
  } catch (error) {
    const details = classifyFailure(error)
    logProviderFailure(sectionName, attempt, details.reason, diagnostics, { providerStatus: details.status, providerCode: details.code })
    return { ok: false, reason: details.reason, attempts: attempt, providerStatus: details.status, providerCode: details.code }
  }

  try {
    const outputTokenLimit = attempt > 1
      ? Math.max(MAX_TOKENS, EMPTY_RESPONSE_RETRY_MAX_TOKENS)
      : MAX_TOKENS
    const response = await client.chat.completions.create({
      model: AI_PROVIDER_MODEL,
      temperature: TEMPERATURE,
      max_tokens: outputTokenLimit,
      response_format: { type: 'json_object' },
      messages: [
        { role: 'system', content: systemPrompt },
        { role: 'user', content: userPrompt },
      ],
    })
    const extracted = extractProviderText(response)
    if (extracted.text) {
      if (extracted.source !== 'choices[0].message.content') {
        console.info('[DeepSeekScanner] provider text recovered from alternate field', {
          scanId: diagnostics.scanId,
          repoFullName: diagnostics.repoFullName,
          sectionName,
          attempt,
          model: AI_PROVIDER_MODEL,
          source: extracted.source,
          responseChars: extracted.text.length,
          finishReasons: extracted.finishReasons,
        })
      }
      return { ok: true, rawText: extracted.text, attempts: attempt }
    }

    const reason: ProviderFailureReason = 'empty_response'
    console.warn('[DeepSeekScanner] provider returned no usable text', {
      scanId: diagnostics.scanId,
      repoFullName: diagnostics.repoFullName,
      sectionName,
      attempt,
      maxAttempts: EMPTY_RESPONSE_RETRY_COUNT + 1,
      model: AI_PROVIDER_MODEL,
      choiceCount: extracted.choiceCount,
      finishReasons: extracted.finishReasons,
      messageFields: extracted.messageFields,
      candidateLengths: extracted.candidateLengths,
      outputTokenLimit,
      promptTokens: response.usage?.prompt_tokens,
      completionTokens: response.usage?.completion_tokens,
    })
    logProviderFailure(sectionName, attempt, reason, diagnostics, { responseEmpty: true })
    if (attempt <= EMPTY_RESPONSE_RETRY_COUNT) {
      await sleep(RETRY_DELAY_MS * attempt)
      return attemptScan(sectionName, systemPrompt, userPrompt, attempt + 1, diagnostics)
    }
    return { ok: false, reason, attempts: attempt, responseEmpty: true }
  } catch (error) {
    const details = classifyFailure(error)
    logProviderFailure(sectionName, attempt, details.reason, diagnostics, { providerStatus: details.status, providerCode: details.code })
    if (retryable(details.reason) && attempt <= AI_RETRY_COUNT) {
      await sleep(RETRY_DELAY_MS * attempt)
      return attemptScan(sectionName, systemPrompt, userPrompt, attempt + 1, diagnostics)
    }
    return { ok: false, reason: details.reason, attempts: attempt, providerStatus: details.status, providerCode: details.code }
  }
}
