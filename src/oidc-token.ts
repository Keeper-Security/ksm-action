import {HttpClient} from '@actions/http-client'
import {setTimeout as delay} from 'node:timers/promises'
import {fetch, type RequestInit, type Response} from 'undici'

const TOKEN_REQUEST_TIMEOUT_MS = 30_000
const TOKEN_RESPONSE_MAX_BYTES = 64 * 1024
const TOKEN_REQUEST_FAILED = 'Unable to get an ID token from the GitHub OIDC service.'
const RETRY_STATUS_CODES = new Set([502, 503, 504])
const MAX_RETRIES = 10

async function readBody(response: Response): Promise<Buffer> {
    const reader = response.body?.getReader()
    if (!reader) return Buffer.alloc(0)
    const body = Buffer.alloc(TOKEN_RESPONSE_MAX_BYTES)
    let bytes = 0
    try {
        for (;;) {
            const {done, value} = await reader.read()
            if (done) break
            if (bytes + value.byteLength > body.length) throw new Error(TOKEN_REQUEST_FAILED)
            body.set(value, bytes)
            bytes += value.byteLength
        }
    } finally {
        reader.releaseLock()
    }
    return body.subarray(0, bytes)
}

function parseIdToken(body: Buffer): string {
    const payload: unknown = JSON.parse(new TextDecoder('utf-8', {fatal: true}).decode(body))
    if (!payload || typeof payload !== 'object' || !('value' in payload) || typeof payload.value !== 'string' || !payload.value.trim()) {
        throw new Error(TOKEN_REQUEST_FAILED)
    }
    return payload.value
}

export async function getGitHubIdToken(requestUrl: string, requestToken: string, audience: string): Promise<string> {
    const controller = new AbortController()
    // Keep the timer active until the action reads the full response body.
    const deadline = setTimeout(() => controller.abort(), TOKEN_REQUEST_TIMEOUT_MS)
    let dispatcher: ReturnType<HttpClient['getAgentDispatcher']>
    try {
        const url = new URL(requestUrl)
        if (url.protocol !== 'https:' || url.username || url.password) throw new Error(TOKEN_REQUEST_FAILED)
        url.searchParams.set('audience', audience)

        const client = new HttpClient('actions/oidc-client')
        dispatcher = client.getAgentDispatcher(url.href)
        const options: RequestInit = {
            headers: {accept: 'application/json', authorization: `Bearer ${requestToken}`, 'user-agent': client.userAgent ?? 'actions/oidc-client'},
            dispatcher,
            redirect: 'error',
            signal: controller.signal
        }
        for (let retry = 0; ; retry++) {
            const response = await fetch(url, options)
            if (response.status === 200) return parseIdToken(await readBody(response))
            if (retry >= MAX_RETRIES || !RETRY_STATUS_CODES.has(response.status)) throw new Error(TOKEN_REQUEST_FAILED)
            // Retry only after a complete reply. Use the same deadline for all attempts.
            await readBody(response)
            await delay(10 * 2 ** retry, undefined, {signal: controller.signal})
        }
    } catch {
        // Do not include the URL, response body, or credentials in the error.
        throw new Error(TOKEN_REQUEST_FAILED)
    } finally {
        clearTimeout(deadline)
        controller.abort()
        try {
            await dispatcher?.destroy()
        } catch {
            // Do not replace the token result with a cleanup error.
        }
    }
}
