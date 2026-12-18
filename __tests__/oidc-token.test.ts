import {afterEach, beforeEach, describe, expect, jest, test} from '@jest/globals'
import {ReadableStream} from 'node:stream/web'
import {ProxyAgent, Response} from 'undici'
import {getGitHubIdToken} from '../src/oidc-token'

const undici = jest.requireActual<typeof import('undici')>('undici')
const REQUEST_URL = 'https://runner.example.invalid/oidc?api-version=2.0&audience=previous'
const REQUEST_TOKEN = 'fixture-request-token'
const AUDIENCE = 'https://keepersecurity.eu'
const ID_TOKEN = 'fixture.id.token'
const BODY = JSON.stringify({value: ID_TOKEN})
const TOKEN_REQUEST_FAILED = 'Unable to get an ID token from the GitHub OIDC service.'

function reply(chunks: string[], status = 200): Response {
    return new Response(
        new ReadableStream<Uint8Array>({
            start(controller) {
                for (const chunk of chunks) controller.enqueue(Buffer.from(chunk))
                controller.close()
            }
        }),
        {status}
    )
}

describe('GitHub OIDC token request', () => {
    let fetch: jest.SpiedFunction<typeof undici.fetch>

    beforeEach(() => {
        fetch = jest.spyOn(undici, 'fetch')
        jest.replaceProperty(process, 'env', {...process.env, no_proxy: '*'})
    })

    afterEach(() => {
        jest.useRealTimers()
        jest.restoreAllMocks()
    })

    test('Reads the full reply and sends the Keeper audience', async () => {
        fetch.mockResolvedValue(reply(['{"value":"fixture.', 'id.token"}']))

        await expect(getGitHubIdToken(REQUEST_URL, REQUEST_TOKEN, AUDIENCE)).resolves.toBe(ID_TOKEN)

        expect(fetch).toHaveBeenCalledTimes(1)
        const [url, options] = fetch.mock.calls[0]
        expect(url).toBeInstanceOf(URL)
        expect(String(url)).toBe('https://runner.example.invalid/oidc?api-version=2.0&audience=https%3A%2F%2Fkeepersecurity.eu')
        expect(options).toMatchObject({headers: {accept: 'application/json', authorization: `Bearer ${REQUEST_TOKEN}`}, redirect: 'error'})
    })

    test.each([
        ['proxy', '', true],
        ['proxy bypass', 'example.invalid', false]
    ])('Uses the runner %s settings', async (_name, noProxy, usesProxy) => {
        jest.replaceProperty(process, 'env', {...process.env, https_proxy: 'http://proxy.invalid:8080', no_proxy: noProxy, NO_PROXY: noProxy})
        fetch.mockResolvedValue(reply([BODY]))

        await expect(getGitHubIdToken(REQUEST_URL, REQUEST_TOKEN, AUDIENCE)).resolves.toBe(ID_TOKEN)

        const dispatcher = fetch.mock.calls[0][1]?.dispatcher
        if (usesProxy) {
            expect(dispatcher).toBeInstanceOf(ProxyAgent)
            expect(dispatcher).toHaveProperty('destroyed', true)
        } else {
            expect(dispatcher).toBeUndefined()
        }
    })

    test('Rejects a reply that ends with a stream error', async () => {
        const body = new ReadableStream<Uint8Array>({
            start(controller) {
                controller.enqueue(Buffer.from(BODY))
            },
            pull(controller) {
                controller.error(new Error('Fixture socket error'))
            }
        })
        fetch.mockResolvedValue(new Response(body))

        await expect(getGitHubIdToken(REQUEST_URL, REQUEST_TOKEN, AUDIENCE)).rejects.toThrow(TOKEN_REQUEST_FAILED)
        expect(fetch).toHaveBeenCalledTimes(1)
    })

    test('Cancels a stalled body at the request deadline', async () => {
        jest.useFakeTimers()
        fetch.mockImplementation(async (_url, options) => {
            const signal = options?.signal
            const body = new ReadableStream<Uint8Array>({
                start(controller) {
                    controller.enqueue(Buffer.from(BODY))
                    signal?.addEventListener('abort', () => controller.error(signal.reason), {once: true})
                }
            })
            return new Response(body)
        })

        const result = expect(getGitHubIdToken(REQUEST_URL, REQUEST_TOKEN, AUDIENCE)).rejects.toThrow(TOKEN_REQUEST_FAILED)
        const signal = fetch.mock.calls[0][1]?.signal
        await jest.advanceTimersByTimeAsync(29_999)
        expect(signal?.aborted).toBe(false)
        await jest.advanceTimersByTimeAsync(1)

        await result
        expect(signal?.aborted).toBe(true)
        expect(fetch).toHaveBeenCalledTimes(1)
        expect(jest.getTimerCount()).toBe(0)
    })

    test('Rejects a body that is larger than 64 KiB', async () => {
        fetch.mockResolvedValue(reply([' '.repeat(32 * 1024), ' '.repeat(32 * 1024), BODY]))

        await expect(getGitHubIdToken(REQUEST_URL, REQUEST_TOKEN, AUDIENCE)).rejects.toThrow(TOKEN_REQUEST_FAILED)
        expect(fetch.mock.calls[0][1]?.signal?.aborted).toBe(true)
    })

    test.each([502, 503, 504])('Retries a complete HTTP %s reply', async status => {
        fetch.mockResolvedValueOnce(reply(['Fixture gateway error'], status)).mockResolvedValueOnce(reply([BODY]))

        await expect(getGitHubIdToken(REQUEST_URL, REQUEST_TOKEN, AUDIENCE)).resolves.toBe(ID_TOKEN)
        expect(fetch).toHaveBeenCalledTimes(2)
        expect(fetch.mock.calls[0][1]?.signal).toBe(fetch.mock.calls[1][1]?.signal)
    })

    test.each(['', '{', 'null', '{}', '{"value":42}', '{"value":" "}'])('Rejects an invalid token reply (%j)', async body => {
        fetch.mockResolvedValue(reply([body]))

        await expect(getGitHubIdToken(REQUEST_URL, REQUEST_TOKEN, AUDIENCE)).rejects.toThrow(TOKEN_REQUEST_FAILED)
    })

    test.each(['http://runner.example.invalid/oidc', 'https://fixture-user:fixture-password@runner.example.invalid/oidc', 'not a URL'])(
        'Rejects an invalid request URL before sending the request (%s)',
        async url => {
            await expect(getGitHubIdToken(url, REQUEST_TOKEN, AUDIENCE)).rejects.toThrow(TOKEN_REQUEST_FAILED)
            expect(fetch).not.toHaveBeenCalled()
        }
    )

    test('Does not return a token from an unsuccessful HTTP reply', async () => {
        fetch.mockResolvedValue(reply([BODY], 403))

        await expect(getGitHubIdToken(REQUEST_URL, REQUEST_TOKEN, AUDIENCE)).rejects.toThrow(TOKEN_REQUEST_FAILED)
        expect(fetch).toHaveBeenCalledTimes(1)
    })

    test('Does not include private request details in the error', async () => {
        fetch.mockRejectedValue(new Error(`${REQUEST_URL} ${REQUEST_TOKEN} ${BODY}`))

        const request = getGitHubIdToken(REQUEST_URL, REQUEST_TOKEN, AUDIENCE)
        await expect(request).rejects.toEqual(new Error(TOKEN_REQUEST_FAILED))
        await expect(request).rejects.not.toHaveProperty('cause')
    })
})
