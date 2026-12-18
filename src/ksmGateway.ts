import {AsyncLocalStorage} from 'node:async_hooks'
import {platform, type Platform, type SecretManagerOptions} from '@keeper-security/secrets-manager-core'

type GatewayStatus = 502 | 504

export class KsmGatewayError extends Error {
    constructor(
        readonly statusCode: GatewayStatus,
        readonly isWriteRequest: boolean
    ) {
        super(`Keeper replied with HTTP ${statusCode}.`)
        this.name = 'KsmGatewayError'
    }
}

type Transport = {original: Platform['post']; wrapped: Platform['post']; users: number}

const gatewayScope = new AsyncLocalStorage<boolean>()
const transports = new WeakMap<Platform, Transport>()

// Let the SDK handle server key changes. It checks the first 65536 bytes for a key change.
const isKeyChange = (data: Uint8Array | undefined): boolean => {
    if (!data?.length) return false
    try {
        const body = JSON.parse(Buffer.from(data.subarray(0, 65536)).toString('utf8')) as {result_code?: unknown; error?: unknown} | null
        return (body?.result_code ?? body?.error) === 'key'
    } catch {
        return false
    }
}

const wrapTransport = (sdk: Platform): Transport => {
    const active = transports.get(sdk)
    if (active) return active

    // eslint-disable-next-line @typescript-eslint/unbound-method
    const original = sdk.post
    const wrapped: Platform['post'] = async (url, request, headers, allowUnverifiedCertificate, timeoutMs) => {
        const response = await original.call(sdk, url, request, headers, allowUnverifiedCertificate, timeoutMs)
        if (gatewayScope.getStore() && headers?.Authorization?.startsWith('EncryptedBearer ')) {
            const route = /\/api\/rest\/sm\/v1\/(get_secret|get_folders|create_secret|update_secret|add_file)$/.exec(url)?.[1]
            const status = response.statusCode
            if (route && (status === 502 || status === 504) && !isKeyChange(response.data)) {
                // The SDK can report only the response body and omit the status.
                throw new KsmGatewayError(status, !route.startsWith('get_'))
            }
        }
        return response
    }
    const transport = {original, wrapped, users: 0}
    sdk.post = wrapped
    transports.set(sdk, transport)
    return transport
}

export const preserveKsmGatewayStatus = async <T>(options: SecretManagerOptions, operation: () => Promise<T>): Promise<T> => {
    if (!options.oidcToken || options.queryFunction) return operation()

    // Do not set queryFunction. It changes how the SDK looks up the target folder on create.
    const sdk = platform
    const transport = wrapTransport(sdk)
    transport.users++
    try {
        return await gatewayScope.run(true, operation)
    } finally {
        if (--transport.users === 0) {
            if (sdk.post === transport.wrapped) sdk.post = transport.original
            transports.delete(sdk)
        }
    }
}
