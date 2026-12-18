import {afterEach, describe, expect, jest, test} from '@jest/globals'
import * as core from '@actions/core'
import {createECDH, createHash} from 'node:crypto'
import {mkdtempSync, rmSync, writeFileSync} from 'node:fs'
import {tmpdir} from 'node:os'
import {join} from 'node:path'
import {loadJsonConfig, platform} from '@keeper-security/secrets-manager-core'
import {preserveKsmGatewayStatus} from '../src/ksmGateway'
import {KsmAction, KsmOperations} from '../src/main'
import * as oidcToken from '../src/oidc-token'

const HOST = 'keeper.invalid'
const API = `https://${HOST}/api/rest/sm/v1`
const APP_KEY = Buffer.alloc(32, 1)
const FOLDER_KEY = Buffer.alloc(32, 2)
const FOLDER_UID = Buffer.alloc(16, 3).toString('base64url')
const RECORD_UID = Buffer.alloc(16, 4).toString('base64url')
const RECORD_TITLE = 'Fixture record'
const TOKEN_ERROR = {error: 'access_denied', message: 'Token is invalid.'}
const TOKEN_REQUEST_URL = 'https://runner.invalid/oidc'
const TOKEN_REQUEST_TOKEN = 'fixture-runner-token'

type Reply = {operation: 'get_secret' | 'create_secret' | 'update_secret' | 'add_file'; statusCode: number; body: object; requestedFolders?: string[]}
type RunOptions = {create?: boolean; workspace?: string}

const fixtureToken = (index: number): string => `fixture.token.number-${index}`

async function runWithSdk(notation: string, replies: Reply[], {create = false, workspace}: RunOptions = {}) {
    const server = createECDH('prime256v1')
    const serverPublicKey = server.generateKeys()
    const config = JSON.stringify({
        hostname: HOST,
        authType: 'oauth',
        clientId: Buffer.alloc(64, 5).toString('base64'),
        appKey: APP_KEY.toString('base64'),
        appOwnerPublicKey: createECDH('prime256v1').generateKeys().toString('base64'),
        serverPublicKey: serverPublicKey.toString('base64'),
        serverPublicKeyId: '99'
    })
    const receivedTokens: string[] = []
    const post = jest.spyOn(platform, 'post').mockImplementation(async (url, request, headers) => {
        const reply = replies[receivedTokens.length]
        expect(url).toBe(`${API}/${reply.operation}`)
        expect(headers?.PublicKeyId).toBe('99')
        const authorization = headers?.Authorization ?? ''
        expect(authorization).toMatch(/^EncryptedBearer /)

        // The wrapped key starts with the ephemeral P-256 public key.
        const wrappedKey = Buffer.from(headers?.TransmissionKey ?? '', 'base64')
        const sharedSecret = server.computeSecret(wrappedKey.subarray(0, serverPublicKey.length))
        const wrappingKey = createHash('sha256').update(sharedSecret).digest()
        const transmissionKey = await platform.decryptWithKey(wrappedKey.subarray(serverPublicKey.length), wrappingKey)
        const encryptedToken = Buffer.from(authorization.slice('EncryptedBearer '.length), 'base64')
        const token = await platform.decryptWithKey(encryptedToken, transmissionKey)
        receivedTokens.push(Buffer.from(token).toString('utf8'))
        if (reply.operation === 'get_secret') {
            const payload = JSON.parse(Buffer.from(await platform.decryptWithKey(request, transmissionKey)).toString('utf8'))
            expect(payload.requestedFolders).toEqual(reply.requestedFolders)
        }

        const body = Buffer.from(JSON.stringify(reply.body))
        const data = reply.statusCode === 200 ? await platform.encryptWithKey(body, transmissionKey) : body
        return {statusCode: reply.statusCode, headers: {}, data}
    })

    let tokenIndex = 0
    jest.replaceProperty(process, 'env', {
        ...process.env,
        GITHUB_WORKSPACE: workspace ?? process.env.GITHUB_WORKSPACE,
        ACTIONS_ID_TOKEN_REQUEST_URL: TOKEN_REQUEST_URL,
        ACTIONS_ID_TOKEN_REQUEST_TOKEN: TOKEN_REQUEST_TOKEN
    })
    const getToken = jest.spyOn(oidcToken, 'getGitHubIdToken').mockImplementation(async () => fixtureToken(++tokenIndex))
    const inputs: Record<string, string> = {'keeper-secret-config': config, 'folder-uid': FOLDER_UID}
    const logger = {
        ...core,
        getInput: (name: string) => inputs[name] ?? '',
        getMultilineInput: () => [notation],
        getBooleanInput: (name: string) => name === 'fail-on-store-error' || (name === 'create-if-missing' && create),
        debug: jest.fn(),
        info: jest.fn(),
        warning: jest.fn(),
        error: jest.fn(),
        setFailed: jest.fn(),
        setOutput: jest.fn(),
        setSecret: jest.fn()
    }
    await new KsmAction(new KsmOperations(), logger).run()
    const expectedTokens = replies.map((_, index) => fixtureToken(index + 1))
    expect(platform.post).toBe(post)
    expect(post).toHaveBeenCalledTimes(replies.length)
    expect(receivedTokens).toEqual(expectedTokens)
    expect(getToken.mock.calls).toEqual(replies.map(() => [TOKEN_REQUEST_URL, TOKEN_REQUEST_TOKEN, `https://${HOST}`]))
    for (const token of expectedTokens) {
        expect(logger.setSecret).toHaveBeenCalledWith(token)
    }
    return logger
}

async function runCreate(statusCode: number, body: object) {
    const folderKey = Buffer.from(await platform.encryptWithKey(FOLDER_KEY, APP_KEY)).toString('base64')
    return runWithSdk(
        `${RECORD_TITLE}/field/login < fixture-login`,
        [
            {operation: 'get_secret', statusCode: 200, body: {records: []}},
            {operation: 'get_secret', statusCode: 200, body: {folders: [{folderUid: FOLDER_UID, folderKey, records: []}]}, requestedFolders: [FOLDER_UID]},
            {operation: 'create_secret', statusCode, body}
        ],
        {create: true}
    )
}

async function fixtureRecord() {
    const recordKey = Buffer.alloc(32, 6)
    const data = {title: RECORD_TITLE, type: 'login', fields: [{type: 'login', value: ['fixture-login']}]}
    return {
        recordUid: RECORD_UID,
        revision: 1,
        recordKey: Buffer.from(await platform.encryptWithKey(recordKey, APP_KEY)).toString('base64'),
        data: Buffer.from(await platform.encryptWithKey(Buffer.from(JSON.stringify(data)), recordKey)).toString('base64')
    }
}

describe('OIDC with the Keeper SDK', () => {
    afterEach(() => {
        jest.restoreAllMocks()
        platform.cleanKeyCache()
    })

    test('Reports a rejected token on a read', async () => {
        const logger = await runWithSdk(`${RECORD_UID}/field/login > LOGIN`, [{operation: 'get_secret', statusCode: 403, body: TOKEN_ERROR}])

        expect(logger.setFailed).toHaveBeenCalledWith(expect.stringContaining('issuer, subject and audience'))
        expect(logger.setOutput).not.toHaveBeenCalled()
    })

    test('Reports a rejected token on a create', async () => {
        const logger = await runCreate(403, TOKEN_ERROR)
        const messages = logger.error.mock.calls.map(([message]) => String(message)).join('\n')

        expect(logger.setFailed).toHaveBeenCalledWith('1 store operation(s) failed')
        expect(messages).toContain('issuer, subject and audience')
        expect(messages).not.toContain('Permission denied')
    })

    test('Reports a token verification error on a create', async () => {
        const logger = await runCreate(500, {result_code: 'unknown', message: 'Unable to verify token.'})
        const messages = logger.error.mock.calls.map(([message]) => String(message)).join('\n')

        expect(logger.setFailed).toHaveBeenCalledWith('1 store operation(s) failed')
        expect(messages).toContain('Keeper could not verify the OIDC token')
        expect(messages).toContain('Check that Keeper can read the signing keys from the identity provider.')
        expect(messages).not.toContain('Outcome unknown')
        expect(messages).not.toContain('A second run can create a second record.')
    })

    test.each([
        'Federated authentication is not available',
        'Federated authentication is only allowed for general clients',
        'Secrets Manager access is not allowed for this client'
    ])('Reports an OIDC client error on a create: %s', async message => {
        const logger = await runCreate(403, {error: 'access_denied', message: `${message}.`})
        const messages = logger.error.mock.calls.map(([line]) => String(line)).join('\n')

        expect(logger.setFailed).toHaveBeenCalledWith('1 store operation(s) failed')
        expect(messages).toContain('Keeper denied OIDC access for this client')
        expect(messages).toContain('Check the federated client settings with your Keeper administrator.')
        expect(messages).toContain(message)
        expect(messages).not.toContain('edit permissions')
        expect(messages).not.toContain('Outcome unknown')
    })

    test('Reports an OIDC client error on a read', async () => {
        const logger = await runWithSdk(`${RECORD_UID}/field/login > LOGIN`, [
            {operation: 'get_secret', statusCode: 403, body: {error: 'access_denied', message: 'Federated authentication is not available'}}
        ])

        expect(logger.setFailed).toHaveBeenCalledWith(expect.stringContaining('Check the federated client settings with your Keeper administrator.'))
        expect(logger.setOutput).not.toHaveBeenCalled()
    })

    test('Reports a permission error when the folder is read-only', async () => {
        const logger = await runCreate(403, {error: 'access_denied', message: `Folder ${FOLDER_UID} is not editable`})
        const messages = logger.error.mock.calls.map(([message]) => String(message)).join('\n')

        expect(logger.setFailed).toHaveBeenCalledWith('1 store operation(s) failed')
        expect(messages).toContain('Permission denied')
        expect(messages).toContain('is not editable')
        expect(messages).toContain('KSM application needs edit permissions for the shared folder.')
        expect(messages).not.toContain('issuer, subject and audience')
    })

    test.each(['error', 'result_code'])('Warns that a second run can create a second record (%s)', async codeField => {
        const logger = await runCreate(500, {[codeField]: 'unknown', message: 'unknown error'})
        const messages = logger.error.mock.calls.map(([message]) => String(message)).join('\n')

        expect(logger.setFailed).toHaveBeenCalledWith('1 store operation(s) failed (1 with unknown outcome)')
        expect(messages).toContain(`Outcome unknown for create of record "${RECORD_TITLE}" in folder ${FOLDER_UID}.`)
        expect(messages).toContain('A second run can create a second record.')
        expect(messages).not.toContain('issuer, subject and audience')
    })

    test.each([502, 504])('Reports an unknown outcome for a create after HTTP %s without a Keeper error code', async statusCode => {
        const logger = await runCreate(statusCode, {message: 'Gateway error detail'})
        const messages = logger.error.mock.calls.map(([message]) => String(message)).join('\n')

        expect(logger.setFailed).toHaveBeenCalledWith('1 store operation(s) failed (1 with unknown outcome)')
        expect(messages).toContain(`Keeper replied with HTTP ${statusCode}.`)
        expect(messages).toContain('A second run can create a second record.')
        expect(messages).not.toContain('Gateway error detail')
    })

    test('Does not report an unknown outcome when the folder lookup receives HTTP 504', async () => {
        const logger = await runWithSdk(
            `${RECORD_TITLE}/field/login < fixture-login`,
            [
                {operation: 'get_secret', statusCode: 200, body: {records: []}},
                {operation: 'get_secret', statusCode: 504, body: {error: 'unknown', message: 'Gateway Timeout'}, requestedFolders: [FOLDER_UID]}
            ],
            {create: true}
        )
        const messages = logger.error.mock.calls.map(([message]) => String(message)).join('\n')

        expect(logger.setFailed).toHaveBeenCalledWith('1 store operation(s) failed')
        expect(messages).toContain('Keeper replied with HTTP 504.')
        expect(messages).not.toContain('Outcome unknown')
    })

    test('Keeps the SDK response for a server key change', async () => {
        const logger = await runCreate(502, {result_code: 'key', key_id: 8})
        const messages = logger.error.mock.calls.map(([message]) => String(message)).join('\n')

        expect(logger.setFailed).toHaveBeenCalledWith('1 store operation(s) failed')
        expect(messages).toContain('Server rejected the custom server public key')
        expect(messages).not.toContain('Outcome unknown')
    })

    test.each([
        {statusCode: 500, body: {error: 'unknown', message: 'The server could not determine whether the record is out of sync'}},
        {statusCode: 504, body: {message: 'The server could not determine whether the record is out of sync'}}
    ])('Does not retry an update with an unknown outcome after HTTP $statusCode', async reply => {
        const record = await fixtureRecord()
        const logger = await runWithSdk(`${RECORD_UID}/field/login < new-fixture-login`, [
            {operation: 'get_secret', statusCode: 200, body: {records: [record]}},
            {operation: 'update_secret', ...reply}
        ])
        const messages = logger.error.mock.calls.map(([message]) => String(message)).join('\n')

        expect(logger.setFailed).toHaveBeenCalledWith('1 store operation(s) failed (1 with unknown outcome)')
        expect(messages).toContain(`Outcome unknown for update of record ${RECORD_UID}.`)
        expect(logger.warning).not.toHaveBeenCalledWith(expect.stringContaining('retry'))
    })

    test('Stops a file upload after the add_file request receives HTTP 502', async () => {
        const workspace = mkdtempSync(join(tmpdir(), 'ksm-oidc-upload-'))
        try {
            const source = join(workspace, 'fixture.txt')
            writeFileSync(source, 'fixture file data')
            const upload = jest.spyOn(platform, 'fileUpload').mockRejectedValue(new Error('Unexpected file upload request'))
            const logger = await runWithSdk(
                `${RECORD_UID}/file/fixture.txt < file:${source}`,
                [
                    {operation: 'get_secret', statusCode: 200, body: {records: [await fixtureRecord()]}},
                    {operation: 'add_file', statusCode: 502, body: {message: 'Gateway Error'}}
                ],
                {workspace}
            )
            const messages = logger.error.mock.calls.map(([message]) => String(message)).join('\n')

            expect(logger.setFailed).toHaveBeenCalledWith('1 store operation(s) failed (1 with unknown outcome)')
            expect(messages).toContain(`Outcome unknown for file upload to record ${RECORD_UID}.`)
            expect(upload).not.toHaveBeenCalled()
        } finally {
            rmSync(workspace, {recursive: true, force: true})
        }
    })

    test('Keeps gateway status separate for concurrent writes', async () => {
        const post = jest.spyOn(platform, 'post').mockImplementation(async url => ({
            statusCode: url.endsWith('/create_secret') ? 504 : 409,
            headers: {},
            data: Buffer.from('{}')
        }))
        const options = {storage: loadJsonConfig('{}'), oidcToken: async () => 'fixture.token'}
        const failAfterReply = async (route: string) => {
            await platform.post(`${API}/${route}`, Buffer.alloc(0), {Authorization: 'EncryptedBearer fixture'})
            throw new Error('Original SDK error')
        }

        const results = await Promise.all([
            preserveKsmGatewayStatus(options, async () => failAfterReply('create_secret')).catch((error: Error) => error.message),
            preserveKsmGatewayStatus(options, async () => failAfterReply('update_secret')).catch((error: Error) => error.message),
            failAfterReply('create_secret').catch((error: Error) => error.message)
        ])

        expect(results).toEqual(['Keeper replied with HTTP 504.', 'Original SDK error', 'Original SDK error'])
        expect(platform.post).toBe(post)
    })
})
