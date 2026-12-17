import {afterEach, describe, expect, jest, test} from '@jest/globals'
import * as core from '@actions/core'
import {createECDH, createHash} from 'node:crypto'
import {platform} from '@keeper-security/secrets-manager-core'
import {KsmAction, KsmOperations} from '../src/main'

const HOST = 'keeper.invalid'
const API = `https://${HOST}/api/rest/sm/v1`
const APP_KEY = Buffer.alloc(32, 1)
const FOLDER_KEY = Buffer.alloc(32, 2)
const FOLDER_UID = Buffer.alloc(16, 3).toString('base64url')
const RECORD_UID = Buffer.alloc(16, 4).toString('base64url')
const RECORD_TITLE = 'Fixture record'
const TOKEN_ERROR = {error: 'access_denied', message: 'Token is invalid.'}

type Reply = {operation: 'get_secret' | 'create_secret' | 'update_secret'; statusCode: number; body: object}

const fixtureToken = (index: number): string => `fixture.token.number-${index}`

async function runWithSdk(notation: string, replies: Reply[], create = false) {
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
    const post = jest.spyOn(platform, 'post').mockImplementation(async (url, _request, headers) => {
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

        const body = Buffer.from(JSON.stringify(reply.body))
        const data = reply.statusCode === 200 ? await platform.encryptWithKey(body, transmissionKey) : body
        return {statusCode: reply.statusCode, headers: {}, data}
    })

    let tokenIndex = 0
    const inputs: Record<string, string> = {'keeper-secret-config': config, 'folder-uid': FOLDER_UID}
    const logger = {
        ...core,
        getInput: (name: string) => inputs[name] ?? '',
        getMultilineInput: () => [notation],
        getBooleanInput: (name: string) => name === 'fail-on-store-error' || (name === 'create-if-missing' && create),
        getIDToken: jest.fn<typeof core.getIDToken>().mockImplementation(async () => fixtureToken(++tokenIndex)),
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
    expect(post).toHaveBeenCalledTimes(replies.length)
    expect(receivedTokens).toEqual(expectedTokens)
    expect(logger.getIDToken.mock.calls).toEqual(replies.map(() => [`https://${HOST}`]))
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
            {operation: 'get_secret', statusCode: 200, body: {folders: [{folderUid: FOLDER_UID, folderKey, records: []}]}},
            {operation: 'create_secret', statusCode, body}
        ],
        true
    )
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

    test('Reports a permission error when the folder is read-only', async () => {
        const logger = await runCreate(403, {error: 'access_denied', message: `Folder ${FOLDER_UID} is not editable`})
        const messages = logger.error.mock.calls.map(([message]) => String(message)).join('\n')

        expect(logger.setFailed).toHaveBeenCalledWith('1 store operation(s) failed')
        expect(messages).toContain('Permission denied')
        expect(messages).toContain('is not editable')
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

    test('Does not retry an update with an unknown outcome', async () => {
        const recordKey = Buffer.alloc(32, 6)
        const data = {title: RECORD_TITLE, type: 'login', fields: [{type: 'login', value: ['fixture-login']}]}
        const record = {
            recordUid: RECORD_UID,
            revision: 1,
            recordKey: Buffer.from(await platform.encryptWithKey(recordKey, APP_KEY)).toString('base64'),
            data: Buffer.from(await platform.encryptWithKey(Buffer.from(JSON.stringify(data)), recordKey)).toString('base64')
        }
        const logger = await runWithSdk(`${RECORD_UID}/field/login < new-fixture-login`, [
            {operation: 'get_secret', statusCode: 200, body: {records: [record]}},
            {operation: 'update_secret', statusCode: 500, body: {error: 'unknown', message: 'The server could not determine whether the record is out of sync'}}
        ])
        const messages = logger.error.mock.calls.map(([message]) => String(message)).join('\n')

        expect(logger.setFailed).toHaveBeenCalledWith('1 store operation(s) failed (1 with unknown outcome)')
        expect(messages).toContain(`Outcome unknown for update of record ${RECORD_UID}.`)
        expect(logger.warning).not.toHaveBeenCalledWith(expect.stringContaining('retry'))
    })
})
