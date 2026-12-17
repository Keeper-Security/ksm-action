import {afterEach, beforeEach, describe, expect, jest, test} from '@jest/globals'
import * as core from '@actions/core'
import type {KeeperRecord, KeeperSecrets} from '@keeper-security/secrets-manager-core'
import {IKsmOperations, KsmAction} from '../src/main'

const RECORD_UID = 'AAAAAAAAAAAAAAAAAAAAAA'
const ID_TOKEN = 'synthetic.id.token'

function oidcConfig(hostname: string): string {
    return Buffer.from(
        JSON.stringify({
            hostname,
            clientId: 'c3ludGhldGljLWNsaWVudA==',
            appKey: 'c3ludGhldGljLWFwcA==',
            authType: 'oauth'
        })
    ).toString('base64')
}

function createRecord(): KeeperRecord {
    return {
        recordUid: RECORD_UID,
        revision: 1,
        data: {title: 'Synthetic record', type: 'login', fields: [{type: 'login', value: ['synthetic-login']}], custom: []}
    }
}

function createOperations(): jest.Mocked<IKsmOperations> {
    const secrets: KeeperSecrets = {appData: {title: 'Synthetic application', type: 'secrets-manager'}, records: [createRecord()]}
    return {
        getSecrets: jest.fn<IKsmOperations['getSecrets']>().mockResolvedValue(secrets),
        updateSecret: jest.fn<IKsmOperations['updateSecret']>().mockResolvedValue(undefined),
        createSecret: jest.fn<IKsmOperations['createSecret']>().mockResolvedValue(RECORD_UID),
        uploadFile: jest.fn<IKsmOperations['uploadFile']>().mockResolvedValue('FILE_UID'),
        downloadFile: jest.fn<IKsmOperations['downloadFile']>().mockResolvedValue(new Uint8Array()),
        getValue: jest.fn<IKsmOperations['getValue']>().mockReturnValue('synthetic-login')
    }
}

function createLogger(config = oidcConfig('keepersecurity.com')) {
    return {
        debug: jest.fn(),
        info: jest.fn(),
        warning: jest.fn(),
        error: jest.fn(),
        setSecret: jest.fn(),
        setOutput: jest.fn(),
        exportVariable: jest.fn(),
        setFailed: jest.fn(),
        getIDToken: jest.fn<(audience?: string) => Promise<string>>().mockResolvedValue(ID_TOKEN),
        getInput: jest.fn((name: string) => (name === 'keeper-secret-config' ? config : '')),
        getMultilineInput: jest.fn(() => [`${RECORD_UID}/field/login > LOGIN`]),
        getBooleanInput: jest.fn((_name: string) => false)
    }
}

function setRunnerOidcSettings(url: string, token: string): void {
    jest.replaceProperty(process, 'env', {
        ...process.env,
        ACTIONS_ID_TOKEN_REQUEST_URL: url,
        ACTIONS_ID_TOKEN_REQUEST_TOKEN: token
    })
}

async function runAndGetOptions(logger: ReturnType<typeof createLogger>) {
    const operations = createOperations()
    await new KsmAction(operations, logger as unknown as typeof core).run()
    expect(logger.setFailed).not.toHaveBeenCalled()
    return operations.getSecrets.mock.calls[0][0]
}

describe('OIDC authentication', () => {
    let logger: ReturnType<typeof createLogger>

    beforeEach(() => {
        logger = createLogger()
    })

    afterEach(() => {
        jest.restoreAllMocks()
    })

    test('a config with authType oauth gets an oidcToken callback and the SDK has not asked for a token yet', async () => {
        const options = await runAndGetOptions(logger)
        expect(typeof options.oidcToken).toBe('function')
        expect(logger.getIDToken).not.toHaveBeenCalled()
    })

    test('each call of the callback requests a fresh GitHub ID token for https://<host> and masks it', async () => {
        const options = await runAndGetOptions(logger)
        const oidcToken = options.oidcToken as () => Promise<string>
        expect(await oidcToken()).toBe(ID_TOKEN)
        expect(await oidcToken()).toBe(ID_TOKEN)
        expect(logger.getIDToken.mock.calls).toEqual([['https://keepersecurity.com'], ['https://keepersecurity.com']])
        expect(logger.setSecret).toHaveBeenCalledWith(ID_TOKEN)
    })

    test('Uses the Keeper host in the configuration for the audience', async () => {
        logger = createLogger(oidcConfig('keepersecurity.eu'))
        const options = await runAndGetOptions(logger)
        await (options.oidcToken as () => Promise<string>)()
        expect(logger.getIDToken).toHaveBeenCalledWith('https://keepersecurity.eu')
    })

    test.each([
        {setting: 'ACTIONS_ID_TOKEN_REQUEST_URL', url: '', token: 'synthetic-runner-token'},
        {setting: 'ACTIONS_ID_TOKEN_REQUEST_TOKEN', url: 'https://runner.invalid/oidc', token: ''}
    ])('Names id-token: write when $setting is missing', async ({setting, url, token}) => {
        setRunnerOidcSettings(url, token)
        logger.getIDToken.mockRejectedValue(new Error(`Unable to get ${setting} env variable`))
        const options = await runAndGetOptions(logger)
        await expect((options.oidcToken as () => Promise<string>)()).rejects.toThrow('id-token: write')
    })

    test('Names the GitHub OIDC service when the runner has the OIDC settings', async () => {
        setRunnerOidcSettings('https://runner.invalid/oidc', 'synthetic-runner-token')
        logger.getIDToken.mockRejectedValue(new Error('HTTP 502: synthetic request detail'))
        const options = await runAndGetOptions(logger)

        const tokenRequest = (options.oidcToken as () => Promise<string>)()

        await expect(tokenRequest).rejects.toThrow('GitHub OIDC service')
        await expect(tokenRequest).rejects.not.toThrow('id-token: write')
        await expect(tokenRequest).rejects.not.toThrow('synthetic request detail')
    })

    test.each([true, false])('Uses fail-on-store-error: %s when a token request fails', async failOnStoreError => {
        setRunnerOidcSettings('', '')
        logger.getIDToken.mockRejectedValue(new Error('Unable to get ACTIONS_ID_TOKEN_REQUEST_URL env variable'))
        logger.getMultilineInput.mockReturnValue([`${RECORD_UID}/field/login < new-value`])
        logger.getBooleanInput.mockImplementation(name => name === 'fail-on-store-error' && failOnStoreError)
        const operations = createOperations()
        operations.getSecrets.mockImplementation(async options => {
            await (options.oidcToken as () => Promise<string>)()
            throw new Error('Expected the token request to fail')
        })

        await new KsmAction(operations, logger as unknown as typeof core).run()

        expect(operations.updateSecret).not.toHaveBeenCalled()
        expect(logger.setFailed).toHaveBeenCalledTimes(failOnStoreError ? 1 : 0)
        expect(logger.error).toHaveBeenCalledWith(expect.stringContaining('id-token: write'))
    })

    test('Refreshes the record before a retry when Keeper returns sync_required without a message', async () => {
        logger.getMultilineInput.mockReturnValue([`${RECORD_UID}/field/login < new-value`])
        const operations = createOperations()
        operations.updateSecret.mockRejectedValueOnce(
            new Error('The server rejected the OIDC request (HTTP 409, sync_required). The SDK sent the token from the oidcToken function.')
        )

        jest.useFakeTimers()
        try {
            const run = new KsmAction(operations, logger as unknown as typeof core).run()
            await jest.runAllTimersAsync()
            await run
        } finally {
            jest.useRealTimers()
        }

        expect(operations.getSecrets).toHaveBeenCalledTimes(2)
        expect(operations.updateSecret).toHaveBeenCalledTimes(2)
        expect(logger.error).not.toHaveBeenCalled()
    })

    test('a token that Keeper rejects is not reported as a folder permission problem', async () => {
        const operations = createOperations()
        operations.getSecrets.mockRejectedValue(
            new Error('The server rejected the OIDC request (HTTP 403, access_denied): Token is invalid. The SDK sent the token from the oidcToken option.')
        )
        logger.getMultilineInput.mockReturnValue([`${RECORD_UID}/field/login < new-value`])
        logger.getBooleanInput.mockImplementation((name: string) => name === 'fail-on-store-error')

        await new KsmAction(operations, logger as unknown as typeof core).run()

        expect(logger.setFailed).toHaveBeenCalled()
        const logged = logger.error.mock.calls.map(call => String(call[0])).join('\n')
        expect(logged).toContain('Token is invalid')
        expect(logged).toContain('subject')
        expect(logged).not.toContain('Permission denied')
        expect(logged).not.toContain('edit permissions')
    })

    test('a retrieve that Keeper rejects tells the user to check the issuer, subject and audience', async () => {
        const operations = createOperations()
        operations.getSecrets.mockRejectedValue(
            new Error('The server rejected the OIDC request (HTTP 403, access_denied): Token is invalid. The SDK sent the token from the oidcToken option.')
        )

        await new KsmAction(operations, logger as unknown as typeof core).run()

        expect(logger.setFailed).toHaveBeenCalledTimes(1)
        expect(String(logger.setFailed.mock.calls[0][0])).toContain('issuer, subject and audience')
        const logged = logger.error.mock.calls.map(call => String(call[0])).join('\n')
        expect(logged).toContain('Keeper rejected the OIDC token')
    })
})
