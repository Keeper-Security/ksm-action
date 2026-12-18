import {afterEach, describe, expect, jest, test} from '@jest/globals'
import * as core from '@actions/core'
import {createECDH, createHash} from 'node:crypto'
import * as fs from 'node:fs'
import * as os from 'node:os'
import * as path from 'node:path'
import {inMemoryStorage, platform} from '@keeper-security/secrets-manager-core'
import {KsmAction, KsmOperations} from '../src/main'

const HOST = 'keeper.invalid'
const UPLOAD_URL = `https://${HOST}/upload`
const DOWNLOAD_URL = `https://${HOST}/download`
const APP_KEY = Buffer.alloc(32, 1)
const FOLDER_KEY = Buffer.alloc(32, 2)
const RECORD_KEY = Buffer.alloc(32, 3)
const FOLDER_UID = fixtureUid(1)
const RECORD_UID = fixtureUid(2)
const REVISION = 1
const RECORD_DATA = {
    title: 'NSF fixture record',
    type: 'login',
    fields: [
        {type: 'login', value: ['fixture-login']},
        {type: 'password', value: ['fixture-password']}
    ],
    custom: [{type: 'text', label: 'Fixture label', value: ['fixture-text']}]
}
const NEW_TITLE = 'New NSF fixture record'
const NEW_LOGIN = 'new-fixture-login'
const NOT_EDITABLE = `Folder ${FOLDER_UID} is not editable`

type ApiBody = Record<string, unknown>
type ApiReply = {statusCode?: number; body?: object}

function fixtureUid(byte: number): string {
    return Buffer.alloc(16, byte).toString('base64url')
}

function stringField(body: ApiBody, field: string): string {
    const value = body[field]
    if (typeof value !== 'string' || !value) throw new Error(`Missing string field in fixture request: ${field}`)
    return value
}

async function encrypt(data: Uint8Array, key: Uint8Array): Promise<string> {
    return Buffer.from(await platform.encryptWithKey(data, key)).toString('base64')
}

async function encryptJson(data: object, key: Uint8Array): Promise<string> {
    return encrypt(Buffer.from(JSON.stringify(data)), key)
}

async function decryptJson(data: string, key: Uint8Array): Promise<unknown> {
    const decrypted = await platform.decryptWithKey(Buffer.from(data, 'base64'), key)
    return JSON.parse(Buffer.from(decrypted).toString('utf8'))
}

async function mockKeeperApi(replyTo: (operation: string, body: ApiBody) => ApiReply) {
    const apiBase = `https://${HOST}/api/rest/sm/v1/`
    const serverKey = createECDH('prime256v1')
    const serverPublicKey = serverKey.generateKeys()
    const configValues = {
        hostname: HOST,
        clientId: Buffer.alloc(64, 1).toString('base64'),
        appKey: APP_KEY.toString('base64'),
        appOwnerPublicKey: createECDH('prime256v1').generateKeys().toString('base64'),
        serverPublicKey: serverPublicKey.toString('base64'),
        serverPublicKeyId: '99'
    }
    await platform.generatePrivateKey('privateKey', inMemoryStorage(configValues))
    const config = Buffer.from(JSON.stringify(configValues)).toString('base64')
    const requests: {operation: string; body: ApiBody}[] = []

    jest.spyOn(platform, 'post').mockImplementation(async (url, encryptedBody, headers) => {
        if (!url.startsWith(apiBase)) throw new Error(`Unexpected Keeper API URL: ${url}`)
        if (!headers?.TransmissionKey || headers.PublicKeyId !== configValues.serverPublicKeyId) {
            throw new Error('Missing transmission key or incorrect public key ID')
        }

        // The wrapped key starts with the ephemeral P-256 public key.
        const wrappedKey = Buffer.from(headers.TransmissionKey, 'base64')
        const sharedSecret = serverKey.computeSecret(wrappedKey.subarray(0, serverPublicKey.length))
        const wrappingKey = createHash('sha256').update(sharedSecret).digest()
        const transmissionKey = await platform.decryptWithKey(wrappedKey.subarray(serverPublicKey.length), wrappingKey)
        const request = await platform.decryptWithKey(encryptedBody, transmissionKey)
        const body = JSON.parse(Buffer.from(request).toString('utf8')) as ApiBody
        const operation = url.slice(apiBase.length)
        requests.push({operation, body})

        const reply = replyTo(operation, body)
        const statusCode = reply.statusCode ?? 200
        let data: Uint8Array = reply.body === undefined ? new Uint8Array() : Buffer.from(JSON.stringify(reply.body))
        if (statusCode === 200 && data.length > 0) data = await platform.encryptWithKey(data, transmissionKey)
        return {statusCode, headers: {}, data}
    })

    return {config, requests}
}

function matchesFilter(filter: unknown, uid: string): boolean {
    return filter === undefined || (Array.isArray(filter) && filter.includes(uid))
}

async function createNsfFixture(readOnly = false) {
    const files: {fileUid: string; fileKey: string; data: string; url: string}[] = []
    const record = {
        recordUid: RECORD_UID,
        revision: REVISION,
        recordKey: await encrypt(RECORD_KEY, FOLDER_KEY),
        data: await encryptJson(RECORD_DATA, RECORD_KEY),
        files
    }
    const folder = {
        folderUid: FOLDER_UID,
        folderKey: await encrypt(FOLDER_KEY, APP_KEY),
        // get_secret includes folder data for NSF folders only.
        data: await encryptJson({name: 'NSF fixture folder'}, FOLDER_KEY),
        records: [record]
    }
    const api = await mockKeeperApi((operation, body) => {
        switch (operation) {
            case 'get_secret':
                return {
                    body: {
                        folders: matchesFilter(body.requestedFolders, FOLDER_UID) && matchesFilter(body.requestedRecords, RECORD_UID) ? [folder] : []
                    }
                }
            case 'create_secret':
                return readOnly ? {statusCode: 403, body: {error: 'access_denied', message: NOT_EDITABLE}} : {}
            case 'update_secret':
                return {}
            case 'add_file':
                record.data = stringField(body, 'ownerRecordData')
                files.push({
                    fileUid: stringField(body, 'fileRecordUid'),
                    fileKey: stringField(body, 'linkKey'),
                    data: stringField(body, 'fileRecordData'),
                    url: DOWNLOAD_URL
                })
                return {body: {url: UPLOAD_URL, parameters: '{}', successStatusCode: 204}}
            default:
                throw new Error(`Unexpected Keeper API operation: ${operation}`)
        }
    })

    let encryptedFile: Uint8Array | undefined
    const fileUpload = jest.spyOn(platform, 'fileUpload').mockImplementation(async (url, _parameters, data) => {
        if (url !== UPLOAD_URL || files.length !== 1 || data instanceof Blob) throw new Error(`Unexpected file upload: ${url}`)
        encryptedFile = data
        return {statusCode: 204}
    })
    const get = jest.spyOn(platform, 'get').mockImplementation(async url => {
        if (url !== DOWNLOAD_URL || encryptedFile === undefined) throw new Error(`Unexpected file download: ${url}`)
        return {statusCode: 200, headers: {}, data: encryptedFile}
    })

    return {...api, fileUpload, get}
}

type NsfFixture = Awaited<ReturnType<typeof createNsfFixture>>

function requestSequence(api: NsfFixture) {
    return api.requests.map(({operation, body}) =>
        operation === 'get_secret' ? {operation, requestedRecords: body.requestedRecords, requestedFolders: body.requestedFolders} : {operation}
    )
}

async function runAction(api: NsfFixture, lines: string[], folderUid?: string) {
    const inputs: Record<string, string> = {
        'keeper-secret-config': api.config,
        'folder-uid': folderUid ?? '',
        'new-record-type': 'login'
    }
    const logger = {
        ...core,
        getInput: (name: string) => inputs[name] ?? '',
        getMultilineInput: () => lines,
        getBooleanInput: (name: string) => name === 'fail-on-store-error' || (name === 'create-if-missing' && folderUid !== undefined),
        debug: jest.fn(),
        info: jest.fn(),
        warning: jest.fn(),
        error: jest.fn(),
        exportVariable: jest.fn(),
        setSecret: jest.fn(),
        setOutput: jest.fn(),
        setFailed: jest.fn()
    }
    await new KsmAction(new KsmOperations(), logger).run()
    return logger
}

describe('Nested Shared Folders with the Keeper SDK', () => {
    afterEach(() => {
        jest.restoreAllMocks()
        platform.cleanKeyCache()
    })

    test.each([
        {reference: 'UID', record: RECORD_UID, requestedRecords: [RECORD_UID]},
        {reference: 'title', record: RECORD_DATA.title, requestedRecords: undefined}
    ])('Reads an NSF record by $reference', async ({record, requestedRecords}) => {
        const api = await createNsfFixture()
        const logger = await runAction(api, [`${record}/field/login > LOGIN`])

        expect(logger.setFailed).not.toHaveBeenCalled()
        expect(logger.setOutput).toHaveBeenCalledWith('LOGIN', 'fixture-login')
        expect(requestSequence(api)).toEqual([{operation: 'get_secret', requestedRecords}])
    })

    test('Updates a standard field and a custom field in an NSF record', async () => {
        const api = await createNsfFixture()
        const logger = await runAction(api, [`${RECORD_UID}/field/login < changed-fixture-login`, `${RECORD_UID}/custom_field/text < changed-fixture-text`])

        expect(logger.setFailed).not.toHaveBeenCalled()
        expect(requestSequence(api)).toEqual([{operation: 'get_secret', requestedRecords: [RECORD_UID]}, {operation: 'update_secret'}])
        const payload = api.requests[1].body
        expect(payload).toMatchObject({recordUid: RECORD_UID, revision: REVISION})
        await expect(decryptJson(stringField(payload, 'data'), RECORD_KEY)).resolves.toEqual({
            ...RECORD_DATA,
            fields: [{type: 'login', value: ['changed-fixture-login']}, RECORD_DATA.fields[1]],
            custom: [{type: 'text', label: 'Fixture label', value: ['changed-fixture-text']}]
        })
    })

    test('Creates a missing record in the selected NSF folder', async () => {
        const api = await createNsfFixture()
        const logger = await runAction(api, [`${NEW_TITLE}/field/login < ${NEW_LOGIN}`], FOLDER_UID)

        expect(logger.setFailed).not.toHaveBeenCalled()
        expect(requestSequence(api)).toEqual([
            {operation: 'get_secret', requestedRecords: [NEW_TITLE]},
            {operation: 'get_secret', requestedFolders: [FOLDER_UID]},
            {operation: 'create_secret'}
        ])
        const payload = api.requests[2].body
        expect(payload).toMatchObject({folderUid: FOLDER_UID, recordUid: expect.stringMatching(/^[A-Za-z0-9_-]{22}$/)})
        expect(payload).not.toHaveProperty('subFolderUid')
        expect(payload).not.toHaveProperty('folderKey')
        const newRecordKey = await platform.decryptWithKey(Buffer.from(stringField(payload, 'recordKey'), 'base64'), FOLDER_KEY)
        const encryptedData = stringField(payload, 'data')
        // Keeper requires at least 412 encrypted bytes for a new NSF record.
        expect(Buffer.from(encryptedData, 'base64').length).toBeGreaterThanOrEqual(412)
        await expect(decryptJson(encryptedData, newRecordKey)).resolves.toEqual({
            title: NEW_TITLE,
            type: 'login',
            fields: [{type: 'login', value: [NEW_LOGIN]}]
        })
    })

    test('Uploads and downloads a binary file on an NSF record', async () => {
        const api = await createNsfFixture()
        const workspace = fs.mkdtempSync(path.join(os.tmpdir(), 'ksm-nsf-'))
        const previousWorkspace = process.env.GITHUB_WORKSPACE
        process.env.GITHUB_WORKSPACE = workspace
        try {
            const name = 'fixture.bin'
            const source = path.join(workspace, name)
            const destination = path.join(workspace, 'download.bin')
            const bytes = Buffer.from([0, 255, 1, 128, 10, 13, 42])
            fs.writeFileSync(source, bytes)

            const upload = await runAction(api, [`${RECORD_UID}/file/${name} < file:${source}`])
            expect(upload.setFailed).not.toHaveBeenCalled()
            expect(api.fileUpload).toHaveBeenCalledTimes(1)
            expect(requestSequence(api)).toEqual([{operation: 'get_secret', requestedRecords: [RECORD_UID]}, {operation: 'add_file'}])
            const payload = api.requests[1].body
            const fileUid = stringField(payload, 'fileRecordUid')
            expect(payload).toMatchObject({ownerRecordUid: RECORD_UID, ownerRecordRevision: REVISION})
            await expect(decryptJson(stringField(payload, 'ownerRecordData'), RECORD_KEY)).resolves.toMatchObject({
                fields: [...RECORD_DATA.fields, {type: 'fileRef', value: [fileUid]}]
            })

            const download = await runAction(api, [`${RECORD_UID}/file/${name} > file:${destination}`])
            expect(download.setFailed).not.toHaveBeenCalled()
            expect(api.get).toHaveBeenCalledTimes(1)
            expect(requestSequence(api)).toEqual([
                {operation: 'get_secret', requestedRecords: [RECORD_UID]},
                {operation: 'add_file'},
                {operation: 'get_secret', requestedRecords: [RECORD_UID]}
            ])
            expect(fs.readFileSync(destination)).toEqual(bytes)
        } finally {
            if (previousWorkspace === undefined) delete process.env.GITHUB_WORKSPACE
            else process.env.GITHUB_WORKSPACE = previousWorkspace
            fs.rmSync(workspace, {recursive: true, force: true})
        }
    })

    test('Reports a permission error when the target NSF folder is read-only', async () => {
        const api = await createNsfFixture(true)
        const logger = await runAction(api, [`${NEW_TITLE}/field/login < ${NEW_LOGIN}`], FOLDER_UID)

        expect(requestSequence(api)).toEqual([
            {operation: 'get_secret', requestedRecords: [NEW_TITLE]},
            {operation: 'get_secret', requestedFolders: [FOLDER_UID]},
            {operation: 'create_secret'}
        ])
        expect(api.requests[2].body).toMatchObject({folderUid: FOLDER_UID})
        expect(logger.error).toHaveBeenCalledWith(
            expect.stringContaining(`Operation 1: Permission denied - Permission denied when trying to create ${NEW_TITLE}/field/login. ${NOT_EDITABLE}`)
        )
        expect(logger.setFailed).toHaveBeenCalledWith('1 store operation(s) failed')
    })

    // The folder lookup omits the target in each of these cases.
    test.each([
        {target: 'an empty NSF folder', folderUid: fixtureUid(3)},
        {target: 'an unshared NSF folder', folderUid: fixtureUid(4)},
        {target: 'a classic subfolder', folderUid: fixtureUid(5)}
    ])('Does not send a create request for $target', async ({folderUid}) => {
        const api = await createNsfFixture()
        const logger = await runAction(api, [`${NEW_TITLE}/field/login < ${NEW_LOGIN}`], folderUid)

        expect(requestSequence(api)).toEqual([
            {operation: 'get_secret', requestedRecords: [NEW_TITLE]},
            {operation: 'get_secret', requestedFolders: [folderUid]}
        ])
        expect(logger.setFailed).toHaveBeenCalledWith('1 store operation(s) failed')
    })
})
