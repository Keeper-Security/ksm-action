import * as core from '@actions/core'
import * as fs from 'fs'
import * as path from 'path'
import {
    KeeperFile,
    KeeperRecord,
    KeeperSecrets,
    KeeperFileUpload,
    downloadFile,
    getSecrets,
    getValue,
    loadJsonConfig,
    parseNotation,
    updateSecret,
    createSecret,
    uploadFile,
    SecretManagerOptions
} from '@keeper-security/secrets-manager-core'
import {KsmGatewayError, preserveKsmGatewayStatus} from './ksmGateway'
import {canModifyFieldType, canCreateFieldType, validateFieldValue, checkRecordIntegrity, createRecordBackup, restoreRecordFromBackup, safeUpdateField} from './safeguards'
import {getGitHubIdToken} from './oidc-token'

enum DestinationType {
    output,
    environment,
    file,
    value
}

enum OperationType {
    retrieve,
    store
}

export enum KsmErrorType {
    PERMISSION_DENIED = 'PERMISSION_DENIED',
    RECORD_NOT_FOUND = 'RECORD_NOT_FOUND',
    FIELD_NOT_FOUND = 'FIELD_NOT_FOUND',
    NETWORK_ERROR = 'NETWORK_ERROR',
    INVALID_CONFIG = 'INVALID_CONFIG',
    THROTTLE_EXCEEDED = 'THROTTLE_EXCEEDED',
    OUTCOME_UNKNOWN = 'OUTCOME_UNKNOWN'
}

export class KsmActionError extends Error {
    retryable: boolean

    constructor(
        public type: KsmErrorType,
        message: string,
        public details?: unknown
    ) {
        super(message)
        this.name = 'KsmActionError'
        this.retryable = (details as {retryable?: boolean})?.retryable === true
    }
}

const RECORD_UID_PATTERN = /^[A-Za-z0-9_-]{22}$/

// Socket error codes that Node reports when the connection closes during the exchange with Keeper.
const CONNECTION_RESET_CODES = new Set(['ECONNRESET', 'EPIPE'])

// Node uses this text when the socket closes before the TLS connection opens. The request has not left the client in that case.
const TLS_NOT_ESTABLISHED = 'before secure TLS connection was established'

type KsmErrorResponse = {statusCode?: number; error?: string; message?: string}

const getErrorMessage = (error: unknown): string => {
    const message = (error as Error)?.message
    return (typeof message === 'string' && message) || String(error) || 'Unknown error'
}

const parseKsmErrorResponse = (message: string): KsmErrorResponse | undefined => {
    // The SDK uses the same OIDC prefix for different error codes. Read the status, code, and message separately.
    const oidc = /^The server rejected the OIDC request \(HTTP (\d{3}), ([^)]+)\)(?:: ([\s\S]*))?\. The SDK sent the token from [^.]+\.$/.exec(message)
    if (oidc) {
        return {statusCode: Number(oidc[1]), error: oidc[2], message: oidc[3]}
    }
    if (!message.startsWith('{')) return
    try {
        const {error, message: detail} = JSON.parse(message) as {error?: unknown; message?: unknown}
        return {error: typeof error === 'string' ? error : undefined, message: typeof detail === 'string' ? detail : undefined}
    } catch {
        // The response is not JSON. Use its text instead.
        return undefined
    }
}

type OidcAuthFailure = {type: KsmErrorType; summary: string; advice: string}

const OIDC_CLIENT_ACCESS_ERRORS = new Set([
    'Federated authentication is not available',
    'Federated authentication is only allowed for general clients',
    'Secrets Manager access is not allowed for this client'
])

const getOidcAuthFailure = (response: KsmErrorResponse | undefined): OidcAuthFailure | undefined => {
    if (response?.statusCode === 403 && response.message === 'Token is invalid') {
        return {
            type: KsmErrorType.INVALID_CONFIG,
            summary: 'Keeper rejected the OIDC token',
            advice: 'Check the issuer, subject and audience for this workflow.'
        }
    }
    if (response?.statusCode === 403 && response.error === 'access_denied' && response.message && OIDC_CLIENT_ACCESS_ERRORS.has(response.message)) {
        return {
            type: KsmErrorType.INVALID_CONFIG,
            summary: 'Keeper denied OIDC access for this client',
            advice: 'Check the federated client settings with your Keeper administrator.'
        }
    }
    if (response?.statusCode === 500 && response.message === 'Unable to verify token') {
        return {
            type: KsmErrorType.NETWORK_ERROR,
            summary: 'Keeper could not verify the OIDC token',
            advice: 'Check that Keeper can read the signing keys from the identity provider.'
        }
    }
}

const handleOidcAuthFailure = (failure: OidcAuthFailure, errorMessage: string, logger: typeof core): never => {
    logger.error(`❌ ${failure.summary}`)
    throw new KsmActionError(failure.type, `${failure.summary}. ${failure.advice} ${errorMessage}`, {originalError: errorMessage})
}

const oidcUnknownOutcomeCause = (response: KsmErrorResponse | undefined): string | undefined => {
    if (response?.statusCode === undefined || getOidcAuthFailure(response)) return
    if (response.statusCode === 502 || response.statusCode === 504) {
        return `Keeper replied with HTTP ${response.statusCode}.`
    }
    if (response.statusCode >= 500 && response.error === 'unknown') {
        return 'Keeper replied with an unknown server error.'
    }
}

// The SDK reports timeouts, gateway pages, and server error bodies as text.
// The action also keeps the HTTP status and identifies the request for OIDC gateway errors.
// A read error that identifies the request does not make the outcome of a write unknown.
// If the SDK error does not identify the request, report that Keeper may have applied the write.
// The result is a short sentence for the log, or undefined when the error matches none of these cases.
// Exported for tests.
export const unknownOutcomeCause = (error: unknown): string | undefined => {
    if (error instanceof KsmGatewayError) return error.isWriteRequest ? error.message : undefined

    const rawMessage = (error as Error)?.message
    const message = typeof rawMessage === 'string' ? rawMessage : ''
    const response = parseKsmErrorResponse(message)
    if (response?.statusCode !== undefined) {
        return oidcUnknownOutcomeCause(response)
    }

    const timeout = /Request to (\S+) timed out after (\d+)ms/.exec(message)
    if (timeout) {
        return /\/sm\/v1\/get_(secret|folders)$/.test(timeout[1]) ? undefined : `The request timed out after ${timeout[2]}ms.`
    }

    const code = (error as NodeJS.ErrnoException)?.code
    if (typeof code === 'string' && CONNECTION_RESET_CODES.has(code) && !message.includes(TLS_NOT_ESTABLISHED)) {
        return 'The connection closed before the action received a reply.'
    }

    const gateway = /<title>\s*(502|504)\b/i.exec(message) || /unknown ksm error, code (502|504)\b/.exec(message)
    if (gateway) {
        return `Keeper replied with HTTP ${gateway[1]}.`
    }

    if (response?.error === 'unknown') {
        return 'Keeper replied with an unknown server error.'
    }

    return undefined
}

type OutcomeContext = {recordUid?: string; title?: string; folderUid?: string}

// A log line must not carry control characters, C1 control characters, or the bidirectional overrides.
const isPrintable = (codePoint: number): boolean =>
    codePoint > 31 && !(codePoint >= 127 && codePoint <= 159) && !(codePoint >= 0x202a && codePoint <= 0x202e) && !(codePoint >= 0x2066 && codePoint <= 0x2069)

// Keeps text that the user supplied on one log line: unsafe characters become spaces, cut at 80 characters, in quotes.
const quoteForLog = (value: string): string => {
    const printable = Array.from(value)
        .map(character => {
            if (character === '"') return "'"
            return isPrintable(character.codePointAt(0) ?? 0) ? character : ' '
        })
        .slice(0, 80)
        .join('')
    return `"${printable}"`
}

const validUid = (value: string | undefined): string | undefined => (value && RECORD_UID_PATTERN.test(value) ? value : undefined)

const NEXT_STEP = 'before you run this job again.'

const updateOutcomeMessage = (cause: string, context: OutcomeContext): string => {
    const recordUid = validUid(context.recordUid)
    const record = recordUid ? `record ${recordUid}` : 'the record'
    return `Outcome unknown for update of ${record}. ${cause} Keeper may have applied the change. The action does not retry after this error. Wait a short time, then read the record in the vault ${NEXT_STEP}`
}

const createOutcomeMessage = (cause: string, context: OutcomeContext): string => {
    const folderUid = validUid(context.folderUid)
    const target = context.title ? `record ${quoteForLog(context.title)}` : 'a record'
    const place = folderUid ? ` in folder ${folderUid}` : ''
    return `Outcome unknown for create of ${target}${place}. ${cause} Keeper may have created the record. A second run can create a second record. Wait a short time, then search the folder for the title ${NEXT_STEP}`
}

const uploadOutcomeMessage = (cause: string, context: OutcomeContext): string => {
    const recordUid = validUid(context.recordUid)
    const record = recordUid ? `record ${recordUid}` : 'the record'
    return `Outcome unknown for file upload to ${record}. ${cause} Keeper may have added a file entry. The entry may have no content. The action stops after a failed upload. It does not apply later changes for this record. Wait a short time, then check the record in the vault ${NEXT_STEP}`
}

// The key is the operation name that handleKsmError receives. A read, such as 'retrieve', has no entry.
const OUTCOME_UNKNOWN_MESSAGES = new Map<string, (cause: string, context: OutcomeContext) => string>([
    ['update', updateOutcomeMessage],
    ['create', createOutcomeMessage],
    ['upload file to', uploadOutcomeMessage]
])

// secrets-manager-core 17.6.0 caps a server-supplied throttle wait at 176 seconds, plus up to 25% jitter.
// The action's own cap still fails fast instead of blocking for that long.
export const buildThrottleSleep = (maxWaitMs: number): ((ms: number) => Promise<void>) => {
    return async (ms: number): Promise<void> => {
        if (ms > maxWaitMs) {
            throw new KsmActionError(
                KsmErrorType.THROTTLE_EXCEEDED,
                `Keeper backend requested a ${(ms / 1000).toFixed(1)}s throttle wait, exceeding max-throttle-wait-seconds (${maxWaitMs / 1000}s)`
            )
        }
        return new Promise(resolve => setTimeout(resolve, ms))
    }
}

// Mirrors action.yml's own default so behavior is identical whether @actions/core applied the
// YAML default (real runtime) or the input simply came back empty (e.g. in tests).
const DEFAULT_MAX_THROTTLE_WAIT_SECONDS = 60

const parseMaxThrottleWaitSeconds = (rawInput: string): number => {
    if (!rawInput) return DEFAULT_MAX_THROTTLE_WAIT_SECONDS
    const seconds = Number(rawInput)
    if (!Number.isFinite(seconds) || seconds <= 0) {
        throw new KsmActionError(KsmErrorType.INVALID_CONFIG, `Invalid value for max-throttle-wait-seconds: '${rawInput}'. Must be a positive number.`)
    }
    return seconds
}

type SecretsInput = {
    uid: string
    selector: string
    notation: string
    destination: string
    destinationType: DestinationType
    operationType: OperationType
}

type StoreOperation = {input: SecretsInput; value: string}
type StoreFailure = {inputs: SecretsInput[]; error: KsmActionError}
type StoreResult = {failures: StoreFailure[]; groupError?: KsmActionError; terminalError?: KsmActionError}

type StoreField = {type: string; value: string[]}
type StoreFields = {fields: StoreField[]; custom?: StoreField[]}
type NewRecordData = StoreFields & {title: string; type: string}

// Interface for testable KSM operations
export interface IKsmOperations {
    getSecrets(options: SecretManagerOptions, filter?: string[]): Promise<KeeperSecrets>
    updateSecret(options: SecretManagerOptions, record: KeeperRecord): Promise<void>
    createSecret(options: SecretManagerOptions, folderUid: string, recordData: Record<string, unknown>): Promise<string>
    uploadFile(options: SecretManagerOptions, record: KeeperRecord, file: KeeperFileUpload): Promise<string>
    downloadFile(file: KeeperFile): Promise<Uint8Array>
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    getValue(secrets: KeeperSecrets, notation: string): any
}

// The SDK applies a fixed 30 second limit to each request, including the whole request or response body.
// File downloads and uploads get a longer limit. Keeper API calls keep the SDK default.
const FILE_TRANSFER_TIMEOUT_MS = 300000

// Production implementation
export class KsmOperations implements IKsmOperations {
    async getSecrets(options: SecretManagerOptions, filter?: string[]): Promise<KeeperSecrets> {
        return getSecrets(options, filter)
    }

    async updateSecret(options: SecretManagerOptions, record: KeeperRecord): Promise<void> {
        return preserveKsmGatewayStatus(options, async () => updateSecret(options, record))
    }

    async createSecret(options: SecretManagerOptions, folderUid: string, recordData: Record<string, unknown>): Promise<string> {
        return preserveKsmGatewayStatus(options, async () => createSecret(options, folderUid, recordData))
    }

    async uploadFile(options: SecretManagerOptions, record: KeeperRecord, file: KeeperFileUpload): Promise<string> {
        return preserveKsmGatewayStatus(options, async () => uploadFile(options, record, file, FILE_TRANSFER_TIMEOUT_MS))
    }

    async downloadFile(file: KeeperFile): Promise<Uint8Array> {
        return downloadFile(file, FILE_TRANSFER_TIMEOUT_MS)
    }

    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    getValue(secrets: KeeperSecrets, notation: string): any {
        return getValue(secrets, notation)
    }
}

const stripQuotes = (value: string): string => {
    if ((value.startsWith('"') && value.endsWith('"')) || (value.startsWith("'") && value.endsWith("'"))) {
        return value.slice(1, -1)
    }
    return value
}

export function serializeValue(value: unknown): string {
    if (value == null) return ''
    if (typeof value === 'string') return value
    return JSON.stringify(value)
}

const parseInput = (text: string): [string, string, OperationType] => {
    const prefix = 'keeper://'
    let recordEnd = text.slice(0, prefix.length).toLowerCase() === prefix ? prefix.length : 0
    // Find the first unescaped slash after the prefix.
    while (recordEnd < text.length && text[recordEnd] !== '/') {
        recordEnd += text[recordEnd] === '\\' ? 2 : 1
    }

    // Only the selector after the record part can start a store. Its first operator must be <.
    const storeMatch = /^\/(?:field|custom_field|file)\/[^<>]*</i.exec(text.slice(recordEnd))
    if (storeMatch) {
        const operatorIndex = recordEnd + storeMatch[0].length - 1
        const notation = text.substring(0, operatorIndex).trimEnd()
        const source = stripQuotes(text.substring(operatorIndex + 1).trim())
        return [notation, source, OperationType.store]
    }

    // Use the last > for a retrieve.
    const retrieveIndex = text.lastIndexOf('>')
    if (retrieveIndex > 0) {
        const notation = text.substring(0, retrieveIndex).trim()
        const destination = text.substring(retrieveIndex + 1).trim()
        return [notation, destination, OperationType.retrieve]
    }

    // No operator found
    return [text, '', OperationType.retrieve]
}

export const parseSecretsInputs = (inputs: string[]): SecretsInput[] => {
    const results: SecretsInput[] = []

    for (const [index, input] of inputs.entries()) {
        const [notation, destinationOrSource, operationType] = parseInput(input)
        // Only lines that are empty before trim are dropped. A line with only spaces still counts as an entry.
        const entry = `secrets entry ${index + 1}`

        if (!destinationOrSource && operationType === OperationType.retrieve) {
            core.error(`${entry}: Invalid notation: missing > operator`)
            continue
        }

        let [uid, selector] = ['', '']
        try {
            const parsedNotation = parseNotation(notation)
            uid = parsedNotation[1].text ? parsedNotation[1].text[0] : ''
            // Lowercase the selector only. The notation keeps its case because field types such as birthDate are case-sensitive.
            selector = parsedNotation[2].text ? parsedNotation[2].text[0].toLowerCase() : ''
        } catch (error) {
            // parseNotation error messages contain no input text. Do not add the input line or notation here.
            core.error(`${entry}: ${error instanceof Error ? error.message : 'Failed to parse KSM notation'}`)
            continue
        }

        let destinationType: DestinationType = DestinationType.output
        let destination = destinationOrSource

        if (operationType === OperationType.retrieve) {
            // For retrieve operations, determine destination type
            if (destination.startsWith('env:')) {
                destinationType = DestinationType.environment
                destination = destination.slice(4)
            } else if (destination.startsWith('file:')) {
                destinationType = DestinationType.file
                destination = destination.slice(5)
            }
            if (selector === 'file') {
                destinationType = DestinationType.file
            }
        } else {
            // For store operations, destination is the source value
            destinationType = DestinationType.value
        }

        core.debug(`operationType=[${operationType}], destinationType=[${destinationType}]`)

        results.push({
            uid,
            selector,
            notation,
            destination,
            destinationType,
            operationType
        })
    }
    return results
}

export const getRecordUids = (inputs: SecretsInput[]): string[] => {
    const set = new Set<string>()
    for (const input of inputs) {
        set.add(input.uid)
    }
    return Array.from(set)
}

const handleKsmError = (error: unknown, operation: string, notation: string, logger: typeof core = core, context: OutcomeContext = {}): never => {
    const errorMessage = getErrorMessage(error)
    if (error instanceof KsmActionError) {
        logger.error(`❌ Failed to ${operation} ${notation}: ${errorMessage}`)
        throw error
    }

    const errorObj = parseKsmErrorResponse(errorMessage)
    const oidcAuthFailure = getOidcAuthFailure(errorObj)
    if (oidcAuthFailure) {
        return handleOidcAuthFailure(oidcAuthFailure, errorMessage, logger)
    }
    // For OIDC replies, use the status and code to detect an unknown outcome before matching the message text.
    const oidcOutcomeCause = oidcUnknownOutcomeCause(errorObj)
    const matchText = (errorObj?.statusCode === undefined ? errorMessage : `${errorObj.error ?? ''} ${errorObj.message ?? ''}`).toLowerCase()

    // Check for permission errors - both JSON and string formats
    const isPermissionError =
        errorObj?.error === 'access_denied' ||
        errorObj?.message?.includes('not editable') ||
        matchText.includes('permission') ||
        matchText.includes('access denied') ||
        matchText.includes('access_denied') ||
        matchText.includes('unauthorized') ||
        matchText.includes('forbidden') ||
        matchText.includes('not editable')

    if (!oidcOutcomeCause && isPermissionError) {
        logger.error(`❌ Permission Denied: You don't have write access to ${notation}`)
        logger.error(`   KSM application needs edit permissions for the shared folder.`)
        logger.error(`   Contact your Keeper administrator or KSM application owner.`)

        const friendlyMessage = errorObj?.message || errorMessage
        throw new KsmActionError(KsmErrorType.PERMISSION_DENIED, `Permission denied when trying to ${operation} ${notation}. ${friendlyMessage}`, {originalError: errorMessage})
    }

    // Check for sync errors
    const isSyncError = matchText.includes('out of sync') || errorObj?.error === 'sync_required' || errorObj?.message?.includes('out of sync')

    if (!oidcOutcomeCause && isSyncError) {
        logger.warning(`⚠️ Record out of sync: ${notation}`)
        logger.warning(`   Attempting to refresh and retry...`)
        // Throw a special error type that we can catch and retry
        throw new KsmActionError(KsmErrorType.NETWORK_ERROR, `Record out of sync: ${notation}. Retry needed.`, {originalError: errorMessage, retryable: true})
    }

    // A create cannot fail because a record is missing. The SDK names the folder in these errors
    // ("folder key for X not found"), so matching the text here would hide the real cause.
    const isNotFoundError = operation !== 'create' && (errorObj?.error === 'record_not_found' || matchText.includes('not found') || matchText.includes('does not exist'))

    if (!oidcOutcomeCause && isNotFoundError) {
        logger.error(`❌ Record Not Found: ${notation}`)
        logger.error(`   The record or field you're trying to update doesn't exist.`)

        throw new KsmActionError(KsmErrorType.RECORD_NOT_FOUND, `Record or field not found: ${notation}`, {originalError: errorMessage})
    }

    // A write that lost its reply may still have been applied by Keeper
    const describeOutcome = OUTCOME_UNKNOWN_MESSAGES.get(operation)
    const unknownCause = describeOutcome ? (oidcOutcomeCause ?? unknownOutcomeCause(error)) : undefined
    if (describeOutcome && unknownCause) {
        logger.error(`❌ Failed to ${operation} ${notation}: ${errorMessage}`)
        throw new KsmActionError(KsmErrorType.OUTCOME_UNKNOWN, describeOutcome(unknownCause, context), {originalError: errorMessage})
    }

    // Generic error
    logger.error(`❌ Failed to ${operation} ${notation}: ${errorMessage}`)
    throw error
}

export class KsmAction {
    constructor(
        private ksmOps: IKsmOperations = new KsmOperations(),
        private logger: typeof core = core
    ) {}

    private validateFilePath(filePath: string): string {
        const resolvedPath = path.resolve(filePath)
        const workspaceDir = process.env.GITHUB_WORKSPACE || process.cwd()
        // A plain startsWith also accepts a sibling such as /work/repo-evil for the workspace /work/repo.
        const relativePath = path.relative(path.resolve(workspaceDir), resolvedPath)
        if (relativePath === '..' || relativePath.startsWith(`..${path.sep}`) || path.isAbsolute(relativePath)) {
            throw new KsmActionError(KsmErrorType.INVALID_CONFIG, `File path must be within the workspace directory: ${filePath}`)
        }
        return resolvedPath
    }

    private resolveSourceValue(source: string): string {
        // Handle different source prefixes
        if (source.startsWith('env:')) {
            // Get from environment variable
            const envVar = source.slice(4)
            if (process.env[envVar] === undefined) {
                this.logger.warning(`Environment variable '${envVar}' is not set. The value will be empty.`)
            }
            return process.env[envVar] || ''
        } else if (source.startsWith('file:')) {
            // Read from file
            const filePath = this.validateFilePath(source.slice(5))
            return fs.readFileSync(filePath, 'utf8')
        } else if (source.startsWith('out:')) {
            throw new KsmActionError(
                KsmErrorType.INVALID_CONFIG,
                `'out:' source prefix is not supported. Use GitHub Actions expressions (\${{ steps.id.outputs.name }}) in your workflow YAML instead.`
            )
        } else {
            // Direct value or GitHub Actions expression (already resolved)
            return source
        }
    }

    private detectMimeType(fileName: string): string {
        const ext = path.extname(fileName).toLowerCase()
        const mimeTypes: Record<string, string> = {
            '.txt': 'text/plain',
            '.json': 'application/json',
            '.xml': 'application/xml',
            '.csv': 'text/csv',
            '.html': 'text/html',
            '.htm': 'text/html',
            '.pdf': 'application/pdf',
            '.png': 'image/png',
            '.jpg': 'image/jpeg',
            '.jpeg': 'image/jpeg',
            '.gif': 'image/gif',
            '.svg': 'image/svg+xml',
            '.zip': 'application/zip',
            '.gz': 'application/gzip',
            '.tar': 'application/x-tar',
            '.pem': 'application/x-pem-file',
            '.crt': 'application/x-x509-ca-cert',
            '.key': 'application/x-pem-file',
            '.p12': 'application/x-pkcs12',
            '.pfx': 'application/x-pkcs12',
            '.yaml': 'application/x-yaml',
            '.yml': 'application/x-yaml',
            '.env': 'text/plain'
        }
        return mimeTypes[ext] || 'application/octet-stream'
    }

    private extractFieldType(notation: string): string {
        const parts = notation.split('/')
        return parts[parts.length - 1] || ''
    }

    private enhanceRetrieveError(error: unknown, input: SecretsInput, secrets: KeeperSecrets): Error {
        const errorMessage = (error as Error)?.message || String(error)

        // Check if this is a "field not found" error
        if (errorMessage.includes('not found in the record')) {
            // Find the record to get more context
            const recordToken = input.uid
            const record = secrets.records.find(x => x.recordUid === recordToken || x.data.title === recordToken)

            if (record) {
                const recordType = record.data.type || 'unknown'
                const recordTitle = record.data.title || 'untitled'

                // Get available field types
                const standardFields = record.data.fields?.map((f: {type?: string}) => f.type).filter(Boolean) || []
                const customFields = record.data.custom?.map((f: {type?: string; label?: string}) => f.type || f.label).filter(Boolean) || []

                this.logger.error(`❌ Field not found in ${recordType} record "${recordTitle}" (${recordToken})`)

                if (standardFields.length > 0) {
                    this.logger.error(`   Available standard fields: ${standardFields.join(', ')}`)
                }
                if (customFields.length > 0) {
                    this.logger.error(`   Available custom fields: ${customFields.join(', ')}`)
                }

                // Provide helpful suggestions
                const fieldType = this.extractFieldType(input.notation)
                if (input.selector === 'field' && standardFields.length > 0) {
                    this.logger.error(`   💡 Try: ${recordToken}/field/${standardFields[0]}`)
                } else if (input.selector === 'custom_field' && customFields.length > 0) {
                    this.logger.error(`   💡 Try: ${recordToken}/custom_field/${customFields[0]}`)
                } else if (input.selector === 'field' && customFields.length > 0) {
                    this.logger.error(`   💡 Field "${fieldType}" might be a custom field. Try: ${recordToken}/custom_field/${fieldType}`)
                }

                // Return a clean error message without the repetitive details
                return new Error(`Field not found. See detailed information above.`)
            }
        }

        // Return original error if we couldn't enhance it
        return error as Error
    }

    private applyStoreField(data: StoreFields, input: SecretsInput, value: string): void {
        if (input.selector === 'file') {
            throw new KsmActionError(KsmErrorType.INVALID_CONFIG, 'File uploads require an existing record. Create the record before you upload the file.')
        }

        const fieldType = this.extractFieldType(input.notation)

        // Validate field type can be modified
        if (!canModifyFieldType(fieldType)) {
            throw new KsmActionError(
                KsmErrorType.FIELD_NOT_FOUND,
                `Field type '${fieldType}' is protected and cannot be modified directly. Use appropriate methods for this field type.`
            )
        }

        // Validate the value for this field type
        const validation = validateFieldValue(fieldType, value)
        if (!validation.valid) {
            throw new KsmActionError(KsmErrorType.INVALID_CONFIG, `Invalid value for field '${fieldType}': ${validation.errors.join(', ')}`)
        }

        // Log warnings if any, with record context
        for (const warning of validation.warnings) {
            // Strip the record UID prefix from notation -- show only the field path
            // e.g. "RPW4GSEE0gszq14Dh6O5og/field/url" -> "field/url"
            const fieldPath = input.notation.replace(/^[^/]+\//, '')
            this.logger.warning(`[${fieldPath}] ${warning}`)
        }

        const target = input.selector === 'field' ? 'fields' : 'custom'
        const targetFields = (data[target] ||= [])
        const result = safeUpdateField(targetFields, fieldType, value, canCreateFieldType(fieldType))

        if (!result.success) {
            throw new KsmActionError(KsmErrorType.FIELD_NOT_FOUND, result.error || `Failed to update field '${fieldType}'`)
        }

        if (result.warning) {
            this.logger.warning(result.warning)
        }

        this.logger.debug(`Successfully updated field: ${fieldType}`)
    }

    async storeFileToRecord(options: SecretManagerOptions, record: KeeperRecord, source: string): Promise<void> {
        const startTime = Date.now()
        this.logger.info(`📁 Starting file upload process...`)

        const rawPath = source.startsWith('file:') ? source.slice(5) : source
        const filePath = this.validateFilePath(rawPath)

        if (!fs.existsSync(filePath)) {
            throw new Error(`File not found: ${rawPath}`)
        }

        this.logger.debug(`📖 Reading file: ${rawPath}`)
        const fileReadStart = Date.now()
        const fileData = fs.readFileSync(filePath)
        const fileName = path.basename(filePath)
        this.logger.debug(`📖 File read completed in ${Date.now() - fileReadStart}ms (size: ${fileData.length} bytes)`)

        const fileUpload: KeeperFileUpload = {
            name: fileName,
            title: fileName,
            type: this.detectMimeType(fileName),
            data: new Uint8Array(fileData)
        }

        try {
            this.logger.info(`🚀 Uploading file to Keeper vault: ${fileName} (${fileData.length} bytes)`)
            const uploadStart = Date.now()

            // Note: File uploads to Keeper can take time due to:
            // 1. Encryption of file data
            // 2. Network upload to Keeper servers
            // 3. Server-side processing and storage
            // 4. Vault synchronization
            const fileUid = await this.ksmOps.uploadFile(options, record, fileUpload)

            const uploadTime = Date.now() - uploadStart
            this.logger.info(`✅ File uploaded successfully: ${fileName} (UID: ${fileUid}) - Upload took ${uploadTime}ms`)
            this.logger.info(`⏱️ Total file operation time: ${Date.now() - startTime}ms`)

            if (uploadTime > 30000) {
                // 30 seconds
                this.logger.warning(
                    `⚠️ File upload took longer than expected (${Math.round(uploadTime / 1000)}s). This may be due to file size, network conditions, or Keeper server processing.`
                )
            }
        } catch (error) {
            handleKsmError(error, 'upload file to', record.recordUid || 'record', this.logger, {recordUid: record.recordUid})
        }
    }

    async storeFieldsForRecord(options: SecretManagerOptions, ops: SecretsInput[], retryCount = 0): Promise<void> {
        const {failures, groupError, terminalError} = await this.runStoreGroup(options, ops, retryCount)
        const error = terminalError ?? groupError ?? failures[0]?.error
        if (error) throw error
    }

    private async getStoreRecord(options: SecretManagerOptions, input: SecretsInput): Promise<KeeperRecord | undefined> {
        try {
            return (await this.ksmOps.getSecrets(options, [input.uid])).records[0]
        } catch (error) {
            return handleKsmError(error, 'retrieve', input.notation, this.logger)
        }
    }

    // Add instructions for known OIDC authentication failures. Keep other retrieve errors unchanged.
    private async getSecretsForRetrieve(options: SecretManagerOptions, filter?: string[]): Promise<KeeperSecrets> {
        try {
            return await this.ksmOps.getSecrets(options, filter)
        } catch (error) {
            const message = getErrorMessage(error)
            const oidcAuthFailure = getOidcAuthFailure(parseKsmErrorResponse(message))
            if (oidcAuthFailure) {
                return handleOidcAuthFailure(oidcAuthFailure, message, this.logger)
            }
            throw error
        }
    }

    private async runStoreGroup(options: SecretManagerOptions, ops: SecretsInput[], retryCount = 0): Promise<StoreResult> {
        const pending = new Set(ops)
        const failures: StoreFailure[] = []
        const fail = (inputs: SecretsInput[], error: unknown): KsmActionError | undefined => {
            if (inputs.length === 0) return
            for (const input of inputs) pending.delete(input)
            const storeError =
                error instanceof KsmActionError
                    ? error
                    : new KsmActionError(KsmErrorType.NETWORK_ERROR, `Unexpected error storing ${inputs.map(input => input.notation).join(', ')}`, {originalError: error})
            failures.push({inputs, error: storeError})
            return storeError
        }
        const applyFields = (data: StoreFields, fieldOps: StoreOperation[]): StoreOperation[] =>
            fieldOps.filter(({input, value}) => {
                try {
                    this.applyStoreField(data, input, value)
                    return true
                } catch (error) {
                    fail([input], error)
                    return false
                }
            })

        try {
            // Mask source values and skip empty values before any API calls.
            const resolvedOps: StoreOperation[] = []
            for (const input of ops) {
                try {
                    const value = this.resolveSourceValue(input.destination)
                    if (value) {
                        this.logger.setSecret(value)
                    } else if (!this.logger.getBooleanInput('allow-empty-values')) {
                        this.logger.warning(`Skipping empty value for ${input.notation}`)
                        pending.delete(input)
                        continue
                    }
                    resolvedOps.push({input, value})
                } catch (error) {
                    fail([input], error)
                }
            }

            if (failures.length > 0) {
                fail(
                    [...pending],
                    new KsmActionError(KsmErrorType.INVALID_CONFIG, 'The action did not store these inputs because it could not resolve a source value for this record.')
                )
                return {failures}
            }
            if (resolvedOps.length === 0) return {failures}

            const firstInput = resolvedOps[0].input
            const uid = firstInput.uid
            let record = await this.getStoreRecord(options, firstInput)

            if (!record) {
                if (!this.logger.getBooleanInput('create-if-missing')) {
                    throw new KsmActionError(KsmErrorType.RECORD_NOT_FOUND, `Record ${uid} not found and create-if-missing is false`)
                }

                const newRecord = this.newRecordData(uid)
                applyFields(newRecord, resolvedOps)
                if (failures.length > 0) {
                    fail([...pending], new KsmActionError(KsmErrorType.INVALID_CONFIG, 'The action did not create the record because a store operation failed validation.'))
                    return {failures}
                }

                await this.createRecord(options, firstInput, newRecord)
                return {failures}
            }

            // Check record integrity before modification
            const integrityCheck = checkRecordIntegrity(record)
            if (!integrityCheck.hasValidStructure) {
                this.logger.warning(`⚠️ Record structure issues detected: ${integrityCheck.invalidFields.join(', ')}`)
            }

            // Stop the remaining operations for this record if a file upload fails.
            for (const {input} of resolvedOps.filter(op => op.input.selector === 'file')) {
                try {
                    await this.storeFileToRecord(options, record, input.destination)
                    pending.delete(input)
                } catch (error) {
                    fail([input], error)
                    fail([...pending], new KsmActionError(KsmErrorType.INVALID_CONFIG, 'The action did not attempt these operations because a file upload failed for this record.'))
                    return {failures}
                }
            }

            let fieldOps = resolvedOps.filter(op => op.input.selector !== 'file')
            if (fieldOps.length === 0) return {failures}

            const maxRetries = 2
            for (let attempt = retryCount; ; attempt++) {
                const backup = createRecordBackup(record)
                const appliedOps = applyFields(record.data, fieldOps)

                if (appliedOps.length === 0) {
                    restoreRecordFromBackup(record, backup)
                    const groupError = failures.length > 1 ? new KsmActionError(KsmErrorType.INVALID_CONFIG, `All field updates failed for record ${uid}`) : undefined
                    return {failures, groupError}
                }

                if (!checkRecordIntegrity(record).hasValidStructure) {
                    restoreRecordFromBackup(record, backup)
                    throw new KsmActionError(KsmErrorType.INVALID_CONFIG, `Record integrity check failed after modification. Changes reverted.`)
                }

                try {
                    await this.ksmOps.updateSecret(options, record)
                } catch (error) {
                    // Restore only the local copy. Keeper can have applied the update.
                    restoreRecordFromBackup(record, backup)
                    const errorMessage = getErrorMessage(error)
                    const response = parseKsmErrorResponse(errorMessage)
                    const isSyncError =
                        response?.statusCode === undefined
                            ? errorMessage.toLowerCase().includes('out of sync')
                            : !oidcUnknownOutcomeCause(response) && (response.error === 'sync_required' || response.message?.toLowerCase().includes('out of sync'))
                    const input = appliedOps[0].input
                    if (!isSyncError || attempt >= maxRetries) {
                        handleKsmError(error, 'update', input.notation, this.logger, {recordUid: record.recordUid})
                    }

                    this.logger.warning(`⚠️ Record out of sync, retrying (attempt ${attempt + 2}/${maxRetries + 1})...`)
                    await new Promise(resolve => setTimeout(resolve, 1000 * Math.pow(2, attempt)))
                    const refreshedRecord = await this.getStoreRecord(options, input)
                    if (!refreshedRecord) {
                        throw new KsmActionError(KsmErrorType.RECORD_NOT_FOUND, `Record ${uid} not found during update retry`)
                    }

                    // Retry only the pending field updates. Reuse their resolved values.
                    record = refreshedRecord
                    fieldOps = appliedOps
                    continue
                }

                for (const {input} of appliedOps) {
                    this.logger.info(`✅ Successfully stored value to ${input.notation}`)
                }
                return {failures}
            }
        } catch (error) {
            return {failures, terminalError: fail([...pending], error)}
        }
    }

    async storeFieldValue(options: SecretManagerOptions, input: SecretsInput, retryCount = 0): Promise<void> {
        // retryCount kept for API compatibility; retry is handled internally by storeFieldsForRecord
        void retryCount
        return this.storeFieldsForRecord(options, [input])
    }

    async createNewRecord(options: SecretManagerOptions, input: SecretsInput, value: string): Promise<void> {
        const newRecord = this.newRecordData(input.uid)
        this.applyStoreField(newRecord, input, value)
        await this.createRecord(options, input, newRecord)
    }

    private newRecordData(title: string): NewRecordData {
        return {title, type: this.logger.getInput('new-record-type') || 'login', fields: []}
    }

    private async createRecord(options: SecretManagerOptions, input: SecretsInput, newRecord: NewRecordData): Promise<void> {
        const folderUid = this.logger.getInput('folder-uid')
        if (!folderUid) {
            throw new KsmActionError(KsmErrorType.INVALID_CONFIG, 'folder-uid input required when create-if-missing is enabled')
        }

        try {
            const recordUid = await this.ksmOps.createSecret(options, folderUid, newRecord)
            this.logger.info(`✅ Created new record: ${input.uid} (UID: ${recordUid})`)
        } catch (error) {
            handleKsmError(error, 'create', input.notation, this.logger, {title: input.uid, folderUid})
        }
    }

    async processRetrieveOperations(options: SecretManagerOptions, inputs: SecretsInput[], secrets: KeeperSecrets): Promise<void> {
        for (const input of inputs) {
            this.logger.debug(`Retrieving secret value using notation [${input.notation}]`)

            let secret: unknown
            try {
                secret = this.ksmOps.getValue(secrets, input.notation)
            } catch (error) {
                const enhancedError = this.enhanceRetrieveError(error, input, secrets)
                throw enhancedError
            }

            const serialized = serializeValue(secret)
            this.logger.setSecret(serialized)

            // For structured values, also mask each string property individually
            // so e.g. a private key appearing elsewhere in logs is still masked
            if (typeof secret === 'object' && secret !== null) {
                for (const val of Object.values(secret as Record<string, unknown>)) {
                    if (typeof val === 'string' && val.length > 0) {
                        this.logger.setSecret(val)
                    }
                }
            }

            switch (input.destinationType) {
                case DestinationType.output:
                    this.logger.setOutput(input.destination, serialized)
                    break
                case DestinationType.environment:
                    this.logger.exportVariable(input.destination, serialized)
                    break
                case DestinationType.file:
                    if (input.selector === 'file') {
                        const fileData = await this.ksmOps.downloadFile(secret as KeeperFile)
                        fs.writeFileSync(input.destination, fileData)
                    } else {
                        fs.writeFileSync(input.destination, serialized)
                    }
                    break
            }
        }
    }

    async run(): Promise<void> {
        try {
            const config = this.logger.getInput('keeper-secret-config')

            if (!config) {
                this.logger.error('Configuration string is empty. Looks like secret was not located in your environment. Did you forget include "environment" to the job?')
                this.logger.setFailed('Configuration string is empty')
                return
            }

            const inputs = parseSecretsInputs(this.logger.getMultilineInput('secrets'))
            const maxThrottleWaitSeconds = parseMaxThrottleWaitSeconds(this.logger.getInput('max-throttle-wait-seconds'))
            let storage: SecretManagerOptions['storage']
            try {
                storage = loadJsonConfig(config)
            } catch {
                throw new KsmActionError(KsmErrorType.INVALID_CONFIG, 'Keeper configuration is invalid. Check keeper-secret-config.')
            }
            const options: SecretManagerOptions = {
                storage,
                throttleSleep: buildThrottleSleep(maxThrottleWaitSeconds * 1000)
            }
            if ((await storage.getString('authType')) === 'oauth') {
                const hostname = await storage.getString('hostname')
                const audience = `https://${hostname}`
                // The SDK requests a new token before each request attempt.
                options.oidcToken = async () => {
                    const {ACTIONS_ID_TOKEN_REQUEST_URL: requestUrl, ACTIONS_ID_TOKEN_REQUEST_TOKEN: requestToken} = process.env
                    if (!requestUrl || !requestToken) {
                        throw new KsmActionError(KsmErrorType.INVALID_CONFIG, 'Unable to get a GitHub ID token for OIDC authentication. Add `id-token: write` to the job.')
                    }
                    let token: string
                    try {
                        token = await getGitHubIdToken(requestUrl, requestToken, audience)
                    } catch {
                        throw new KsmActionError(KsmErrorType.NETWORK_ERROR, 'Unable to get an ID token from the GitHub OIDC service. Check GitHub Actions status.')
                    }
                    this.logger.setSecret(token)
                    return token
                }
            }

            // Separate operations by type
            const retrieveOps = inputs.filter(i => i.operationType === OperationType.retrieve)
            const storeOps = inputs.filter(i => i.operationType === OperationType.store)

            // Process retrieve operations (existing logic)
            if (retrieveOps.length > 0) {
                this.logger.debug('Retrieving Secrets from KSM...')

                const rxUid = new RegExp('^[A-Za-z0-9_-]{22}$')
                const recordUids = getRecordUids(retrieveOps)
                const hasTitles = recordUids.some(function (e) {
                    return !rxUid.test(e)
                })
                let uidFilter = recordUids && !hasTitles ? recordUids : undefined

                let secrets = await this.getSecretsForRetrieve(options, uidFilter)
                // there's a slight chance a valid title to match a recordUID (22 url-safe base64 chars)
                // or a missing record or record not shared to the KSM App - we need to pull all records
                if (uidFilter && secrets.records.length < recordUids.length) {
                    uidFilter = undefined
                    this.logger.debug(`KSM Didn't get expected num records - requesting all (search by title or missing UID /not shared to the app/)`)
                    secrets = await this.getSecretsForRetrieve(options, uidFilter)
                }
                this.logger.debug(`Retrieved [${secrets.records.length}] secrets`)

                if (secrets.warnings) {
                    // Print warnings if the backend find issues with the requested records
                    for (const warningMessage of secrets.warnings) {
                        this.logger.warning(warningMessage)
                    }
                }

                await this.processRetrieveOperations(options, retrieveOps, secrets)
            }

            // Process store operations (new logic)
            // Group by record UID and process sequentially within each group
            // to avoid race conditions when multiple fields target the same record
            if (storeOps.length > 0) {
                this.logger.info(`📝 Processing ${storeOps.length} store operation(s)...`)

                const groupedByUid = new Map<string, SecretsInput[]>()
                for (const op of storeOps) {
                    const group = groupedByUid.get(op.uid) || []
                    group.push(op)
                    groupedByUid.set(op.uid, group)
                }

                // Process different records in parallel. Group the field writes for each record.
                const results = await Promise.all(Array.from(groupedByUid.values(), async ops => this.runStoreGroup(options, ops)))
                const failures = results.flatMap(result => result.failures)
                if (failures.length > 0) {
                    const failedOperations = failures.reduce((count, failure) => count + failure.inputs.length, 0)
                    const unknownOutcomes = failures.reduce((count, failure) => count + (failure.error.type === KsmErrorType.OUTCOME_UNKNOWN ? failure.inputs.length : 0), 0)
                    const failureSummary = `${failedOperations} store operation(s) failed${unknownOutcomes > 0 ? ` (${unknownOutcomes} with unknown outcome)` : ''}`
                    this.logger.error(`❌ ${failureSummary}`)

                    let index = 1
                    for (const {failures: groupFailures, groupError} of results) {
                        if (groupError) {
                            this.logger.error(`Operation ${index}: ${groupError.message}`)
                        }
                        for (const {inputs: failedInputs, error} of groupFailures) {
                            const prefix = error.type === KsmErrorType.PERMISSION_DENIED ? 'Permission denied - ' : ''
                            const label = groupError ? '   ' : `Operation ${index}: `
                            this.logger.error(`${label}${prefix}${error.message}`)
                            const notation = failedInputs.map(input => input.notation).join(', ')
                            if (!error.message.includes(notation)) {
                                this.logger.error(`   Store inputs: ${notation}`)
                            }
                            index += failedInputs.length
                        }
                    }

                    if (this.logger.getBooleanInput('fail-on-store-error')) {
                        this.logger.setFailed(failureSummary)
                    }
                } else {
                    this.logger.info(`✅ All store operations completed successfully`)
                }
            }
        } catch (error) {
            let errorMessage = 'Failed processing secrets with Keeper Secrets Manager'
            if (error instanceof KsmActionError) {
                errorMessage = error.message
            } else if (error instanceof Error) {
                errorMessage = error.message
                this.logger.error(error.stack || 'No stack')
            }

            this.logger.setFailed(errorMessage)
        }
    }
}

// Export for testing
export const createRunner = (ksmOps: IKsmOperations = new KsmOperations()): (() => Promise<void>) => {
    const action = new KsmAction(ksmOps, core)
    return async () => action.run()
}

// Default runner
const run = createRunner()

// Run if this is the main module
if (require.main === module) {
    run()
}

export default run
