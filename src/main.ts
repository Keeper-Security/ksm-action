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
import {canModifyFieldType, canCreateFieldType, validateFieldValue, checkRecordIntegrity, createRecordBackup, restoreRecordFromBackup, safeUpdateField} from './safeguards'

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

// The SDK reports a timeout as a KeeperError that has no timeout class and no outcome field.
// It reports gateway pages and server error bodies as plain errors whose message is the raw text.
// So the action recognizes a failed write that can follow a commit on the Keeper server by the message or the error code.
// Only a timeout names its request. A timed out read request, such as the read that the SDK makes before a create, says nothing about the write.
// A reset or an error page during that read is reported too, because the error does not name the request. The report says "may".
// The result is a short sentence for the log, or undefined when the error matches none of these cases.
// Exported for tests.
export const unknownOutcomeCause = (error: unknown): string | undefined => {
    const rawMessage = (error as Error)?.message
    const message = typeof rawMessage === 'string' ? rawMessage : ''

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

    if (message.startsWith('{')) {
        try {
            if ((JSON.parse(message) as {error?: unknown}).error === 'unknown') {
                return 'Keeper replied with an unknown server error.'
            }
        } catch {
            // Not JSON, so the message holds no server error code
        }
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
        return updateSecret(options, record)
    }

    async createSecret(options: SecretManagerOptions, folderUid: string, recordData: Record<string, unknown>): Promise<string> {
        return createSecret(options, folderUid, recordData)
    }

    async uploadFile(options: SecretManagerOptions, record: KeeperRecord, file: KeeperFileUpload): Promise<string> {
        return uploadFile(options, record, file, FILE_TRANSFER_TIMEOUT_MS)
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
    // Scan notation sections before the input value.
    const selectorRe = /\/(?:field|file|custom_field)\//gi
    let lastSelectorEnd = -1
    let operatorIndex = -1
    let selectorExec: RegExpExecArray | null
    while ((selectorExec = selectorRe.exec(text)) !== null) {
        if (operatorIndex < 0) {
            const selectorEnd = selectorExec.index + selectorExec[0].length
            const opOffset = text.substring(selectorEnd).search(/[<>]/)
            if (opOffset < 0) break
            operatorIndex = selectorEnd + opOffset
        }
        if (selectorExec.index > operatorIndex) break
        lastSelectorEnd = selectorExec.index + selectorExec[0].length
    }
    if (lastSelectorEnd >= 0 && text[operatorIndex] === '<') {
        const notation = text.substring(0, operatorIndex).trimEnd()
        const source = stripQuotes(text.substring(operatorIndex + 1).trim())
        return [notation, source, OperationType.store]
    }

    // Check for retrieve operation (>)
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

const handleKsmError = (error: unknown, operation: string, notation: string, logger: typeof core = core, context: OutcomeContext = {}): void => {
    const errorMessage = (error as Error)?.message || String(error) || 'Unknown error'

    // Try to parse JSON error responses from KSM API
    let errorObj: {error?: string; message?: string} | null = null
    try {
        errorObj = typeof errorMessage === 'string' && errorMessage.startsWith('{') ? JSON.parse(errorMessage) : null
    } catch {
        // Not JSON, continue with string matching
    }

    // Check for permission errors - both JSON and string formats
    const isPermissionError =
        errorObj?.error === 'access_denied' ||
        errorObj?.message?.includes('not editable') ||
        errorMessage.toLowerCase().includes('permission') ||
        errorMessage.toLowerCase().includes('access denied') ||
        errorMessage.toLowerCase().includes('access_denied') ||
        errorMessage.toLowerCase().includes('unauthorized') ||
        errorMessage.toLowerCase().includes('forbidden') ||
        errorMessage.toLowerCase().includes('not editable')

    if (isPermissionError) {
        logger.error(`❌ Permission Denied: You don't have write access to ${notation}`)
        logger.error(`   KSM application needs edit permissions for the shared folder.`)
        logger.error(`   Contact your Keeper administrator or KSM application owner.`)

        const friendlyMessage = errorObj?.message || errorMessage
        throw new KsmActionError(KsmErrorType.PERMISSION_DENIED, `Permission denied when trying to ${operation} ${notation}. ${friendlyMessage}`, {originalError: errorMessage})
    }

    // Check for sync errors
    const isSyncError = errorMessage.toLowerCase().includes('out of sync') || errorObj?.error === 'sync_required' || errorObj?.message?.includes('out of sync')

    if (isSyncError) {
        logger.warning(`⚠️ Record out of sync: ${notation}`)
        logger.warning(`   Attempting to refresh and retry...`)
        // Throw a special error type that we can catch and retry
        throw new KsmActionError(KsmErrorType.NETWORK_ERROR, `Record out of sync: ${notation}. Retry needed.`, {originalError: errorMessage, retryable: true})
    }

    // A create cannot fail because a record is missing. The SDK names the folder in these errors
    // ("folder key for X not found"), so matching the text here would hide the real cause.
    const isNotFoundError =
        operation !== 'create' &&
        (errorObj?.error === 'record_not_found' || errorMessage.toLowerCase().includes('not found') || errorMessage.toLowerCase().includes('does not exist'))

    if (isNotFoundError) {
        logger.error(`❌ Record Not Found: ${notation}`)
        logger.error(`   The record or field you're trying to update doesn't exist.`)

        throw new KsmActionError(KsmErrorType.RECORD_NOT_FOUND, `Record or field not found: ${notation}`, {originalError: errorMessage})
    }

    // A write that lost its reply may still have been applied by Keeper
    const describeOutcome = OUTCOME_UNKNOWN_MESSAGES.get(operation)
    const unknownCause = describeOutcome ? unknownOutcomeCause(error) : undefined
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
        if (!resolvedPath.startsWith(path.resolve(workspaceDir))) {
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

    private updateRecordField(record: KeeperRecord, input: SecretsInput, value: string): void {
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

        // Get or initialize the fields array
        const fields = input.selector === 'field' ? record.data.fields : record.data.custom

        if (!fields) {
            if (input.selector === 'field') {
                record.data.fields = []
            } else {
                record.data.custom = []
            }
        }

        // Use safe update method
        const targetFields = input.selector === 'field' ? record.data.fields : record.data.custom

        // Allow creation of standard fields like notes, text, etc.
        const allowCreate = canCreateFieldType(fieldType)
        const result = safeUpdateField(targetFields, fieldType, value, allowCreate)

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
            throw error
        }
    }

    async storeFieldsForRecord(options: SecretManagerOptions, ops: SecretsInput[], retryCount = 0): Promise<void> {
        try {
            // Resolve all source values upfront so masking and empty-value checks happen before any API calls
            const resolvedOps: {input: SecretsInput; value: string}[] = []
            for (const input of ops) {
                const valueToStore = this.resolveSourceValue(input.destination)
                if (valueToStore) {
                    this.logger.setSecret(valueToStore)
                }
                if (!valueToStore && !this.logger.getBooleanInput('allow-empty-values')) {
                    this.logger.warning(`Skipping empty value for ${input.notation}`)
                    continue
                }
                resolvedOps.push({input, value: valueToStore})
            }

            if (resolvedOps.length === 0) return

            const uid = ops[0].uid

            // Fetch record once for all ops in this group
            let secrets: KeeperSecrets
            try {
                secrets = await this.ksmOps.getSecrets(options, [uid])
            } catch (error) {
                handleKsmError(error, 'retrieve', ops[0].notation, this.logger)
                throw error
            }

            if (secrets.records.length === 0) {
                if (this.logger.getBooleanInput('create-if-missing')) {
                    await this.createNewRecord(options, resolvedOps[0].input, resolvedOps[0].value)
                    return
                }
                throw new KsmActionError(KsmErrorType.RECORD_NOT_FOUND, `Record ${uid} not found and create-if-missing is false`)
            }

            const record = secrets.records[0]

            // Check record integrity before modification
            const integrityCheck = checkRecordIntegrity(record)
            if (!integrityCheck.hasValidStructure) {
                this.logger.warning(`⚠️ Record structure issues detected: ${integrityCheck.invalidFields.join(', ')}`)
            }

            // Handle file uploads (independent per-file API calls, no updateSecret needed)
            for (const {input} of resolvedOps.filter(op => op.input.selector === 'file')) {
                await this.storeFileToRecord(options, record, input.destination)
            }

            // Apply all field updates together, then persist with a single updateSecret call
            const fieldOps = resolvedOps.filter(op => op.input.selector !== 'file')
            if (fieldOps.length === 0) return

            const backup = createRecordBackup(record)

            // Apply each field update, isolating per-op validation errors
            const appliedOps: typeof fieldOps = []
            for (const op of fieldOps) {
                try {
                    this.updateRecordField(record, op.input, op.value)
                    appliedOps.push(op)
                } catch (error) {
                    if (fieldOps.length === 1) {
                        // Single-op: propagate error directly for backward compatibility
                        restoreRecordFromBackup(record, backup)
                        throw error
                    }
                    // Multi-op: log per-op error but continue processing remaining ops
                    if (error instanceof KsmActionError) {
                        this.logger.error(`❌ ${error.message}`)
                    } else {
                        this.logger.error(`❌ Failed to update ${op.input.notation}: ${error}`)
                    }
                }
            }

            if (appliedOps.length === 0) {
                restoreRecordFromBackup(record, backup)
                throw new KsmActionError(KsmErrorType.INVALID_CONFIG, `All field updates failed for record ${uid}`)
            }

            // Verify record integrity after all modifications
            const postUpdateCheck = checkRecordIntegrity(record)
            if (!postUpdateCheck.hasValidStructure) {
                restoreRecordFromBackup(record, backup)
                throw new KsmActionError(KsmErrorType.INVALID_CONFIG, `Record integrity check failed after modification. Changes reverted.`)
            }

            // Persist all successful field changes in a single update call
            try {
                await this.ksmOps.updateSecret(options, record)
                for (const {input} of appliedOps) {
                    this.logger.info(`✅ Successfully stored value to ${input.notation}`)
                }
            } catch (error) {
                const errorMessage = (error as Error)?.message || String(error)
                const isSyncError = errorMessage.toLowerCase().includes('out of sync')
                const MAX_RETRIES = 2

                if (isSyncError && retryCount < MAX_RETRIES) {
                    this.logger.warning(`⚠️ Record out of sync, retrying (attempt ${retryCount + 2}/${MAX_RETRIES + 1})...`)
                    await new Promise(resolve => setTimeout(resolve, 1000 * Math.pow(2, retryCount)))
                    return this.storeFieldsForRecord(options, ops, retryCount + 1)
                }

                // The restore covers only the copy of the record in memory. Do not log it as a revert: Keeper may have applied the update.
                restoreRecordFromBackup(record, backup)
                handleKsmError(error, 'update', ops[0].notation, this.logger, {recordUid: record.recordUid})
                throw error
            }
        } catch (error) {
            if (error instanceof KsmActionError) {
                throw error
            }
            throw new KsmActionError(KsmErrorType.NETWORK_ERROR, `Unexpected error storing ${ops.map(o => o.notation).join(', ')}`, {originalError: error})
        }
    }

    async storeFieldValue(options: SecretManagerOptions, input: SecretsInput, retryCount = 0): Promise<void> {
        // retryCount kept for API compatibility; retry is handled internally by storeFieldsForRecord
        void retryCount
        return this.storeFieldsForRecord(options, [input])
    }

    async createNewRecord(options: SecretManagerOptions, input: SecretsInput, value: string): Promise<void> {
        const folderUid = this.logger.getInput('folder-uid')
        if (!folderUid) {
            throw new Error('folder-uid input required when create-if-missing is enabled')
        }

        const fieldType = this.extractFieldType(input.notation)
        const recordType = this.logger.getInput('new-record-type') || 'login'

        const newRecord = {
            title: input.uid,
            type: recordType,
            fields: [
                {
                    type: fieldType,
                    value: [value]
                }
            ]
        }

        try {
            const recordUid = await this.ksmOps.createSecret(options, folderUid, newRecord)
            this.logger.info(`✅ Created new record: ${input.uid} (UID: ${recordUid})`)
        } catch (error) {
            handleKsmError(error, 'create', input.notation, this.logger, {title: input.uid, folderUid})
            throw error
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
            const options = {
                storage,
                throttleSleep: buildThrottleSleep(maxThrottleWaitSeconds * 1000)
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

                let secrets = await this.ksmOps.getSecrets(options, uidFilter)
                // there's a slight chance a valid title to match a recordUID (22 url-safe base64 chars)
                // or a missing record or record not shared to the KSM App - we need to pull all records
                if (uidFilter && secrets.records.length < recordUids.length) {
                    uidFilter = undefined
                    this.logger.debug(`KSM Didn't get expected num records - requesting all (search by title or missing UID /not shared to the app/)`)
                    secrets = await this.ksmOps.getSecrets(options, uidFilter)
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

                // Process different records in parallel; all ops for the same record are batched
                // into a single fetch + single update via storeFieldsForRecord
                const results = await Promise.allSettled(
                    Array.from(groupedByUid.values()).map(async ops => {
                        await this.storeFieldsForRecord(options, ops)
                    })
                )

                // Report results
                const failures = results.filter(r => r.status === 'rejected')
                if (failures.length > 0) {
                    const unknownOutcomes = failures.filter(
                        failure => failure.status === 'rejected' && failure.reason instanceof KsmActionError && failure.reason.type === KsmErrorType.OUTCOME_UNKNOWN
                    ).length
                    const failureSummary = `${failures.length} store operation(s) failed${unknownOutcomes > 0 ? ` (${unknownOutcomes} with unknown outcome)` : ''}`
                    this.logger.error(`❌ ${failureSummary}`)

                    for (const [index, failure] of failures.entries()) {
                        if (failure.status === 'rejected') {
                            const error = failure.reason
                            if (error instanceof KsmActionError) {
                                if (error.type === KsmErrorType.PERMISSION_DENIED) {
                                    this.logger.error(`Operation ${index + 1}: Permission denied - ${error.message}`)
                                } else {
                                    this.logger.error(`Operation ${index + 1}: ${error.message}`)
                                }
                            } else {
                                this.logger.error(`Operation ${index + 1}: ${error}`)
                            }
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
