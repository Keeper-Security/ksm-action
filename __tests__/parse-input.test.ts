import {afterEach, beforeEach, expect, jest, test} from '@jest/globals'
import * as core from '@actions/core'
import {parseSecretsInputs} from '../src/main'

const RETRIEVE = 0
const STORE = 1
const OUTPUT = 0
const ENVIRONMENT = 1
const FILE = 2
const VALUE = 3

type ParsedInput = ReturnType<typeof parseSecretsInputs>[number]

function expectInput(line: string, expected: ParsedInput): void {
    expect({line, inputs: parseSecretsInputs([line])}).toEqual({line, inputs: [expected]})
    expect(core.error).not.toHaveBeenCalled()
}

beforeEach(() => {
    jest.spyOn(core, 'debug').mockImplementation(() => undefined)
    jest.spyOn(core, 'error').mockImplementation(() => undefined)
})

afterEach(() => {
    jest.restoreAllMocks()
})

test.each([
    {selector: 'title', prefix: '', destination: 'metadata/field/report<2', destinationType: OUTPUT},
    {selector: 'NoTeS', prefix: 'env:', destination: 'metadata/Custom_Field/report<2', destinationType: ENVIRONMENT},
    {selector: 'type', prefix: 'file:', destination: 'metadata/file/report<2.txt', destinationType: FILE},
    {selector: 'title', prefix: '', destination: 'metadata/FiLe/report<2/field/total', destinationType: OUTPUT}
])('reads $selector to $destination', ({selector, prefix, destination, destinationType}) => {
    const notation = `Sample/${selector}`
    expectInput(`${notation} > ${prefix}${destination}`, {
        uid: 'Sample',
        selector: selector.toLowerCase(),
        notation,
        destination,
        destinationType,
        operationType: RETRIEVE
    })
})

test('uses the last > after an escaped title and a label with >', () => {
    const notation = String.raw`Sample \/ Reports > 2026/CuStOm_FiElD/Total > 10`
    expectInput(`${notation} > TOTAL`, {
        uid: 'Sample / Reports > 2026',
        selector: 'custom_field',
        notation,
        destination: 'TOTAL',
        destinationType: OUTPUT,
        operationType: RETRIEVE
    })
})

test('keeps the field name and the spaces in a quoted source', () => {
    const notation = String.raw`KeEpEr://Reports <2>\/Archive\\/FiElD/birthDate`
    expectInput(`${notation}\t< "  Example < 2 > 1  "`, {
        uid: 'Reports <2>/Archive\\',
        selector: 'field',
        notation,
        destination: '  Example < 2 > 1  ',
        destinationType: VALUE,
        operationType: STORE
    })
})

test('keeps a named file selector and its source', () => {
    const notation = 'Sample/FiLe/Report copy.txt'
    expectInput(`${notation} < file:./file/daily/Report.txt`, {
        uid: 'Sample',
        selector: 'file',
        notation,
        destination: 'file:./file/daily/Report.txt',
        destinationType: VALUE,
        operationType: STORE
    })
})

const parameters = {
    type: [''],
    title: [''],
    notes: [''],
    field: ['/login', '/birthDate', '/name[0][first]'],
    custom_field: ['/Build name', '/Team/Name', String.raw`/Build\/name`],
    file: ['/report.txt', '/Weekly report.txt', String.raw`/Archive\/report.txt`]
}

function seededChoices(seed: number) {
    return <T>(choices: readonly T[]): T => {
        seed = (Math.imul(1664525, seed) + 1013904223) >>> 0
        return choices[Math.floor((seed / 0x100000000) * choices.length)]
    }
}

function makeNotation(selector: keyof typeof parameters, pick: ReturnType<typeof seededChoices>) {
    const spaces = ['', ' ', '  ', '\t']
    const uid = `Sample${pick(['', ' < old', ' > old', '/Reports', '/Field/Reports', ' \\ Archive'])}${pick(['', ' Q1', ' <2> ', '\\'])}`.trimEnd()
    const title = uid.replace(/[\\/]/g, '\\$&')
    const prefix = pick(['', 'keeper://', 'KeEpEr://'])
    const selectorText = pick([selector, selector.toUpperCase(), selector[0].toUpperCase() + selector.slice(1)])
    const notation = `${prefix}${title}/${selectorText}${pick(parameters[selector])}`
    return {uid, notation, before: pick(spaces), after: pick(spaces)}
}

test.each(['type', 'title', 'notes', 'field', 'custom_field', 'file'] as const)('preserves generated retrieve lines for %s', selector => {
    const pick = seededChoices(0x46a93b51)
    const targets =
        selector === 'file'
            ? [
                  {prefix: '', type: FILE},
                  {prefix: 'file:', type: FILE}
              ]
            : [
                  {prefix: '', type: OUTPUT},
                  {prefix: 'env:', type: ENVIRONMENT},
                  {prefix: 'file:', type: FILE}
              ]

    for (let trial = 0; trial < 64; trial++) {
        const {uid, notation, before, after} = makeNotation(selector, pick)
        const target = pick(targets)
        const path = pick(['/', '/field/', '/FiLe/', '/CUSTOM_FIELD/'])
        const name = pick(['v1', 'day<2', 'total < 3'])
        const end = pick(['', '/Field/total', '/file/report'])
        const destination = `reports${path}${name}${end}`
        expectInput(`${notation}${before}>${after}${target.prefix}${destination}`, {
            uid,
            selector,
            notation,
            destination,
            destinationType: target.type,
            operationType: RETRIEVE
        })
    }
})

test.each(['field', 'custom_field', 'file'] as const)('preserves generated store lines for %s', selector => {
    const pick = seededChoices(0xc9287b03)
    for (let trial = 0; trial < 64; trial++) {
        const {uid, notation, before, after} = makeNotation(selector, pick)
        const source = pick(['draft', 'draft < ready /field/summary > final', '2026 < 2027 > 2025', 'env:SOURCE', 'file:./file/report.txt'])
        const quote = pick(['', '"', "'"])
        const destination = quote ? ` ${source} ` : source
        expectInput(`${notation}${before}<${after}${quote}${destination}${quote}`, {
            uid,
            selector,
            notation,
            destination,
            destinationType: VALUE,
            operationType: STORE
        })
    }
})
