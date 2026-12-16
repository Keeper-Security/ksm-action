import {expect, test} from '@jest/globals'
import fs from 'node:fs'
import {createRequire} from 'node:module'
import os from 'node:os'
import path from 'node:path'
import {compileFunction} from 'node:vm'

type ScanOptions = {ignore: string; mark?: boolean}
type AssetGlob = {
    (pattern: string, options: ScanOptions, callback: (error: Error | null, files: string[]) => void): void
    sync: (pattern: string, options: ScanOptions) => string[]
}
type ModernGlob = {
    glob: (pattern: string, options: object) => Promise<string[]>
    globSync: (pattern: string, options: object) => string[]
}

const nodeRequire = createRequire(__filename)
const requireFromAdapter = createRequire(nodeRequire.resolve('glob'))
const modern = requireFromAdapter('glob-modern') as ModernGlob
const adapterSource = path.join(__dirname, '../tools/dependency-compat/asset-relocator-glob/index.cjs')
const loadAdapter = compileFunction(fs.readFileSync(adapterSource, 'utf8'), ['require', 'module', 'process'], {filename: adapterSource})

test.each(['c:/', '//Server/Share/'])('keeps Windows path case for the %s volume', async root => {
    const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'ksm-asset-glob-'))

    try {
        const windows = path.win32
        const cwd = windows.join(root, 'workspace')
        const plugins = path.join(directory, 'workspace', 'plugins')
        fs.mkdirSync(plugins, {recursive: true})
        for (const name of ['second.js', 'UPPER.JS', 'first.js']) {
            fs.writeFileSync(path.join(plugins, name), '')
        }

        function localPath(filename: string): string {
            return path.join(directory, ...windows.relative(root, filename).split('\\'))
        }

        const mockFs = {
            readdirSync: (filename: string) => fs.readdirSync(localPath(filename), {withFileTypes: true}),
            readdir: (filename: string, options: {withFileTypes: true}, callback: (error: NodeJS.ErrnoException | null, files: fs.Dirent[]) => void) =>
                fs.readdir(localPath(filename), options, callback),
            lstatSync: (filename: string) => fs.lstatSync(localPath(filename)),
            promises: {
                lstat: (filename: string) => fs.promises.lstat(localPath(filename)),
                readdir: (filename: string) => fs.promises.readdir(localPath(filename), {withFileTypes: true})
            }
        }
        const scanContext = {cwd, platform: 'win32', fs: mockFs}
        const globModule = {
            glob: (pattern: string, options: object) => modern.glob(pattern, {...options, ...scanContext}),
            globSync: (pattern: string, options: object) => modern.globSync(pattern, {...options, ...scanContext})
        }
        const module = {exports: {} as AssetGlob}
        loadAdapter((name: string) => (name === 'glob-modern' ? globModule : nodeRequire(name)), module, {platform: 'win32'})

        const pattern = windows.join(cwd, 'plugins', '*.js')
        const options = {ignore: 'node_modules/**/*', mark: true}
        const expected = ['first.js', 'second.js'].map(name => `${root}workspace/plugins/${name}`)
        expect(module.exports.sync(pattern, options)).toEqual(expected)
        const files = await new Promise<string[]>((resolve, reject) => {
            module.exports(pattern, options, (error, matches) => (error ? reject(error) : resolve(matches)))
        })
        expect(files).toEqual(expected)
    } finally {
        fs.rmSync(directory, {recursive: true, force: true})
    }
})
