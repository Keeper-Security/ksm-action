'use strict'

const {posix, win32} = require('node:path')
const {glob, globSync} = require('glob-modern')
const windows = process.platform === 'win32'

function scanOptions(pattern, {ignore, mark}) {
    const absolute = (windows ? win32 : posix).isAbsolute(pattern)
    // The loader's relative ignore did not apply to absolute paths with glob 7.
    const skipIgnore = absolute && ignore === 'node_modules/**/*'
    return {ignore: skipIgnore ? undefined : ignore, mark, nocase: false, windowsPathsNoEscape: windows}
}

function formatPaths(pattern, paths) {
    // The loader uses forward slashes and expects a stable match order.
    if (windows) {
        const root = win32.parse(pattern).root.replaceAll('\\', '/')
        const lowerRoot = root.toLowerCase()
        paths = paths.map(file => {
            const normalized = file.replaceAll('\\', '/')
            // Keep the case of the drive letter or UNC root for path.posix.relative().
            if (root.length > 1 && normalized.slice(0, root.length).toLowerCase() === lowerRoot) {
                return root + normalized.slice(root.length)
            }
            return normalized
        })
    }
    return paths.sort((left, right) => left.localeCompare(right, 'en'))
}

module.exports = function scan(pattern, options, callback) {
    glob(pattern, scanOptions(pattern, options)).then(
        paths => callback(null, formatPaths(pattern, paths)),
        error => callback(error)
    )
}

module.exports.sync = (pattern, options) => formatPaths(pattern, globSync(pattern, scanOptions(pattern, options)))
