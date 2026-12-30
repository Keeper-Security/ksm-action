# Asset relocator glob adapter

Use this adapter only with `@vercel/webpack-asset-relocator-loader@1.11.0`.
The adapter uses `glob@15.0.20` for case-sensitive scans.
It supports synchronous scans, callback scans, and the `mark` option.
The relative `node_modules/**/*` filter does not apply to absolute scans.
It returns sorted paths with forward slashes and keeps the case of Windows volume names.
It does not implement the full `glob@7` API.

Run `npm ci --ignore-scripts` and `npm run all` when you update the loader.
This package must remain outside the action runtime bundle.
