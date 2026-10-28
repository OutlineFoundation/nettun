# nettun documentation site

A [Docusaurus](https://docusaurus.io) site; the pages are the Markdown files under
`docs/`. From the repository's dev shell (`nix develop`):

```sh
cd docs
npm install
npm start          # live preview on http://localhost:3000
npm run build      # static site in build/
```

`nix build .#docs` builds the same site in the sandbox (CI runs it); after changing
`package-lock.json` update `npmDepsHash` in `nix/packages.nix`.

The pages under `docs/system-effects/` describe, per platform, every change nettun
makes to a machine; AGENTS.md asks that they change in the same commit as the
platform adapter they describe.
