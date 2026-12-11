# WebOps product site

The Astro homepage and Starlight guides build independently from the WebOps application.

## Local preview

With Node.js 22 and pnpm available, run the following from this directory:

```sh
pnpm install --frozen-lockfile
pnpm dev
```

Open the URL printed by Astro. The Chinese homepage is at `/`, the English homepage is at `/en/`, and their Starlight guides are at `/guide/` and `/en/guide/`.

## Static build

Run `pnpm build` to generate `dist/`. For the GitHub Pages project URL under `/WebOps/`, build with:

```sh
WEBOPS_PAGES_BASE=/WebOps pnpm build
```

The directory to upload as a GitHub Pages artifact is `site/dist` from the repository root.
