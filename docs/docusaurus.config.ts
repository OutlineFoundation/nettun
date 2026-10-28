import type {Config} from '@docusaurus/types';
import type * as Preset from '@docusaurus/preset-classic';
import {themes as prismThemes} from 'prism-react-renderer';

// Docs-only site: the pages under ./docs are served at the root. Build with
// `npm run build` (or `nix build .#docs`), preview with `npm run serve`.
const config: Config = {
  title: 'nettun',
  tagline: 'Transport-agnostic VPN tunnel plumbing, in Rust, callable from any language',
  url: 'https://nettun.example.org',
  baseUrl: '/',
  favicon: 'img/favicon.svg',
  onBrokenLinks: 'throw',
  i18n: {defaultLocale: 'en', locales: ['en']},
  markdown: {hooks: {onBrokenMarkdownLinks: 'throw'}},

  presets: [
    [
      'classic',
      {
        docs: {
          path: 'docs',
          routeBasePath: '/',
          sidebarPath: './sidebars.ts',
          showLastUpdateTime: false,
        },
        blog: false,
        theme: {customCss: './src/css/custom.css'},
      } satisfies Preset.Options,
    ],
  ],

  themeConfig: {
    colorMode: {respectPrefersColorScheme: true},
    navbar: {
      title: 'nettun',
      items: [
        {to: '/', label: 'Introduction', position: 'left', activeBaseRegex: '^/$'},
        {to: '/c-abi', label: 'C ABI', position: 'left'},
        {to: '/system-effects', label: 'System effects', position: 'left'},
      ],
    },
    footer: {
      style: 'dark',
      copyright: 'Apache-2.0. The Outline Authors.',
    },
    prism: {
      theme: prismThemes.github,
      darkTheme: prismThemes.dracula,
      additionalLanguages: ['rust', 'kotlin', 'toml'],
    },
    tableOfContents: {minHeadingLevel: 2, maxHeadingLevel: 3},
  } satisfies Preset.ThemeConfig,
};

export default config;
