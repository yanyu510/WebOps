import { defineConfig } from 'astro/config';
import starlight from '@astrojs/starlight';

export default defineConfig({
  site: 'https://yanyu510.github.io',
  base: process.env.WEBOPS_PAGES_BASE || '/',
  trailingSlash: 'always',
  integrations: [
    starlight({
      title: 'WebOps',
      favicon: '/favicon.svg',
      defaultLocale: 'root',
      locales: {
        root: { label: '简体中文', lang: 'zh-CN' },
        en: { label: 'English', lang: 'en' },
      },
      social: [{ icon: 'github', label: 'GitHub', href: 'https://github.com/yanyu510/WebOps' }],
      customCss: ['./src/styles/docs.css'],
      sidebar: [
        {
          label: '入门',
          translations: { en: 'Getting started' },
          items: ['guide', 'guide/hosts'],
        },
        {
          label: '使用指南',
          translations: { en: 'User guides' },
          items: ['guide/terminal', 'guide/ai-ops', 'guide/files', 'guide/monitoring', 'guide/network', 'guide/netdebug', 'guide/middleware'],
        },
      ],
    }),
  ],
});
