import { defineConfig } from 'astro/config';
import starlight from '@astrojs/starlight';
import mermaid from 'astro-mermaid';

export default defineConfig({
	site: 'https://xenkeep.nizarfadlan.dev',
	integrations: [
		mermaid({ theme: 'neutral', autoTheme: true, enableLog: false }),
		starlight({
			title: 'xenkeep',
			logo: { light: './src/assets/logo-light.svg', dark: './src/assets/logo-dark.svg' },
			social: [{ icon: 'github', label: 'GitHub', href: 'https://github.com/nizarfadlan/xenkeep' }],
			editLink: { baseUrl: 'https://github.com/nizarfadlan/xenkeep/edit/main/site/' },
			customCss: [
				'@fontsource-variable/bricolage-grotesque/opsz.css',
				'@fontsource-variable/jetbrains-mono',
				'./src/styles/tokens.css',
				'./src/styles/starlight.css',
			],
			favicon: '/favicon.svg',
			lastUpdated: false,
			expressiveCode: {
				themes: ['github-dark-default', 'github-light-default'],
				styleOverrides: {
					borderRadius: '10px',
					codeFontFamily: "'JetBrains Mono Variable', ui-monospace, monospace",
				},
			},
			defaultLocale: 'root',
			locales: {
				root: { label: 'English', lang: 'en' },
				id: { label: 'Bahasa Indonesia', lang: 'id' },
			},
			sidebar: [
				{
					label: 'Getting started',
					translations: { id: 'Mulai' },
					items: [
						{ slug: 'getting-started/install', label: 'Install', translations: { id: 'Instalasi' } },
						{ slug: 'getting-started/quickstart', label: 'Quick start', translations: { id: 'Mulai cepat' } },
						{ slug: 'getting-started/laptop-lab', label: 'Laptop lab', translations: { id: 'Lab laptop' } },
					],
				},
				{
					label: 'Guides',
					translations: { id: 'Panduan' },
					items: [
						{ slug: 'guides/configuration', label: 'Configuration', translations: { id: 'Konfigurasi' } },
						{ slug: 'guides/operations', label: 'Operations', translations: { id: 'Operasi' } },
					],
				},
				{
					label: 'Reference',
					translations: { id: 'Referensi' },
					items: [
						{ slug: 'reference/architecture', label: 'Architecture', translations: { id: 'Arsitektur' } },
						{ slug: 'reference/security', label: 'Security', translations: { id: 'Keamanan' } },
						{ slug: 'reference/guest-binary', label: 'Guest binary', translations: { id: 'Biner tamu' } },
						{ slug: 'reference/versions-and-pins', label: 'Versions and pins', translations: { id: 'Versi dan pin' } },
						{ slug: 'reference/verifying-releases', label: 'Verify releases', translations: { id: 'Verifikasi rilis' } },
					],
				},
				{
					label: 'Contributing',
					translations: { id: 'Kontribusi' },
					items: [
						{ slug: 'contributing/development', label: 'Development', translations: { id: 'Pengembangan' } },
					],
				},
			],
		}),
	],
});
