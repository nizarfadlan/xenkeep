export type Lang = 'en' | 'id';

type TerminalCommand = { bin: string; args: string };

interface Copy {
  title: string;
  description: string;
  skip: string;
  nav: {
    ariaLabel: string;
    docs: string;
    verify: string;
    github: string;
    theme: string;
    language: string;
    languageAria: string;
  };
  hero: {
    lines: [string, string];
    lede: string;
    quickstart: string;
    github: string;
    meta: string;
  };
  terminal: {
    label: string;
    caption: string;
    commands: TerminalCommand[];
  };
  strip: string;
  manages: {
    title: string;
    intro: string;
    items: { title: string; body: string }[];
  };
  packages: {
    title: string;
    intro: string;
    headers: [string, string, string, string];
    rows: { package: string; tag: string; targets: string; delivery: string }[];
  };
  verify: {
    title: string;
    intro: string;
    link: string;
    steps: { lead: string; body: string }[];
  };
  install: {
    title: string;
    intro: string;
    tablist: string;
    scriptTab: string;
    sourceTab: string;
    scriptComment: string;
    scriptCommand: string;
    scriptVersion: string;
    sourceComment: string;
    sourceCommand: string;
    copy: string;
    copied: string;
    note: string;
  };
  footer: {
    blurb: string;
    fine: string;
    documentation: string;
    quickstart: string;
    verify: string;
    github: string;
    downloads: string;
  };
}

const terminalCommands: TerminalCommand[] = [
  { bin: 'curl', args: ' -fsSL https://xenkeep.nizarfadlan.dev/install.sh | sh' },
  { bin: 'xenkeep', args: ' provision infra --acknowledge-custody' },
  { bin: 'xenkeep', args: ' provision idp' },
  { bin: 'xenkeep', args: ' provision oidc' },
  { bin: 'xenkeep', args: ' vm create app01' },
  { bin: 'xenkeep', args: ' ssh app01' },
];

export const copy: Record<Lang, Copy> = {
  en: {
    title: 'xenkeep: XCP-ng provisioning with secrets, SSO and DNS built in',
    description:
      'Provision XCP-ng VMs with OpenBao, Keycloak, DNS, encrypted backups and observability from one Rust CLI.',
    skip: 'Skip to content',
    nav: {
      ariaLabel: 'Main',
      docs: 'Docs',
      verify: 'Verify releases',
      github: 'GitHub',
      theme: 'Switch color theme',
      language: 'ID',
      languageAria: 'Bahasa Indonesia',
    },
    hero: {
      lines: ['Provision XCP-ng.', 'Keep the secrets.'],
      lede:
        'Provision XCP-ng VMs with OpenBao secrets, PKI and SSH CA, Keycloak OIDC, DNS, backups and observability from one Rust CLI.',
      quickstart: 'Read the quick start',
      github: 'View on GitHub',
      meta: 'CLI for Linux and macOS on x86_64 and aarch64, licensed Apache-2.0.',
    },
    terminal: {
      label: 'Terminal: provisioning with xenkeep',
      caption: 'One CLI from Xen Orchestra template to signed SSH certificate.',
      commands: terminalCommands,
    },
    strip:
      'Alpha software: xenkeep is not production-ready. Review the configuration, recovery plan, and security procedures before connecting it to real infrastructure.',
    manages: {
      title: 'What xenkeep manages',
      intro: 'One Rust CLI drives Xen Orchestra, OpenBao, Keycloak and the observability stack.',
      items: [
        {
          title: 'VM lifecycle',
          body: 'Create, enroll, list, and destroy VMs through Xen Orchestra, with DNS registration.',
        },
        {
          title: 'OpenBao secrets',
          body: 'Bootstrap Shamir or three-node Raft with Transit auto-unseal; manage KV, PKI, SSH CA, and AppRole.',
        },
        {
          title: 'Guest enrollment',
          body: 'Deliver a wrapped, single-use SecretID through cloud-init and run the OpenBao Agent on guests.',
        },
        {
          title: 'Identity and access',
          body: 'Manage Keycloak realms, clients, groups, and users; configure OIDC for OpenBao, XO, and Grafana; issue signed SSH certificates with <code>xenkeep ssh</code>.',
        },
        {
          title: 'Encrypted recovery',
          body: 'Create and restore age-encrypted, paired OpenBao Raft and PostgreSQL backups.',
        },
        {
          title: 'Observability',
          body: 'Ship allowlisted audit fields to Loki and provide Prometheus metrics and Grafana dashboards.',
        },
      ],
    },
    packages: {
      title: 'Two packages',
      intro: 'The CLI and guest binary have separate release streams so each can be pinned and updated independently.',
      headers: ['Package', 'Release tag', 'Targets', 'Delivery'],
      rows: [
        {
          package: 'xenkeep CLI',
          tag: 'vX.Y.Z',
          targets: 'Linux and macOS, x86_64 and aarch64',
          delivery: 'Operator machine; install with the script or a verified release archive.',
        },
        {
          package: 'xenkeep-guest',
          tag: 'guest-vX.Y.Z',
          targets: 'Static Linux musl, x86_64 and aarch64',
          delivery: 'Cloud-init installs the version pinned in <code>versions.lock.yaml</code>. Do not install it by hand.',
        },
      ],
    },
    verify: {
      title: 'Verify every download',
      intro: 'Each release archive ships with four independent checks.',
      link: 'Follow the verification guide',
      steps: [
        { lead: 'SHA-256 file', body: ' detects changed bytes.' },
        { lead: 'Cosign keyless bundle', body: ' proves the signing workflow identity.' },
        { lead: 'GitHub build provenance', body: ' ties the archive to its workflow run.' },
        { lead: 'SPDX SBOM', body: ' lists what was built in.' },
      ],
    },
    install: {
      title: 'Install in a minute',
      intro: 'Linux and macOS, x86_64 and aarch64.',
      tablist: 'Install method',
      scriptTab: 'Install script',
      sourceTab: 'From source',
      scriptComment: '# detects OS and arch, verifies the SHA-256, installs to /usr/local/bin',
      scriptCommand: 'curl -fsSL https://xenkeep.nizarfadlan.dev/install.sh | sh',
      scriptVersion: 'xenkeep version',
      sourceComment: '# stable Rust; builds the default branch',
      sourceCommand: 'cargo install --git https://github.com/nizarfadlan/xenkeep xenkeep-cli',
      copy: 'Copy',
      copied: 'Copied',
      note: 'On Linux, install the D-Bus runtime first (Debian 13: <code>libdbus-1-3</code>). Then follow the <a href="{quickstart}">quick start</a>.',
    },
    footer: {
      blurb: 'XCP-ng provisioning with OpenBao, Keycloak, DNS and encrypted backups. Apache-2.0.',
      fine: 'xenkeep is an independent project, not affiliated with or endorsed by Vates, OpenBao or Keycloak.',
      documentation: 'Documentation',
      quickstart: 'Quick start',
      verify: 'Verify releases',
      github: 'GitHub',
      downloads: 'Downloads',
    },
  },
  id: {
    title: 'xenkeep: penyiapan XCP-ng dengan rahasia, SSO, dan DNS terintegrasi',
    description:
      'Siapkan VM XCP-ng dengan OpenBao, Keycloak, DNS, cadangan terenkripsi, dan observabilitas melalui satu CLI Rust.',
    skip: 'Lewati ke konten',
    nav: {
      ariaLabel: 'Navigasi utama',
      docs: 'Dokumentasi',
      verify: 'Verifikasi rilis',
      github: 'GitHub',
      theme: 'Ganti tema warna',
      language: 'EN',
      languageAria: 'English',
    },
    hero: {
      lines: ['Siapkan XCP-ng.', 'Rahasia tetap aman.'],
      lede:
        'Siapkan VM XCP-ng dengan pengelolaan rahasia OpenBao, PKI dan SSH CA, Keycloak OIDC, DNS, cadangan, dan observabilitas melalui satu CLI Rust.',
      quickstart: 'Baca panduan mulai cepat',
      github: 'Lihat di GitHub',
      meta: 'CLI untuk Linux dan macOS pada x86_64 dan aarch64, berlisensi Apache-2.0.',
    },
    terminal: {
      label: 'Terminal: penyiapan dengan xenkeep',
      caption: 'Satu CLI dari templat Xen Orchestra hingga sertifikat SSH bertanda tangan.',
      commands: terminalCommands,
    },
    strip:
      'Perangkat lunak alfa: xenkeep masih dalam tahap alfa dan belum siap digunakan di lingkungan produksi. Tinjau konfigurasi, rencana pemulihan, dan prosedur keamanan sebelum menghubungkannya ke infrastruktur sungguhan.',
    manages: {
      title: 'Yang dikelola xenkeep',
      intro: 'Satu CLI Rust mengendalikan Xen Orchestra, OpenBao, Keycloak, dan tumpukan observabilitas.',
      items: [
        {
          title: 'Siklus hidup VM',
          body: 'Buat, daftarkan, tampilkan, dan hapus VM melalui Xen Orchestra, lengkap dengan pendaftaran DNS.',
        },
        {
          title: 'Pengelolaan rahasia OpenBao',
          body: 'Inisialisasi Shamir atau Raft tiga node dengan Transit auto-unseal; kelola KV, PKI, SSH CA, dan AppRole.',
        },
        {
          title: 'Pendaftaran guest',
          body: 'Kirim SecretID terbungkus yang hanya dapat digunakan sekali melalui cloud-init dan jalankan OpenBao Agent pada guest.',
        },
        {
          title: 'Identitas dan akses',
          body: 'Kelola realm, klien, grup, dan pengguna Keycloak; konfigurasikan OIDC untuk OpenBao, XO, dan Grafana; terbitkan sertifikat SSH bertanda tangan dengan <code>xenkeep ssh</code>.',
        },
        {
          title: 'Pemulihan terenkripsi',
          body: 'Buat dan pulihkan pasangan cadangan OpenBao Raft dan PostgreSQL yang dienkripsi dengan age.',
        },
        {
          title: 'Observabilitas',
          body: 'Kirim hanya kolom audit yang diizinkan ke Loki serta sediakan metrik Prometheus dan dasbor Grafana.',
        },
      ],
    },
    packages: {
      title: 'Dua paket',
      intro: 'CLI dan biner guest memiliki jalur rilis terpisah agar versinya dapat dikunci dan diperbarui secara independen.',
      headers: ['Paket', 'Tag rilis', 'Target', 'Cara pemasangan'],
      rows: [
        {
          package: 'CLI xenkeep',
          tag: 'vX.Y.Z',
          targets: 'Linux dan macOS, x86_64 dan aarch64',
          delivery: 'Mesin operator; instal dengan skrip atau arsip rilis yang telah diverifikasi.',
        },
        {
          package: 'xenkeep-guest',
          tag: 'guest-vX.Y.Z',
          targets: 'Linux musl statis, x86_64 dan aarch64',
          delivery: 'Cloud-init menginstal versi yang dikunci dalam <code>versions.lock.yaml</code>. Jangan menginstalnya secara manual.',
        },
      ],
    },
    verify: {
      title: 'Verifikasi setiap unduhan',
      intro: 'Setiap arsip rilis dilengkapi empat pemeriksaan independen.',
      link: 'Ikuti panduan verifikasi',
      steps: [
        { lead: 'Berkas SHA-256', body: ' mendeteksi perubahan byte.' },
        { lead: 'Bundel cosign tanpa kunci', body: ' membuktikan identitas alur kerja penanda tangan.' },
        { lead: 'Bukti asal-usul build GitHub', body: ' mengaitkan arsip dengan run alur kerjanya.' },
        { lead: 'SBOM SPDX', body: ' mencantumkan isi build.' },
      ],
    },
    install: {
      title: 'Instal dalam semenit',
      intro: 'Linux dan macOS, x86_64 dan aarch64.',
      tablist: 'Metode instalasi',
      scriptTab: 'Skrip instalasi',
      sourceTab: 'Dari sumber',
      scriptComment: '# mendeteksi OS dan arsitektur, memeriksa SHA-256, memasang ke /usr/local/bin',
      scriptCommand: 'curl -fsSL https://xenkeep.nizarfadlan.dev/install.sh | sh',
      scriptVersion: 'xenkeep version',
      sourceComment: '# Rust stabil; build dari cabang bawaan',
      sourceCommand: 'cargo install --git https://github.com/nizarfadlan/xenkeep xenkeep-cli',
      copy: 'Salin',
      copied: 'Tersalin',
      note: 'Pada Linux, instal runtime D-Bus terlebih dahulu (Debian 13: <code>libdbus-1-3</code>). Lalu ikuti <a href="{quickstart}">panduan mulai cepat</a>.',
    },
    footer: {
      blurb: 'Penyiapan XCP-ng dengan OpenBao, Keycloak, DNS, dan cadangan terenkripsi. Apache-2.0.',
      fine: 'xenkeep adalah proyek independen yang tidak berafiliasi dengan atau didukung oleh Vates, OpenBao, maupun Keycloak.',
      documentation: 'Dokumentasi',
      quickstart: 'Mulai cepat',
      verify: 'Verifikasi rilis',
      github: 'GitHub',
      downloads: 'Unduhan',
    },
  },
};

export const docs = (lang: Lang, path: string) => (lang === 'id' ? '/id' : '') + path;
