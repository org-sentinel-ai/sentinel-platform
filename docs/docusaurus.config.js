// @ts-check
// Docusaurus config for the Sentinel docs site.
const { themes } = require("prism-react-renderer");

/** @type {import('@docusaurus/types').Config} */
const config = {
  title: "Sentinel",
  tagline: "Runtime supply-chain security for cloud workloads",
  favicon: "img/favicon.ico",

  url: "https://org-sentinel-ai.github.io",
  baseUrl: "/sentinel-platform/",

  organizationName: "org-sentinel-ai",
  projectName: "sentinel-platform",
  trailingSlash: false,

  // Treat broken anchors as warnings while content is still being written.
  onBrokenLinks: "warn",
  onBrokenMarkdownLinks: "warn",

  i18n: {
    defaultLocale: "en",
    locales: ["en"],
  },

  presets: [
    [
      "classic",
      /** @type {import('@docusaurus/preset-classic').Options} */
      ({
        docs: {
          sidebarPath: require.resolve("./sidebars.js"),
          routeBasePath: "/",
          editUrl:
            "https://github.com/org-sentinel-ai/sentinel-platform/tree/main/docs/",
        },
        blog: {
          showReadingTime: true,
          routeBasePath: "blog",
          postsPerPage: "ALL",
        },
        theme: {
          customCss: require.resolve("./src/css/custom.css"),
        },
      }),
    ],
  ],

  themeConfig:
    /** @type {import('@docusaurus/preset-classic').ThemeConfig} */
    ({
      navbar: {
        title: "Sentinel",
        items: [
          {
            type: "docSidebar",
            sidebarId: "tutorialSidebar",
            position: "left",
            label: "Docs",
          },
          {
            href: "https://github.com/org-sentinel-ai/sentinel-platform",
            label: "GitHub",
            position: "right",
          },
        ],
      },
      footer: {
        style: "dark",
        copyright: `Copyright © ${new Date().getFullYear()} Sentinel.  Apache-2.0 licensed.`,
      },
      prism: {
        theme: themes.github,
        darkTheme: themes.dracula,
        additionalLanguages: ["bash", "go", "json", "yaml", "rust", "python"],
      },
    }),
};

module.exports = config;
