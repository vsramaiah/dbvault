/* DBVault — Centralized SVG Icon Registry
 * Based on VaultNest brand iconography.
 */
(function (global) {
  'use strict';

  const ICONS = {
    // Brand mark: DBVault 3-tier faceted database cylinder with keyhole (Yellow / Aqua / Navy)
    brandShieldLarge: `<svg viewBox="0 0 512 512" width="46" height="46" fill="none" aria-hidden="true"><ellipse cx="256" cy="126" rx="142" ry="52" fill="#FCFA70"/><path d="M114 156 C114 185 178 208 256 208 C334 208 398 185 398 156 L398 254 C398 283 334 306 256 306 C178 306 114 283 114 254 Z" fill="#85CED1"/><path d="M114 284 C114 313 178 336 256 336 C334 336 398 313 398 284 L398 386 C398 415 334 438 256 438 C178 438 114 415 114 386 Z" fill="#394671"/><path d="M114 284 C114 313 178 336 256 336 L256 438 C178 438 114 415 114 386 Z" fill="#475688"/><circle cx="256" cy="346" r="24" fill="#FFFFFF"/><path d="M244 358 L268 358 L274 402 L238 402 Z" fill="#FFFFFF"/><circle cx="176" cy="242" r="11" fill="#FFFFFF"/><circle cx="214" cy="248" r="11" fill="#FFFFFF"/></svg>`,
    brandShieldHeader: `<svg viewBox="0 0 512 512" width="32" height="32" fill="none" aria-hidden="true"><ellipse cx="256" cy="126" rx="142" ry="52" fill="#FCFA70"/><path d="M114 156 C114 185 178 208 256 208 C334 208 398 185 398 156 L398 254 C398 283 334 306 256 306 C178 306 114 283 114 254 Z" fill="#85CED1"/><path d="M114 284 C114 313 178 336 256 336 C334 336 398 313 398 284 L398 386 C398 415 334 438 256 438 C178 438 114 415 114 386 Z" fill="#394671"/><path d="M114 284 C114 313 178 336 256 336 L256 438 C178 438 114 415 114 386 Z" fill="#475688"/><circle cx="256" cy="346" r="24" fill="#FFFFFF"/><path d="M244 358 L268 358 L274 402 L238 402 Z" fill="#FFFFFF"/><circle cx="176" cy="242" r="11" fill="#FFFFFF"/><circle cx="214" cy="248" r="11" fill="#FFFFFF"/></svg>`,

    // Status / UI icons
    shieldAlert: `<svg viewBox="0 0 24 24" width="18" height="18" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M12 2.8L20 6v6c0 4.8-3.4 8-8 9.2C7.4 20 4 16.8 4 12V6l8-3.2z"/><path d="M12 7.8v5"/><circle cx="12" cy="16" r="1" fill="currentColor" stroke="none"/></svg>`,
    lock: `<svg viewBox="0 0 24 24" width="18" height="18" fill="none" stroke="currentColor" stroke-width="2.1" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="4.5" y="10.5" width="15" height="10" rx="2"/><path d="M8 10.5V7.5a4 4 0 0 1 8 0v3"/><circle cx="12" cy="15.5" r="1.4" fill="currentColor" stroke="none"/></svg>`,
    user: `<svg viewBox="0 0 24 24" width="18" height="18" fill="none" stroke="currentColor" stroke-width="2.1" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="12" cy="8" r="4"/><path d="M4.5 20a7.5 7.5 0 0 1 15 0"/></svg>`,
    logout: `<svg viewBox="0 0 24 24" width="18" height="18" fill="none" stroke="currentColor" stroke-width="2.1" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M9 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h4"/><polyline points="16 17 21 12 16 7"/><line x1="21" y1="12" x2="9" y2="12"/></svg>`,
    search: `<svg viewBox="0 0 24 24" width="18" height="18" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="11" cy="11" r="7"/><path d="M20 20l-3.5-3.5"/></svg>`,
    eye: `<svg viewBox="0 0 24 24" width="18" height="18" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M2 12s4-7 10-7 10 7 10 7-4 7-10 7S2 12 2 12z"/><circle cx="12" cy="12" r="3"/></svg>`,
    eyeOff: `<svg viewBox="0 0 24 24" width="18" height="18" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M17.94 17.94A10.94 10.94 0 0 1 12 19c-6 0-10-7-10-7a21.8 21.8 0 0 1 5.06-5.94"/><path d="M9.9 4.24A10.94 10.94 0 0 1 12 5c6 0 10 7 10 7a21.8 21.8 0 0 1-3.17 4.49"/><path d="M14.12 14.12a3 3 0 0 1-4.24-4.24"/><line x1="2" y1="2" x2="22" y2="22"/></svg>`,
    generate: `<svg viewBox="0 0 24 24" width="18" height="18" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M21 12a9 9 0 1 1-3-6.7L21 8"/><path d="M21 3v5h-5"/></svg>`,
    copy: `<svg viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" stroke-width="2.1" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="8.5" y="3.5" width="11" height="14" rx="2"/><path d="M5 7v11.5a2 2 0 0 0 2 2h8.5"/></svg>`,
    duplicate: `<svg viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" stroke-width="2.1" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="8.5" y="3.5" width="11" height="14" rx="2"/><path d="M5 7v11.5a2 2 0 0 0 2 2h8.5"/><path d="M14 8v5M11.5 10.5h5"/></svg>`,
    check: `<svg viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" stroke-width="2.4" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M4.5 12.5L9.5 17.5L19.5 6.5"/></svg>`,
    edit: `<svg viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" stroke-width="2.1" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M10.5 20H20"/><path d="M15.8 4.2a2.2 2.2 0 0 1 3.1 3.1L8.5 17.7 4 19l1.3-4.5L15.8 4.2z"/></svg>`,
    trash: `<svg viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" stroke-width="2.1" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M4 6.5h16"/><path d="M9.5 6.5V4h5v2.5"/><path d="M6 6.5v12a2 2 0 0 0 2 2h8a2 2 0 0 0 2-2v-12"/></svg>`,
    star: `<svg viewBox="0 0 24 24" width="18" height="18" fill="none" stroke="currentColor" stroke-width="2.1" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><polygon points="12 3 14.9 8.9 21.4 9.8 16.7 14.4 17.8 20.9 12 17.8 6.2 20.9 7.3 14.4 2.6 9.8 9.1 8.9 12 3"/></svg>`,
    starFilled: `<svg viewBox="0 0 24 24" width="18" height="18" fill="currentColor" stroke="currentColor" stroke-width="1.6" stroke-linejoin="round" aria-hidden="true"><polygon points="12 3 14.9 8.9 21.4 9.8 16.7 14.4 17.8 20.9 12 17.8 6.2 20.9 7.3 14.4 2.6 9.8 9.1 8.9 12 3"/></svg>`,
    plus: `<svg viewBox="0 0 24 24" width="18" height="18" fill="none" stroke="currentColor" stroke-width="2.4" stroke-linecap="round" aria-hidden="true"><path d="M12 5v14M5 12h14"/></svg>`,
    chevronRight: `<svg viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" stroke-width="2.3" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><polyline points="9 6 15 12 9 18"/></svg>`,
    compactList: `<svg viewBox="0 0 24 24" width="15" height="15" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" aria-hidden="true"><path d="M4 6h16M4 10h16M4 14h16M4 18h16"/></svg>`,
    key: `<svg viewBox="0 0 24 24" width="18" height="18" fill="none" stroke="currentColor" stroke-width="2.1" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M10.8 10a4 4 0 1 0 0 4H14l1.5 2 1.5-2h1.5l1.5 2 2-2-2-4H10.8z"/><circle cx="7" cy="12" r="1.2" fill="currentColor" stroke="none"/></svg>`,
    network: `<svg viewBox="0 0 24 24" width="15" height="15" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="9" y="3" width="6" height="5" rx="1"/><rect x="3" y="16" width="6" height="5" rx="1"/><rect x="15" y="16" width="6" height="5" rx="1"/><path d="M12 8v4M6 16v-2a2 2 0 0 1 2-2h8a2 2 0 0 1 2 2v2"/></svg>`,
    heart: `<svg viewBox="0 0 24 24" width="14" height="14" fill="currentColor" stroke="none" aria-hidden="true"><path d="M12 20.6l-1.45-1.32C5.4 14.6 2 11.5 2 7.7 2 4.6 4.42 2.2 7.5 2.2c1.74 0 3.41.81 4.5 2.09 1.09-1.28 2.76-2.09 4.5-2.09 3.08 0 5.5 2.4 5.5 5.5 0 3.8-3.4 6.9-8.55 11.58L12 20.6z"/></svg>`,

    // DBA / Server / Team navigation icons
    database: `<svg viewBox="0 0 24 24" width="21" height="21" fill="none" stroke="currentColor" stroke-width="2.1" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><ellipse cx="12" cy="5.5" rx="8" ry="3"/><path d="M4 5.5v6.5c0 1.66 3.58 3 8 3s8-1.34 8-3V5.5"/><path d="M4 12v6.5c0 1.66 3.58 3 8 3s8-1.34 8-3V12"/></svg>`,
    server: `<svg viewBox="0 0 24 24" width="20" height="20" fill="none" stroke="currentColor" stroke-width="2.1" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="3" y="4" width="18" height="6.5" rx="1.8"/><rect x="3" y="13.5" width="18" height="6.5" rx="1.8"/><circle cx="7" cy="7.25" r="1" fill="currentColor" stroke="none"/><circle cx="7" cy="16.75" r="1" fill="currentColor" stroke="none"/></svg>`,
    users: `<svg viewBox="0 0 24 24" width="20" height="20" fill="none" stroke="currentColor" stroke-width="2.1" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="9" cy="8.5" r="3.5"/><path d="M2.5 19.5c0-3.2 2.9-5.5 6.5-5.5s6.5 2.3 6.5 5.5"/><circle cx="17.2" cy="9.5" r="2.6"/><path d="M17.5 14c2.4.4 4 2.1 4 4.5"/></svg>`,
    audit: `<svg viewBox="0 0 24 24" width="20" height="20" fill="none" stroke="currentColor" stroke-width="2.1" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M6 3h9l4 4v14H6V3z"/><path d="M14 3v5h5"/><path d="M9.5 12.5h6M9.5 16.5h4"/></svg>`,
    terminal: `<svg viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" stroke-width="2.1" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><polyline points="4 17 10 11 4 5"/><line x1="12" y1="19" x2="20" y2="19"/></svg>`,
    navSettings: `<svg viewBox="0 0 24 24" width="20" height="20" fill="none" stroke="currentColor" stroke-width="2.1" stroke-linejoin="round" aria-hidden="true"><path d="M10 3h4l.6 2.5a6.8 6.8 0 0 1 1.7 1l2.4-.9 2 3.5-1.9 1.6a6.8 6.8 0 0 1 0 2l1.9 1.6-2 3.5-2.4-.9a6.8 6.8 0 0 1-1.7 1L14 21h-4l-.6-2.5a6.8 6.8 0 0 1-1.7-1l-2.4.9-2-3.5 1.9-1.6a6.8 6.8 0 0 1 0-2L3.3 9.7l2-3.5 2.4.9a6.8 6.8 0 0 1 1.7-1L10 3z"/><circle cx="12" cy="12" r="3" fill="currentColor" stroke="none"/></svg>`
  };

  function hydrateIcons(root = document) {
    root.querySelectorAll('[data-icon]').forEach((el) => {
      const name = el.dataset.icon;
      if (ICONS[name]) {
        el.innerHTML = ICONS[name];
      }
    });
  }

  global.DBVaultIcons = {
    ...ICONS,
    hydrate: hydrateIcons
  };

  document.addEventListener('DOMContentLoaded', () => hydrateIcons(document));
})(window);
