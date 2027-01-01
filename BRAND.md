# DBVault — Brand Guidelines

Official brand identity reference for **DBVault Cloud** (**v1.0.0**), built by **VISIRA**.

---

## 1. Name & Positioning
- **App Name:** `DBVault`
- **Creator Credit:** `Built by VISIRA`
- **Version:** `v1.0.0`
- **Tagline / Subtitle:** `Cloud Edition · Zero-Knowledge Team DBA Vault`
- **Personality:** Clean, crisp, trustworthy, DBA-focused, zero clutter.

---

## 2. Logo & App Icon
- **Primary mark:** [`icons/icon.svg`](icons/icon.svg) (used in the login hero, Vault Navy header, Settings About card, and favicon).
- **Shape:** 3-tier stacked database cylinder with flat geometric bands and a centered white keyhole mark — zero gradients, zero shadows.
- **Colors:**
  - **Top disc:** Vault Yellow (`#FCFA70`)
  - **Middle band:** Vault Aqua (`#85CED1`) with two white indicator dots
  - **Bottom band:** Vault Navy (`#394671` / `#475688` left facet) with centered white keyhole
- **Icon background:** Off-White Canvas (`#F5F7FA`).
- **PWA icons:** `icons/icon-192.png` and `icons/icon-512.png` (generated from `icons/icon.svg`).

---

## 3. Color Palette

### Core Brand Colors
| Name | Hex | Role |
|---|---|---|
| **Vault Navy** | `#394671` | Main header, Server Detail header, primary buttons, headings |
| **Vault Aqua** | `#85CED1` | Focus rings, engine badge on detail header, **Server Credentials** card tint, DBA role pill |
| **Vault Yellow** | `#FCFA70` | Environment pill on detail header, **Database Connection** card tint, Admin role pill, pin highlight |

### Neutral Surfaces
| Name | Hex | Role |
|---|---|---|
| **Pure White** | `#FFFFFF` | Cards, modals, active tab pill |
| **Off-White Canvas** | `#F5F7FA` | Rising app surface, logo tile background, `theme_color` |
| **Field Surface** | `#F1F4F8` | Inputs, grouped info rows |

### Environment Badges & Group Headers (Servers Grid)
| Environment | Group Header Tint | Badge Background | Badge Text |
|---|---|---|---|
| **PROD** (Production) | `rgba(185, 28, 28, 0.10)` | `rgba(185, 28, 28, 0.14)` | `#B91C1C` (deep crimson) |
| **UAT** | `rgba(245, 166, 35, 0.12)` | `rgba(245, 166, 35, 0.16)` | `#B26A00` (amber) |
| **TESTING** | `rgba(108, 76, 184, 0.09)` | `#EFEBFB` | `#5B3FA6` (purple) |
| **DEV** | `rgba(133, 206, 209, 0.20)` | `rgba(133, 206, 209, 0.24)` | `#166B70` (dark teal) |
| **DR** | `rgba(29, 78, 216, 0.09)` | `rgba(29, 78, 216, 0.13)` | `#1D4ED8` (royal blue) |
| **OTHER** | `rgba(87, 83, 78, 0.10)` | `rgba(87, 83, 78, 0.14)` | `#57534E` (warm stone gray) |

### DB Engine Pills (Server Cards)
| Engine | Background | Text |
|---|---|---|
| **MSSQL** | `#E3EEFC` | `#1D4ED8` |
| **MySQL** | `#DCF4F6` | `#0E7490` |
| **MariaDB** | `#FEF3DC` | `#A16207` |
| **Postgres** | `#E5E9FA` | `#3730A3` |
| **Oracle** | `#FDEAEA` | `#B91C1C` |
| **IRIS** | `#EFE8FC` | `#6D28D9` |
| **MongoDB** | `#E3F6EA` | `#15803D` |
| **Redis** | `#FDECE4` | `#C2410C` |
| **Other** | `#EEF2F6` | `#475569` |

---

## 4. Typography (Self-Hosted, Zero External Requests)
- **IBM Plex Sans** (`fonts/ibm-plex-sans-latin.woff2`, weights `400–700`) — Headings, labels, buttons, tabs, body text, notes.
- **IBM Plex Mono** (`fonts/ibm-plex-mono-{400,500,600,700}.woff2`, weights `400–700`) — Numbers, IPs/hosts, ports, versions, login counts, credentials, timestamps (`tabular-nums`).
- **Max weight:** `700` (avoid `800`/`900` to prevent synthetic faux-bolding).
- **Date & Time format:** 24-hour local format — `DD/MM/YYYY, HH:MM:SS`.

---

## 5. Header Layout
- **Left:** DBVault logo + **User Name** (`17px`, weight `700`) with compact **Role** pill (`ADMIN` / `DBA` / `VIEWER`) directly underneath.
- **Center:** Navigation pill bar (`Servers`, `Team`, `Audit`, `Settings`).
- **Right:** Manual **Lock** button only *(Sign Out lives in the Settings tab)*.
