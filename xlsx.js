/* DBVault Native .xlsx (OOXML) Workbook Builder — Zero External Dependencies
 * Works in both Node.js (module.exports) and Browser (window.DBVaultXlsx).
 * Generates real .xlsx files with separate tabs, Vault Navy headers, zebra rows & frozen pane.
 */
(function (root) {
  'use strict';

  const CRC_TABLE = new Uint32Array(256);
  for (let i = 0; i < 256; i++) {
    let c = i;
    for (let k = 0; k < 8; k++) c = (c & 1) ? (0xEDB88320 ^ (c >>> 1)) : (c >>> 1);
    CRC_TABLE[i] = c >>> 0;
  }

  function crc32(bytes) {
    let crc = 0xFFFFFFFF;
    for (let i = 0; i < bytes.length; i++) {
      crc = CRC_TABLE[(crc ^ bytes[i]) & 0xFF] ^ (crc >>> 8);
    }
    return (crc ^ 0xFFFFFFFF) >>> 0;
  }

  const encoder = new TextEncoder();
  function utf8(str) { return encoder.encode(str); }

  function u16(arr, val) { arr.push(val & 0xFF, (val >>> 8) & 0xFF); }
  function u32(arr, val) { arr.push(val & 0xFF, (val >>> 8) & 0xFF, (val >>> 16) & 0xFF, (val >>> 24) & 0xFF); }

  function buildStoredZip(files) {
    const chunks = [];
    const central = [];
    let offset = 0;

    for (const file of files) {
      const nameBytes = utf8(file.name);
      const data = typeof file.data === 'string' ? utf8(file.data) : file.data;
      const crc = crc32(data);
      const size = data.length;

      const localHdr = [];
      u32(localHdr, 0x04034B50);
      u16(localHdr, 20);
      u16(localHdr, 0x0800);
      u16(localHdr, 0);
      u16(localHdr, 0);
      u16(localHdr, 0x5421);
      u32(localHdr, crc);
      u32(localHdr, size);
      u32(localHdr, size);
      u16(localHdr, nameBytes.length);
      u16(localHdr, 0);

      const lhBytes = new Uint8Array(localHdr);
      chunks.push(lhBytes, nameBytes, data);

      const cd = [];
      u32(cd, 0x02014B50);
      u16(cd, 20);
      u16(cd, 20);
      u16(cd, 0x0800);
      u16(cd, 0);
      u16(cd, 0);
      u16(cd, 0x5421);
      u32(cd, crc);
      u32(cd, size);
      u32(cd, size);
      u16(cd, nameBytes.length);
      u16(cd, 0);
      u16(cd, 0);
      u16(cd, 0);
      u16(cd, 0);
      u32(cd, 0);
      u32(cd, offset);
      central.push(new Uint8Array(cd), nameBytes);

      offset += lhBytes.length + nameBytes.length + size;
    }

    const cdStart = offset;
    let cdSize = 0;
    for (const c of central) cdSize += c.length;

    const eocd = [];
    u32(eocd, 0x06054B50);
    u16(eocd, 0);
    u16(eocd, 0);
    u16(eocd, files.length);
    u16(eocd, files.length);
    u32(eocd, cdSize);
    u32(eocd, cdStart);
    u16(eocd, 0);

    const allParts = [...chunks, ...central, new Uint8Array(eocd)];
    const total = allParts.reduce((s, p) => s + p.length, 0);
    const out = new Uint8Array(total);
    let pos = 0;
    for (const p of allParts) { out.set(p, pos); pos += p.length; }
    return out;
  }

  function xmlEsc(val) {
    let s = String(val ?? '');
    if (/^[=+\-@\t\r]/.test(s)) s = "'" + s;
    return s
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/[\u0000-\u0008\u000B\u000C\u000E-\u001F]/g, '');
  }

  function safeSheetName(name, used) {
    let base = String(name || 'Other').replace(/[\\/?*[\]:]/g, '').trim().slice(0, 31) || 'Other';
    let candidate = base;
    let n = 2;
    while (used.has(candidate.toLowerCase())) {
      const suffix = ` (${n++})`;
      candidate = base.slice(0, 31 - suffix.length) + suffix;
    }
    used.add(candidate.toLowerCase());
    return candidate;
  }

  function colRef(index) {
    let n = index + 1;
    let s = '';
    while (n > 0) {
      const rem = (n - 1) % 26;
      s = String.fromCharCode(65 + rem) + s;
      n = Math.floor((n - 1) / 26);
    }
    return s;
  }

  function buildSheetXml(headers, rows, sections = null) {
    const effectiveRows = sections
      ? sections.flatMap((sec) => sec.rows)
      : rows;

    const colsXml = headers.map((h, ci) => {
      let maxLen = String(h).length;
      for (const r of effectiveRows) {
        const len = String(r[ci] ?? '').length;
        if (len > maxLen) maxLen = len;
      }
      const width = Math.min(42, Math.max(12, maxLen + 3));
      return `<col min="${ci + 1}" max="${ci + 1}" width="${width}" customWidth="1"/>`;
    }).join('');

    const lastCol = colRef(headers.length - 1);
    const merges = [];
    let rowsXml = '';
    let rNum = 1;

    if (sections && sections.length > 0) {
      for (let si = 0; si < sections.length; si++) {
        const sec = sections[si];
        if (si > 0) {
          rowsXml += `<row r="${rNum}" ht="10" customHeight="1"/>`;
          rNum += 1;
        }
        rowsXml += `<row r="${rNum}" ht="22" customHeight="1"><c r="A${rNum}" s="3" t="inlineStr"><is><t xml:space="preserve">${xmlEsc(sec.title)}</t></is></c></row>`;
        merges.push(`<mergeCell ref="A${rNum}:${lastCol}${rNum}"/>`);
        rNum += 1;

        const hCells = headers.map((h, ci) =>
          `<c r="${colRef(ci)}${rNum}" s="1" t="inlineStr"><is><t>${xmlEsc(h)}</t></is></c>`
        ).join('');
        rowsXml += `<row r="${rNum}" ht="20" customHeight="1">${hCells}</row>`;
        rNum += 1;

        for (let ri = 0; ri < sec.rows.length; ri++) {
          const styleIdx = ri % 2 === 1 ? '2' : '0';
          const cells = headers.map((_, ci) => {
            const raw = sec.rows[ri][ci] ?? '';
            return `<c r="${colRef(ci)}${rNum}" s="${styleIdx}" t="inlineStr"><is><t xml:space="preserve">${xmlEsc(raw)}</t></is></c>`;
          }).join('');
          rowsXml += `<row r="${rNum}" ht="18" customHeight="1">${cells}</row>`;
          rNum += 1;
        }
      }
    } else {
      const headerCells = headers.map((h, ci) =>
        `<c r="${colRef(ci)}1" s="1" t="inlineStr"><is><t>${xmlEsc(h)}</t></is></c>`
      ).join('');
      rowsXml = `<row r="1" ht="22" customHeight="1">${headerCells}</row>`;
      for (let ri = 0; ri < rows.length; ri++) {
        const rn = ri + 2;
        const styleIdx = ri % 2 === 1 ? '2' : '0';
        const cells = headers.map((_, ci) => {
          const raw = rows[ri][ci] ?? '';
          return `<c r="${colRef(ci)}${rn}" s="${styleIdx}" t="inlineStr"><is><t xml:space="preserve">${xmlEsc(raw)}</t></is></c>`;
        }).join('');
        rowsXml += `<row r="${rn}" ht="18" customHeight="1">${cells}</row>`;
      }
    }

    const mergeXml = merges.length ? `<mergeCells count="${merges.length}">${merges.join('')}</mergeCells>` : '';
    const sheetViewsXml = sections
      ? `<sheetViews><sheetView workbookViewId="0"/></sheetViews>`
      : `<sheetViews><sheetView workbookViewId="0"><pane ySplit="1" topLeftCell="A2" activePane="bottomLeft" state="frozen"/></sheetView></sheetViews>`;

    return `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">
  ${sheetViewsXml}
  <cols>${colsXml}</cols>
  <sheetData>${rowsXml}</sheetData>
  ${mergeXml}
</worksheet>`;
  }

  function createXlsxBytes(sheets) {
    const usedNames = new Set();
    const normalized = sheets.map((sh) => ({
      name: safeSheetName(sh.name, usedNames),
      headers: sh.headers,
      rows: sh.rows || [],
      sections: sh.sections || null
    }));

    const contentTypes = `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">
  <Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>
  <Default Extension="xml" ContentType="application/xml"/>
  <Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>
  <Override PartName="/xl/styles.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.styles+xml"/>
  ${normalized.map((_, i) => `<Override PartName="/xl/worksheets/sheet${i + 1}.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>`).join('\n  ')}
</Types>`;

    const rootRels = `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/>
</Relationships>`;

    const wbXml = `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">
  <sheets>
    ${normalized.map((s, i) => `<sheet name="${xmlEsc(s.name)}" sheetId="${i + 1}" r:id="rId${i + 1}"/>`).join('\n    ')}
  </sheets>
</workbook>`;

    const wbRels = `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  ${normalized.map((_, i) => `<Relationship Id="rId${i + 1}" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet${i + 1}.xml"/>`).join('\n  ')}
  <Relationship Id="rId${normalized.length + 1}" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles" Target="styles.xml"/>
</Relationships>`;

    const stylesXml = `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<styleSheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">
  <fonts count="3">
    <font><sz val="10"/><color rgb="FF1E293B"/><name val="Calibri"/></font>
    <font><b/><sz val="10"/><color rgb="FFFFFFFF"/><name val="Calibri"/></font>
    <font><b/><sz val="11"/><color rgb="FF394671"/><name val="Calibri"/></font>
  </fonts>
  <fills count="5">
    <fill><patternFill patternType="none"/></fill>
    <fill><patternFill patternType="gray125"/></fill>
    <fill><patternFill patternType="solid"><fgColor rgb="FF394671"/></patternFill></fill>
    <fill><patternFill patternType="solid"><fgColor rgb="FFF5F7FA"/></patternFill></fill>
    <fill><patternFill patternType="solid"><fgColor rgb="FFD8F0F1"/></patternFill></fill>
  </fills>
  <borders count="2">
    <border><left/><right/><top/><bottom/><diagonal/></border>
    <border>
      <left style="thin"><color rgb="FFDCE3EE"/></left>
      <right style="thin"><color rgb="FFDCE3EE"/></right>
      <top style="thin"><color rgb="FFDCE3EE"/></top>
      <bottom style="thin"><color rgb="FFDCE3EE"/></bottom>
      <diagonal/>
    </border>
  </borders>
  <cellStyleXfs count="1"><xf numFmtId="0" fontId="0" fillId="0" borderId="0"/></cellStyleXfs>
  <cellXfs count="4">
    <xf numFmtId="0" fontId="0" fillId="0" borderId="1" applyBorder="1" applyFont="1" applyAlignment="1"><alignment vertical="center"/></xf>
    <xf numFmtId="0" fontId="1" fillId="2" borderId="1" applyBorder="1" applyFill="1" applyFont="1" applyAlignment="1"><alignment vertical="center"/></xf>
    <xf numFmtId="0" fontId="0" fillId="3" borderId="1" applyBorder="1" applyFill="1" applyFont="1" applyAlignment="1"><alignment vertical="center"/></xf>
    <xf numFmtId="0" fontId="2" fillId="4" borderId="1" applyBorder="1" applyFill="1" applyFont="1" applyAlignment="1"><alignment vertical="center"/></xf>
  </cellXfs>
</styleSheet>`;

    const files = [
      { name: '[Content_Types].xml', data: contentTypes },
      { name: '_rels/.rels', data: rootRels },
      { name: 'xl/workbook.xml', data: wbXml },
      { name: 'xl/_rels/workbook.xml.rels', data: wbRels },
      { name: 'xl/styles.xml', data: stylesXml },
      ...normalized.map((s, i) => ({
        name: `xl/worksheets/sheet${i + 1}.xml`,
        data: buildSheetXml(s.headers, s.rows, s.sections)
      }))
    ];

    return buildStoredZip(files);
  }

  if (typeof module !== 'undefined' && module.exports) {
    module.exports = { createXlsxBytes };
  } else {
    root.DBVaultXlsx = { createXlsxBytes };
  }
})(typeof window !== 'undefined' ? window : globalThis);
