// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Siperal Bilisim LTD
// Additional terms under AGPL section 7(b) apply: see NOTICE.
import type { Lang } from "./lang";

/**
 * Translates what the hub sends. The hub's API speaks English (agents and
 * scripts use it too), so its messages are translated on their way to the
 * browser. A text without a translation, for example from a newer hub or from
 * the operating system, is shown as it is.
 */

type Rule = [RegExp, (...groups: string[]) => string];

/** Wraps an error: "syft: checksum: GET ...". The rest is translated too. */
const inner = (s: string) => translate(s);

const RULES: Rule[] = [
  // collector/internal/hub
  [/^invalid or missing token$/, () => "geçersiz veya eksik belirteç"],
  [/^hub queue full$/, () => "hub kuyruğu dolu"],
  [
    /^hub queue full, retry later$/,
    () => "hub kuyruğu dolu, daha sonra yeniden deneyin",
  ],
  [
    /^one or more sources failed$/,
    () => "bir veya daha fazla kaynak başarısız oldu",
  ],
  [
    /^interrupted by hub restart$/,
    () => "hub yeniden başlatıldığı için yarıda kaldı",
  ],
  [/^device id too long$/, () => "cihaz kimliği çok uzun"],
  [/^empty upload$/, () => "yüklenen dosya boş"],
  [
    /^SBOM imports need a device name$/,
    () => "SBOM içe aktarmak için cihaz adı gerekir",
  ],
  [/^file is not valid JSON$/, () => "dosya geçerli bir JSON değil"],
  [
    /^AD import must be a BloodHound\/RustHound \.zip or \.json$/,
    () =>
      "AD içe aktarma dosyası bir BloodHound/RustHound .zip veya .json olmalı",
  ],
  [/^unknown import type (.+)$/, (t) => `bilinmeyen içe aktarma türü: ${t}`],
  [
    /^bundle without valid host\.json: ([^]+)$/,
    (e) => `pakette geçerli bir host.json yok: ${inner(e)}`,
  ],
  [
    /^bundle is not gzip: ([^]+)$/,
    (e) => `paket gzip biçiminde değil: ${inner(e)}`,
  ],
  [
    /^file exceeds (\d+) bytes$/,
    (n) => `dosya izin verilen boyutu aşıyor (${n} bayt)`,
  ],
  [/^archive contains too many files$/, () => "arşivde çok fazla dosya var"],
  [
    /^archive is too large when extracted$/,
    () => "arşiv açıldığında izin verilen boyutu aşıyor",
  ],
  [
    /^an installation of this tool is already running$/,
    () => "bu araç için zaten bir kurulum sürüyor",
  ],
  [
    /^wait for the running installation to finish$/,
    () => "süren kurulumun bitmesini bekleyin",
  ],
  [
    /^last update failed: ([^]+)$/,
    (e) => `son güncelleme başarısız oldu: ${inner(e)}`,
  ],
  [/^unknown tool (.+)$/, (t) => `bilinmeyen araç: ${t}`],
  [/^unknown platform (.+)$/, (p) => `bilinmeyen platform: ${p}`],
  [/^no such tool file$/, () => "böyle bir araç dosyası yok"],
  [
    /^checksum mismatch: expected (\S+), uploaded file is (\S+)$/,
    (want, got) =>
      `sağlama toplamı uyuşmuyor: beklenen ${want}, yüklenen dosya ${got}`,
  ],
  [
    /^([^]+) \(upload the release file exactly as the vendor publishes it\)$/,
    (e) =>
      `${inner(e)} (sürüm dosyasını üreticinin yayımladığı haliyle yükleyin)`,
  ],
  // collector/pkg/tools
  [/^invalid version (.+)$/, (v) => `geçersiz sürüm: ${v}`],
  [
    /^(.+) is installed (?:by each agent from its OS package repository|from the OS package repository on each agent)$/,
    (t) => `${t}: her ajan bunu kendi işletim sistemi paket deposundan kurar`,
  ],
  [
    /^(.+) is not available for (.+)$/,
    (t, p) => `${t} şu platform için mevcut değil: ${p}`,
  ],
  [/^(.+) has no release repository$/, (t) => `${t}: sürüm deposu yok`],
  [
    /^(\S+): cannot find the latest release \(ended at (.+)\)$/,
    (t, u) => `${t}: en son sürüm bulunamadı (varılan adres: ${u})`,
  ],
  [
    /^(\S+): (.+) is not listed in the vendor checksums$/,
    (t, f) => `${t}: ${f} üreticinin sağlama toplamı listesinde yok`,
  ],
  [
    /^(\S+): unreadable checksum file for (.+)$/,
    (t, f) => `${t}: sağlama toplamı dosyası okunamadı: ${f}`,
  ],
  [
    /^(\S+): checksum mismatch for (.+): vendor (\S+), downloaded (\S+)$/,
    (t, f, want, got) =>
      `${t}: ${f} için sağlama toplamı uyuşmuyor: üretici ${want}, indirilen ${got}`,
  ],
  [
    /^checksum mismatch: index (\S+), downloaded (\S+)$/,
    (want, got) => `sağlama toplamı uyuşmuyor: dizin ${want}, indirilen ${got}`,
  ],
  [/^checksums?: ([^]+)$/, (e) => `sağlama toplamı: ${inner(e)}`],
  [/^unexpected archive path (.+)$/, (p) => `beklenmeyen arşiv yolu: ${p}`],
  [/^no sha256 checksum$/, () => "SHA-256 sağlama toplamı yok"],
  [/^grype db index: ([^]+)$/, (e) => `grype veritabanı dizini: ${inner(e)}`],
  [/^grype db: ([^]+)$/, (e) => `grype veritabanı: ${inner(e)}`],
  [
    /^(.+) is larger than (\d+) bytes$/,
    (f, n) =>
      `${f === "file" ? "dosya" : f} izin verilen boyutu aşıyor (${n} bayt)`,
  ],
  [/^unknown format (.+)$/, (f) => `bilinmeyen biçim: ${f}`],
  [
    /^not a (gzip|zip) archive: ([^]+)$/,
    (f, e) => `${f} arşivi değil: ${inner(e)}`,
  ],
  [/^(\S+) not found in archive$/, (f) => `arşivde bulunamadı: ${f}`],
  // collector/internal/ingest and its sources
  [/^graph db inactive$/, () => "graf veritabanı etkin değil"],
  [/^no input$/, () => "girdi yok"],
  [
    /^an SBOM must belong to a device \(host\.json missing\)$/,
    () => "SBOM bir cihaza ait olmalı (host.json eksik)",
  ],
  [/^missing id\/hostname$/, () => "kimlik/host adı eksik"],
  [/^device upsert: ([^]+)$/, (e) => `cihaz kaydedilemedi: ${inner(e)}`],
  [
    /^invalid JSON \/ not a BloodHound export: ([^]+)$/,
    (e) => `geçersiz JSON / BloodHound dışa aktarımı değil: ${inner(e)}`,
  ],
  [/^graph db session required$/, () => "graf veritabanı oturumu gerekli"],
  [
    /^hosts=(\d+) services=(\d+) skipped=(\d+)$/,
    (h, s, k) => `host: ${h}, servis: ${s}, atlanan: ${k}`,
  ],
  [
    /^computer-device=(\d+) computer-host=(\d+) host-device=(\d+)$/,
    (cd, ch, hd) =>
      `bilgisayar-cihaz: ${cd}, bilgisayar-host: ${ch}, host-cihaz: ${hd}`,
  ],
  [/^matches=(\d+)$/, (n) => `eşleşme: ${n}`],
  // "<tool or file>: <error>", last so that the rules above win
  [/^([^]+?): ([^]+)$/, (t, e) => `${t}: ${inner(e)}`],
];

function translate(s: string): string {
  for (const [re, fn] of RULES) {
    const m = re.exec(s);
    if (m) return fn(...m.slice(1));
  }
  return s;
}

/** Catalog texts by tool name (collector/pkg/tools/catalog.go). */
const CATALOG: Record<
  string,
  { title?: string; description: string; license?: string; note?: string }
> = {
  syft: {
    description:
      "Ajanın dosya sisteminden yazılım malzeme listesi (SBOM) üretir.",
  },
  grype: {
    description:
      "SBOM'u bilinen zafiyetlerle eşleştirir (KEV ve EPSS verileriyle).",
  },
  "grype-db": {
    title: "Grype zafiyet veritabanı",
    description:
      "Grype'ın eşleştirmede kullandığı çevrimdışı zafiyet veritabanı. Ajanlar bunu içe aktarır; internet erişimine ihtiyaç duymazlar.",
    license: "Güvenlik duyurusu verileri, üretici koşulları",
    note: "Yaklaşık 250 MB. Düzenli olarak yenileyin: bulgular ancak bu veritabanı kadar günceldir.",
  },
  rusthound: {
    description:
      "LDAP üzerinden Active Directory nesnelerini, ACL'leri ve oturumları toplar (BloodHound CE biçimi).",
    note: "Ajanın rusthound ayarlarında etki alanı kimlik bilgileri gerekir.",
  },
  peass: {
    description:
      "Yerel sistemi yetki yükseltme yolları, zayıf izinler ve açığa çıkmış kimlik bilgileri açısından denetler.",
    note: "Uç nokta koruması bu betikleri sıklıkla işaretler: ajanlarda izin verin veya peass'i collect ayarından çıkarın.",
  },
  nmap: {
    description:
      "Ajanın ağlarındaki hostları, açık portları, servis sürümlerini ve işletim sistemlerini keşfeder.",
    note: "Her ajan bunu kendi işletim sistemi paket deposundan kurar (dnf, apt, zypper, apk, pacman veya brew); kurum içi yansı (mirror) ile de çalışır. Windows'ta Nmap'i Npcap ile birlikte nmap.org adresinden kurun.",
  },
};

type Json = Record<string, unknown>;
const list = (v: unknown) => (Array.isArray(v) ? (v as Json[]) : []);

/** Translates a JSON answer of the hub; anything else is returned unchanged. */
export function localizeHub(lang: Lang, body: string): string {
  if (lang !== "tr") return body;
  let j: Json;
  try {
    j = JSON.parse(body) as Json;
  } catch {
    return body;
  }
  if (!j || typeof j !== "object") return body;

  const text = (o: Json, key: string) => {
    if (typeof o[key] === "string") o[key] = translate(o[key]);
  };
  text(j, "error");
  for (const job of list(j.jobs)) {
    text(job, "error");
    for (const r of list((job.summary as Json | undefined)?.results))
      text(r, "detail");
  }
  for (const state of Object.values((j.installed as Json | undefined) ?? {}))
    text(state as Json, "error");
  for (const tool of list(j.catalog)) {
    const known = CATALOG[String(tool.name)];
    if (!known) continue;
    Object.assign(tool, known);
    const files = (tool.files ?? {}) as Json;
    if (typeof files.any === "string")
      files.any = files.any.replace(
        "(the file named in latest.json)",
        "(latest.json içinde adı geçen dosya)",
      );
  }
  return JSON.stringify(j);
}
