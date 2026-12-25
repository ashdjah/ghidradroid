/**
 * Exact-match signatures for known Android Trojan droppers.
 *
 * Every record is an indicator published in a public technical report about
 * real dropper samples: dropper package names, C2 / dropper-server hosts and
 * URLs, payload download URLs, and SHA-256 hashes of dropper APKs (plus a few
 * second-stage payload hashes from the same reports). Values are copied from
 * the reports (defanged brackets removed, hashes lower-cased) and matched
 * one-to-one. There is no heuristic scoring, substring search or fuzzy
 * matching here. This is a small, sourced list, not an antivirus database.
 *
 * The list is deliberately limited to exact indicators, so it does not detect
 * new or repackaged droppers. A match is strong evidence, not an antivirus
 * verdict. See docs/DROPPER_SIGNATURES.md for the sources and maintenance
 * rules.
 */

import type { Locale } from '../i18n/locale';
import type { ScanSeverity } from './scan-rules';

export type DropperIndicatorKind = 'sha256' | 'package' | 'host' | 'url';

export type DropperRole =
  | 'sample-hash'
  | 'payload-hash'
  | 'dropper-package'
  | 'c2-host'
  | 'c2-url'
  | 'dropper-server'
  | 'payload-url'
  | 'payload-host';

export interface DropperSource {
  label: string;
  url: string;
}

/** Public technical reports the indicator values were taken from. */
export const DROPPER_SOURCES = {
  threatfabric2021: {
    label: 'ThreatFabric, "Deceive the Heavens to Cross the sea" (Nov 2021)',
    url: 'https://www.threatfabric.com/blogs/google-play-droppers',
  },
  trendmicro2022: {
    label: 'Trend Micro, "Examining New DawDropper Banking Dropper and DaaS on the Dark Web" (Jul 2022)',
    url: 'https://www.trendmicro.com/en/research/22/g/examining-new-dawdropper-banking-dropper-and-daas-on-the-dark-we.html',
  },
  ncc2022: {
    label: 'NCC Group, "SharkBot: a new generation Android banking Trojan being distributed on Google Play Store" (Mar 2022)',
    url: 'https://www.nccgroup.com/research/sharkbot-a-new-generation-android-banking-trojan-being-distributed-on-google-play-store/',
  },
  checkpoint2020: {
    label: 'Check Point Research, "New Joker variant hits Google Play with an old trick" (Jul 2020)',
    url: 'https://research.checkpoint.com/2020/new-joker-variant-hits-google-play-with-an-old-trick',
  },
  cleafy2021: {
    label: 'Cleafy Labs, "TeaBot, a new Android malware targeting banks in Europe" (May 2021)',
    url: 'https://www.cleafy.com/cleafy-labs/teabot',
  },
  cleafy2022: {
    label: 'Cleafy Labs, "TeaBot is now spreading across the globe" (Mar 2022)',
    url: 'https://www.cleafy.com/cleafy-labs/teabot-is-now-spreading-across-the-globe',
  },
  cleafy2024: {
    label: 'Cleafy Labs, "A stealthy threat uncovered: TeaBot on Google Play Store" (Feb 2024)',
    url: 'https://www.cleafy.com/cleafy-labs/a-stealthy-threat-uncovered-teabot-on-google-play-store',
  },
  zscaler2024: {
    label: 'Zscaler ThreatLabz, "Anatsa Campaign Technical Analysis" (May 2024)',
    url: 'https://www.zscaler.com/blogs/security-research/technical-analysis-anatsa-campaigns-android-banking-malware-active-google',
  },
  zscaler2025: {
    label: 'Zscaler ThreatLabz, "Android document readers and deception: tracking the latest updates of Anatsa" (Aug 2025)',
    url: 'https://www.zscaler.com/blogs/security-research/android-document-readers-and-deception-tracking-latest-updates-anatsa',
  },
  kaspersky2024: {
    label: 'Kaspersky Securelist, "Necro Trojan infiltrates Google Play and Spotify and WhatsApp mods" (Sep 2024)',
    url: 'https://securelist.com/necro-trojan-is-back-on-google-play/113881/',
  },
  cyble2025: {
    label: 'Cyble, "TsarBot Trojan Hits 750+ Banking & Crypto Apps" (Mar 2025)',
    url: 'https://cyble.com/blog/tsarbot-using-overlay-attacks-targeting-bfsi-sector',
  },
} as const satisfies Record<string, DropperSource>;

export type DropperSourceId = keyof typeof DROPPER_SOURCES;

export interface DropperSignature {
  /** Malware family or delivery operation named in the report. */
  family: string;
  kind: DropperIndicatorKind;
  /** Normalized indicator value: lower-case package/host/hash, URL without trailing slash. */
  value: string;
  role: DropperRole;
  source: DropperSourceId;
}

/** Every signature match is treated as a critical finding by the scanner. */
export const DROPPER_SIGNATURE_SEVERITY: ScanSeverity = 'critical';

export const DROPPER_ROLE_LABELS: Record<DropperRole, { tr: string; en: string }> = {
  'sample-hash': { tr: 'dropper APK SHA-256', en: 'dropper APK SHA-256' },
  'payload-hash': { tr: 'ikinci aşama yük SHA-256', en: 'second-stage payload SHA-256' },
  'dropper-package': { tr: 'dropper paket adı', en: 'dropper package name' },
  'c2-host': { tr: 'C2 sunucusu', en: 'C2 server' },
  'c2-url': { tr: 'C2 adresi', en: 'C2 URL' },
  'dropper-server': { tr: 'dropper sunucusu', en: 'dropper server' },
  'payload-url': { tr: 'yük indirme adresi', en: 'payload download URL' },
  'payload-host': { tr: 'yük dağıtım sunucusu', en: 'payload distribution host' },
};

export function dropperRoleLabel(role: DropperRole, locale: Locale): string {
  return DROPPER_ROLE_LABELS[role][locale];
}

const ANATSA = 'Anatsa (TeaBot)';
const BRUNHILDA = 'Brunhilda';
const GYMDROP = 'Gymdrop';
const DAW = 'DawDropper';
const DAW_OCTO = 'DawDropper / Octo';
const DAW_ERMAC = 'DawDropper / Ermac';
const DAW_HYDRA = 'DawDropper / Hydra';
const SHARKBOT = 'SharkBot';
const JOKER = 'Joker';
const TSARBOT = 'TsarBot';
const NECRO = 'Necro';

function packages(family: string, source: DropperSourceId, values: readonly string[], role: DropperRole = 'dropper-package'): DropperSignature[] {
  return values.map((value) => ({ family, kind: 'package', value: value.toLowerCase(), role, source }));
}

function hashes(family: string, source: DropperSourceId, values: readonly string[], role: DropperRole = 'sample-hash'): DropperSignature[] {
  return values.map((value) => ({ family, kind: 'sha256', value: value.toLowerCase(), role, source }));
}

function hosts(family: string, source: DropperSourceId, values: readonly string[], role: DropperRole = 'c2-host'): DropperSignature[] {
  return values.map((value) => ({ family, kind: 'host', value: value.toLowerCase(), role, source }));
}

function urls(family: string, source: DropperSourceId, values: readonly string[], role: DropperRole = 'c2-url'): DropperSignature[] {
  return values.map((value) => ({ family, kind: 'url', value, role, source }));
}

/** Dropper samples that publish both a package name and the APK SHA-256. */
function samplePairs(family: string, source: DropperSourceId, rows: readonly (readonly [string, string])[]): DropperSignature[] {
  const out: DropperSignature[] = [];
  const seenPackages = new Set<string>();
  for (const [pkg, hash] of rows) {
    const pkgKey = pkg.toLowerCase();
    if (!seenPackages.has(pkgKey)) {
      seenPackages.add(pkgKey);
      out.push({ family, kind: 'package', value: pkgKey, role: 'dropper-package', source });
    }
    out.push({ family, kind: 'sha256', value: hash.toLowerCase(), role: 'sample-hash', source });
  }
  return out;
}

// Anatsa / TeaBot droppers (ThreatFabric, Nov 2021).
const ANATSA_TF = [
  ...samplePairs(ANATSA, 'threatfabric2021', [
    ['com.qr.code.generate', '2db34aa26b1ca5b3619a0cf26d166ae9e85a98babf1bc41f784389ccc6f54afb'],
    ['com.qr.barqr.scangen', 'd4e9a95719e4b4748dba1338fdc5e4c7622b029bbcd9aac8a1caec30b5508db4'],
    ['com.xaviermuches.docscannerpro2', '2080061fe7f219fa0ed6e4c765a12a5bc2075d18482fa8cf27f7a090deca54c5'],
    ['com.docscanverifier.mobile', '974eb933d687a9dd3539b97821a6a777a8e5b4d65e1f32092d5ae30991d4b544'],
    ['com.doscanner.mobile', '16c3123574523a3f1fb24bbe6748e957afff21bef0e05cdb3b3e601a753b8f9d'],
    ['cryptolistapp.app.com.cryptotracker', '1aafe8407e52dc4a27ea800577d0eae3d389cb61af54e0d69b89639115d5273c'],
  ]),
  ...urls(ANATSA, 'threatfabric2021', [
    'http://195.201.70.88/api/update',
    'http://178.63.27.179/api/update',
    'http://91.242.229.85/api/update',
    'http://195.201.70.89/api/update',
  ], 'c2-url'),
];

// Anatsa / TeaBot dropper and C2 indicators from later reports.
const ANATSA_LATER = [
  ...hosts(ANATSA, 'cleafy2021', ['185.215.113.31', 'kopozkapalo.xyz', 'sepoloskotop.xyz', '178.32.130.170'], 'c2-host'),
  ...packages(ANATSA, 'cleafy2022', ['com.scanner.buratoscanner']),
  ...packages(ANATSA, 'cleafy2024', ['com.tragisoap.fileandpdfmanager']),
  ...hosts(ANATSA, 'cleafy2024', ['befukiv.com'], 'dropper-server'),
  ...hosts(ANATSA, 'cleafy2024', ['91.215.85.55'], 'c2-host'),
  ...packages(ANATSA, 'trendmicro2022', ['com.zynksoftware.docuscanapp']),
  ...hashes(ANATSA, 'trendmicro2022', ['aea39ddf59ae764c40211a4d0e9c10514b37a9bbabf5b528de4cb7d2574b732b'], 'payload-hash'),
  ...packages(ANATSA, 'zscaler2024', [
    'com.appandutilitytools.fileqrutility',
    'com.nfctnofxy.tmzcwkcjd',
    'com.ultimatefilesviewer.filemanagerwithpdfsupport',
  ]),
  ...hosts(ANATSA, 'zscaler2024', ['menusand.com', 'becorist.com'], 'c2-host'),
  ...urls(ANATSA, 'zscaler2024', [
    'https://menusand.com/pdffile',
    'https://menusand.com/hanihani',
    'https://menusand.com/86.apk',
    'https://becorist.com/trani',
    'https://becorist.com/juranfile',
  ], 'c2-url'),
  ...packages(ANATSA, 'zscaler2025', [
    'com.synexa.fileops.fileedge_organizerviewer',
    'com.trend.bid',
    'com.applicationsresearchgroup.docxploremanagerviewer',
    'com.mvivhzsmq.gqrzqsubj',
  ]),
  ...hosts(ANATSA, 'zscaler2025', [
    'saurkanot.com',
    'docsresearchgroup.com',
    '185.215.113.108',
    '193.24.123.18',
    '162.252.173.37',
    '37.235.54.59',
  ], 'c2-host'),
];

// Brunhilda dropper (ThreatFabric, Nov 2021) and the Vultur dropper that
// Trend Micro identifies as Brunhilda (Jul 2022).
const BRUNHILDA_SIGS = [
  ...samplePairs(BRUNHILDA, 'threatfabric2021', [
    ['com.flowdivison', 'a3bd136f14cc38d6647020b2632bc35f21fc643c0d3741caaf92f48df0fc6997'],
    ['com.protectionguard.app', 'd3dc4e22611ed20d700b6dd292ffddbc595c42453f18879f2ae4693a4d4d925a'],
    ['com.ready.qrscanner.mix', 'ed537f8686824595cb3ae45f0e659437b3ae96c0a04203482d80a3e51dd915ab'],
    ['com.multifuction.combine.qr', '7aa60296b771bdf6f2b52ad62ffd2176dc66cb38b4e6d2b658496a6754650ad4'],
  ]),
  ...hosts(BRUNHILDA, 'threatfabric2021', [
    'protectionguardapp.club',
    'readyqrscanner.club',
    'flowdivison.club',
    'multifuctionscanner.club',
  ], 'c2-host'),
  ...packages(BRUNHILDA, 'trendmicro2022', ['com.privacy.account.safetyapp']),
  ...hashes(BRUNHILDA, 'trendmicro2022', ['00a733c78f1b4d4f54cf06a0ea8cc33604512d6032ef4ef9114c89c700bfafcf'], 'sample-hash'),
];

// Gymdrop dropper (ThreatFabric, Nov 2021; Trend Micro timeline, Jul 2022).
const GYMDROP_SIGS = [
  ...samplePairs(GYMDROP, 'threatfabric2021', [
    ['com.gym.trainer.jeux', '30ee6f4ea71958c2b8d3c98a73408979f8179159acccc01b6fd53ccb20579b6b'],
    ['com.gym.trainer.jeux', 'b3c408eafe73cad0bb989135169a8314aae656357501683678eff9be9bcc618f'],
  ]),
  ...hosts(GYMDROP, 'threatfabric2021', ['onlinefitnessanalysis.com'], 'c2-host'),
  ...packages(GYMDROP, 'trendmicro2022', ['com.moh.screen', 'com.anatolijserba.docscanner']),
];

// DawDropper (Trend Micro, Jul 2022): package, dropper APK SHA-256, Firebase
// Realtime Database C2 host and payload download address.
const DAW_ROWS: readonly { pkg: string; hash: string; c2: string; payloads?: readonly string[] }[] = [
  { pkg: 'com.caduta.aisevsk', hash: '022a01566d6033f6d90ab182c4e69f80a3851565aaaa386c8fa1a9435cb55c91', c2: 'call-recorder-66f03-default-rtdb.firebaseio.com', payloads: ['https://github.com/uliaknazeva888/qs/raw/main/1.apk'] },
  { pkg: 'com.vpntool.androidweb', hash: 'e1598249d86925b6648284fda00e02eb41fdcc75559f10c80acd182fd1f0e23a', c2: 'rooster-945d8-default-rtdb.firebaseio.com', payloads: ['https://github.com/butcher65/test/raw/main/golgofan.apk'] },
  { pkg: 'com.j2ca.callrecorder', hash: '8fef8831cbc864ffe16e281b0e4af8e3999518c15677866ac80ffb9495959637', c2: 'call-recorder-ad77f-default-rtdb.firebaseio.com', payloads: ['https://github.com/butcher65/test/raw/main/gala.apk'] },
  { pkg: 'com.codeword.docscann', hash: '05b3e4071f62763b3925fca9db383aeaad6183c690eecbbf532b080dfa6a5a08', c2: 'doc-scanner-cff1d-default-rtdb.firebaseio.com', payloads: ['https://github.com/lotterevich/lott/raw/main/maina.apk'] },
  { pkg: 'com.virtualapps.universalsaver', hash: 'f4611b75113d31e344a7d37c011db37edaa436b7d84ca4dfd77a468bdeff0271', c2: 'universalsaverpro-default-rtdb.firebaseio.com', payloads: ['https://github.com/uliaknazeva888/qs/raw/main/1.apk'] },
  { pkg: 'com.techmediapro.photoediting', hash: 'a1298cc00605c79679f72b22d5c9c8e5c8557218458d6a6bd152b2c2514810eb', c2: 'eaglephotoeditor-2d4e5-default-rtdb.firebaseio.com', payloads: ['https://github.com/butcher65/test/raw/main/lolipop.apk'] },
  { pkg: 'com.chestudio.callrecorder', hash: 'eb8299c16a311ac2412c55af16d1d3821ce7386c86ae6d431268a3285c8e81fb', c2: 'call-recorder-pro-371bc-default-rtdb.firebaseio.com', payloads: ['https://github.com/sherrytho/test/raw/main/golgol.apk'] },
  { pkg: 'com.casualplay.leadbro', hash: 'd5ac8e081298e3b14b41f2134dae68535bcf740841e75f91754d3d0c0814ed42', c2: 'loader-acb47-default-rtdb.firebaseio.com', payloads: ['https://github.com/briangreen7667/2705/raw/main/addon2.apk'] },
  { pkg: 'com.utilsmycrypto.mainer', hash: 'b4bd13770c3514596dd36854850a9507e5734374083a0e4299c697b6c9b9ec58', c2: 'crypto-utils-l-default-rtdb.firebaseio.com', payloads: ['https://github.com/asFirstYouSaid/test/raw/main/110.apk', 'https://github.com/asFirstYouSaid/test/raw/main/SecureChat%20(1).apk'] },
  { pkg: 'com.cleaner.fixgate', hash: '77f226769eb1a886606823d5b7832d92f678f0c2e1133f3bbee939b256c398aa', c2: 'fixcleaner-60e32-default-rtdb.firebaseio.com', payloads: ['https://github.com/butcher65/test/raw/main/latte.apk'] },
  { pkg: 'com.olivia.openpuremind', hash: '5ee98b1051ccd0fa937f681889e52c59f33372ffa27afff024bb76d9b0446b8a', c2: 'crypto-sequence-default-rtdb.firebaseio.com' },
  { pkg: 'com.myunique.sequencestore', hash: '0ebcf3bce940daf4017c85700ffc72f6b3277caf7f144a69fbfd437d1343b4ab', c2: 'coin-flow-a179b-default-rtdb.firebaseio.com' },
  { pkg: 'com.flowmysequto.yamer', hash: '2113451a983916b8c7918c880191f7d264f242b815b044a6351c527f8aeac3c8', c2: 'incrypted-app-default-rtdb.firebaseio.com' },
  { pkg: 'com.qaz.universalsaver', hash: '71c44a78cd77a8f5767096f268c3193108ac06ff3779c65e78bc879d3b0ff11d', c2: 'saver-9a43a-default-rtdb.firebaseio.com', payloads: ['https://raw.githubusercontent.com/asFirstYouSaid/awdaw/main/Xnode_new.apk', 'https://raw.githubusercontent.com/asFirstYouSaid/test/main/GoogleMaps%20(2)_obf.apk'] },
  { pkg: 'com.luckyg.cleaner', hash: '9b2064f8808d3aaa2d3dc9f5c7ee0775b29e29df3a958466a8953f148b702461', c2: 'lucky-cleaner-default-rtdb.firebaseio.com', payloads: ['https://github.com/gohhas/gate/raw/main/live.apk'] },
  { pkg: 'com.scando.qukscanner', hash: 'ff8110883628f8d926588c0b7aedae8841df989d50f32c140d88f1105d1d3e02', c2: 'cleaner-f40c4-default-rtdb.firebaseio.com', payloads: ['https://raw.githubusercontent.com/k6062019/qq/main/clown.apk'] },
  { pkg: 'com.qrdscannerratedx', hash: '02499a198a8be5e203b7929287115cc84d286fc6afdb1bc84f902e433a7961e4', c2: 'qrscanner-f6d8d-default-rtdb.firebaseio.com', payloads: ['https://raw.githubusercontent.com/k6062019/qq/main/clown.apk'] },
];

function buildDawDropper(): DropperSignature[] {
  const out: DropperSignature[] = [];
  const seenPayloads = new Set<string>();
  for (const row of DAW_ROWS) {
    out.push(
      { family: DAW, kind: 'package', value: row.pkg, role: 'dropper-package', source: 'trendmicro2022' },
      { family: DAW, kind: 'sha256', value: row.hash, role: 'sample-hash', source: 'trendmicro2022' },
      { family: DAW, kind: 'host', value: row.c2, role: 'c2-host', source: 'trendmicro2022' },
    );
    for (const payload of row.payloads ?? []) {
      const key = payload.toLowerCase();
      if (seenPayloads.has(key)) continue;
      seenPayloads.add(key);
      out.push({ family: DAW, kind: 'url', value: payload, role: 'payload-url', source: 'trendmicro2022' });
    }
  }
  return out;
}

const DAW_DROPPER_SIGS = buildDawDropper();

// Octo C2 domains and payload SHA-256 hashes listed in the DawDropper report.
const DAW_OCTO_SIGS = [
  ...hosts(DAW_OCTO, 'trendmicro2022', [
    'vntososupplsos.live',
    'olopokogulya.site',
    'nbvb3954.fun',
    'nbvvvb.hair',
    'nbvbbn.lol',
    'nbvber.makeup',
    'nbvbsd.mom',
    'nbvbwe.monster',
    'nbvb.one',
    'vbnbvb.online',
    'ccnbvb.pics',
    'xxnbvb.quest',
    'eenbvb.sbs',
    'asqwnbvb.shop',
    'qwnbvb.skin',
    'qqnbvb.space',
    'wwerenbvb.store',
  ], 'c2-host'),
  ...hashes(DAW_OCTO, 'trendmicro2022', [
    '3834eb0ff1a955dab719f2ae6a51114995a7e3bd0ea201fb4f044218fe72ba4e',
    '8e9fa712f490b50d13940cc3ab1509566f31627fce8848071a0547bda58ceac8',
    '95182e759373f78c421b47dc92d15f1f37c1acea1cd76980058c6ad177491823',
    'f0ee3582856f3f406970530138c06ba3c1c175e9d2dae95e6d3ef3c5ed6dc13a',
    'b16769c154fbb8023ada13cf58a9b289b9643f6cb932afb4dde0189a147d5e11',
  ], 'payload-hash'),
];

const DAW_ERMAC_SIGS = [
  ...hosts(DAW_ERMAC, 'trendmicro2022', ['193.106.191.121:3435'], 'c2-host'),
  ...hashes(DAW_ERMAC, 'trendmicro2022', [
    'cdf66b98f90a9e83b204bf2bb28915784f9e9ad4d2fb86648d1d1f7d3152dadd',
    '71927786fc16e90fe05e1eb032c3591d878c7cfd197d02113d7d006e2d7b171f',
  ], 'payload-hash'),
];

const DAW_HYDRA_SIGS = hashes(DAW_HYDRA, 'trendmicro2022', [
  '3194e25f89540e98698bcd221c8a5dbfe4658ac14fd7e7cf7c29299f3675fcdd',
  '93c5e98c06963c8a320f5876148ad45fb6cce1a40a7aaee195cfa5027e19426b',
  '9c9bc75ce675754c655b0757a8655ff50186b1626862bcb5b8200c4047f3ab3c',
  'ad84c798e3c30ad941b37aababeb8edfaf52f13c0c7d32bfa96c4b989b135a8b',
  '7e95e9a306886dadbae68c586bf19eec6903bac15290fd60c47d29a2e3cbf047',
], 'payload-hash');

// SharkBot dropper (NCC Group, Mar 2022; Trend Micro, Jul 2022).
const SHARKBOT_SIGS = [
  ...hashes(SHARKBOT, 'ncc2022', [
    'a56dacc093823dc1d266d68ddfba04b2265e613dcc4b69f350873b485b9e1f1c',
    '20e8688726e843e9119b33be88ef642cb646f1163dce4109b8b8a2c792b5f9fc',
    '187b9f5de09d82d2afbad9e139600617685095c26c4304aaf67a440338e0a9b6',
    'e5b96e80935ca83bbe895f6239eabca1337dc575a066bb6ae2b56faacd29ddaa',
  ], 'sample-hash'),
  ...hashes(SHARKBOT, 'ncc2022', ['9701bef2231ecd20d52f8fd2defa4374bffc35a721e4be4519bda8f5f353e27a'], 'payload-hash'),
  ...hashes(SHARKBOT, 'trendmicro2022', ['7f55dddcfad05403f71580ec2e5acafdc8c9555e72f724eb1f9e37bf09b8cc0c'], 'sample-hash'),
  ...packages(SHARKBOT, 'ncc2022', [
    'com.abbondioendrizzi.antivirus.supercleaner',
    'com.abbondioendrizzi.tools.supercleaner',
    'com.pagnotto28.sellsourcecode.alpha',
    'com.pagnotto28.sellsourcecode.supercleaner',
  ]),
  ...hosts(SHARKBOT, 'ncc2022', ['statscodicefiscale.xyz'], 'dropper-server'),
  ...hosts(SHARKBOT, 'ncc2022', ['n3bvakjjouxir0zkzmd.xyz', 'mjayoxbvakjjouxir0z.xyz', '185.219.221.99'], 'c2-host'),
];

// Joker dropper and premium dialer samples (Check Point Research, Jul 2020).
const JOKER_SIGS = samplePairs(JOKER, 'checkpoint2020', [
  ['com.imagecompress.android', 'db43287d1a5ed249c4376ff6eb4a5ae65c63ceade7100229555aebf4a13cebf7'],
  ['com.contact.withme.texts', 'd54dd3ccfc4f0ed5fa6f3449f8ddc37a5eff2a176590e627f9be92933da32926'],
  ['com.hmvoice.friendsms', '5ada05f5c6bbabb5474338084565893afa624e0115f494e1c91f48111cbe99f3'],
  ['com.relax.relaxation.androidsms', '2a12084a4195239e67e783888003a6433631359498a6b08941d695c65c05ecc4'],
  ['com.cheery.message.sendsms', '96f269fa0d70fdb338f0f6cabf9748f6182b44eb1342c7dca2d4de85472bf789'],
  ['com.cheery.message.sendsms', '0d9a5dc012078ef41ae9112554cefbc4d88133f1e40a4c4d52decf41b54fc830'],
  ['com.peason.lovinglovemessage', '2dba603773fee05232a9d21cbf6690c97172496f3bde2b456d687d920b160404'],
  ['com.file.recovefiles', '46a5fb5d44e126bc9758a57e9c80e013cac31b3b57d98eae66e898a264251f47'],
  ['com.LPlocker.lockapps', 'f6c37577afa37d085fb68fe365e1076363821d241fe48be1a27ae5edd2a35c4d'],
  ['com.remindme.alram', '044514ed2aeb7c0f90e7a9daf60c1562dc21114f29276136036d878ce8f652ca'],
  ['com.training.memorygame', 'f90acfa650db3e859a2862033ea1536e2d7a9ff5020b18b19f2b5dfd8dd323b3'],
]);

// TsarBot dropper and payload indicators (Cyble, Mar 2025).
const TSARBOT_SIGS = [
  ...hashes(TSARBOT, 'cyble2025', [
    '13c30f24504cb83c8f90747a51aebc0f8fb7ed8c41fb87419b7300376cfbd7f2',
    '1a41ae507d6f67385e2e10f106cedf80632f1eb42b864e722ad4c2e0d2b91aca',
    '291f807cc1d9a26a04da128f3de6d136fd0974a66c38694d0559ca884bd0d359',
    '2c4574fb07eb254e845eb86f76d8e353d13d671ba71b6e79c1e55485664d666c',
  ], 'sample-hash'),
  ...hashes(TSARBOT, 'cyble2025', [
    '8d2e3f46c71ba5f3dcb4e7a0359693765bf4d8e0152ad82906c42d9f7573c88f',
    '73a6ae8331cd01dd59b8c526df2a90771dcf9d74048dc7ea51d75a3beacbd95b',
    '0e8569ec252caf58f72c43358472f22786cd32685d23c882b4b2e38409cf2e47',
    '957df5b8998780c50ee630ad70926bdd4ee83748ee89c3a7916e8eace9b95d88',
  ], 'payload-hash'),
  ...hosts(TSARBOT, 'cyble2025', ['95.181.173.76', 'xdjhgfgjh.run'], 'c2-host'),
  ...hosts(TSARBOT, 'cyble2025', ['solphoton.io', 'cashraven.online'], 'payload-host'),
  ...urls(TSARBOT, 'cyble2025', [
    'https://solphoton.io/PhotonSol.apk',
    'https://cashraven.online/CashRaven.apk',
  ], 'payload-url'),
];

// Necro loader / plugin C2 (Kaspersky Securelist, Sep 2024).
const NECRO_SIGS = hosts(NECRO, 'kaspersky2024', ['bearsplay.com'], 'c2-host');

export const DROPPER_SIGNATURES: readonly DropperSignature[] = [
  ...ANATSA_TF,
  ...ANATSA_LATER,
  ...BRUNHILDA_SIGS,
  ...GYMDROP_SIGS,
  ...DAW_DROPPER_SIGS,
  ...DAW_OCTO_SIGS,
  ...DAW_ERMAC_SIGS,
  ...DAW_HYDRA_SIGS,
  ...SHARKBOT_SIGS,
  ...JOKER_SIGS,
  ...TSARBOT_SIGS,
  ...NECRO_SIGS,
];

export const DROPPER_FAMILIES: readonly string[] = [...new Set(DROPPER_SIGNATURES.map((sig) => sig.family))];

const URL_PARTS_RE = /^(https?):\/\/([^/?#\s]+)([^?#\s]*)(\?[^#\s]*)?(?:#\S*)?$/i;
const BARE_HOST_RE = /^([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+|\d{1,3}(?:\.\d{1,3}){3})(?::(\d{1,5}))?(?:[/?#]|$)/i;
const URL_TOKEN_RE = /https?:\/\/[^\s"'<>\\]+/gi;

function splitAuthority(authority: string): { host: string; port: string } {
  const at = authority.lastIndexOf('@');
  const clean = at >= 0 ? authority.slice(at + 1) : authority;
  const colon = clean.lastIndexOf(':');
  if (colon > 0 && /^\d{1,5}$/.test(clean.slice(colon + 1))) {
    return { host: clean.slice(0, colon), port: clean.slice(colon + 1) };
  }
  return { host: clean, port: '' };
}

/**
 * Normalizes an http(s) URL for exact comparison: lower-case scheme and host,
 * default port removed, userinfo dropped, fragment ignored and trailing
 * slashes removed from the path. Returns null for non-http(s) values.
 */
export function normalizeDropperUrl(raw: string): string | null {
  const m = URL_PARTS_RE.exec(raw.trim());
  if (!m) return null;
  const scheme = m[1].toLowerCase();
  const { host, port: rawPort } = splitAuthority(m[2].toLowerCase());
  if (!host) return null;
  const port = (scheme === 'http' && rawPort === '80') || (scheme === 'https' && rawPort === '443') ? '' : rawPort;
  const path = (m[3] ?? '').replace(/\/+$/, '');
  return `${scheme}://${host}${port ? `:${port}` : ''}${path}${m[4] ?? ''}`;
}

function hostCandidatesFromAuthority(authority: string, scheme: string): string[] {
  const { host, port: rawPort } = splitAuthority(authority.toLowerCase());
  if (!host) return [];
  const port = (scheme === 'http' && rawPort === '80') || (scheme === 'https' && rawPort === '443') ? '' : rawPort;
  return port ? [`${host}:${port}`, host] : [host];
}

function hostCandidatesFromBare(text: string): string[] {
  const m = BARE_HOST_RE.exec(text.toLowerCase());
  if (!m) return [];
  const host = m[1];
  return m[2] ? [`${host}:${m[2]}`, host] : [host];
}

function trimUrlPunctuation(raw: string): string {
  return raw.replace(/[),.;:'"\]}]+$/, '');
}

/** Maps one DEX/ELF/raw string to exact host and URL signature matches. */
function matchString(
  text: string,
  hostIndex: ReadonlyMap<string, DropperSignature[]>,
  urlIndex: ReadonlyMap<string, DropperSignature[]>,
  add: (sig: DropperSignature, matched: string) => void,
): void {
  const trimmed = text.trim();
  if (!trimmed) return;
  if (trimmed.length <= 512 && (trimmed.includes('.') || trimmed.includes(':'))) {
    for (const candidate of hostCandidatesFromBare(trimmed)) {
      for (const sig of hostIndex.get(candidate) ?? []) add(sig, candidate);
    }
  }
  if (trimmed.length > 8192) return;
  if (!(trimmed.includes('http://') || trimmed.includes('https://') || trimmed.includes('HTTP://') || trimmed.includes('HTTPS://'))) return;
  URL_TOKEN_RE.lastIndex = 0;
  for (const rawToken of trimmed.match(URL_TOKEN_RE) ?? []) {
    const token = trimUrlPunctuation(rawToken);
    const normalized = normalizeDropperUrl(token);
    if (normalized) {
      for (const sig of urlIndex.get(normalized) ?? []) add(sig, normalized);
    }
    const authority = /^https?:\/\/([^/?#\s]+)/i.exec(token)?.[1];
    if (!authority) continue;
    const scheme = token.slice(0, token.indexOf(':')).toLowerCase();
    for (const candidate of hostCandidatesFromAuthority(authority, scheme)) {
      for (const sig of hostIndex.get(candidate) ?? []) add(sig, candidate);
    }
  }
}

export interface DropperScanInput {
  /** Whole-file SHA-256 (lower-case hex) when the analyzer hashed the complete file. */
  fileSha256?: string;
  /** Manifest package name, when the file has a manifest. */
  packageName?: string;
  strings: readonly { text: string }[];
  /** Maximum number of strings to inspect (defaults to all). */
  stringLimit?: number;
}

export interface DropperMatch {
  signature: DropperSignature;
  /** Normalized indicator value that matched the file content. */
  matched: string;
}

function emptyIndex(): Map<string, DropperSignature[]> {
  return new Map<string, DropperSignature[]>();
}

function addToIndex(index: Map<string, DropperSignature[]>, key: string, sig: DropperSignature): void {
  const list = index.get(key);
  if (list) list.push(sig);
  else index.set(key, [sig]);
}

/**
 * Exact matching against the known dropper indicators: whole-file SHA-256,
 * manifest package name, and full-string / URL-host / bare-host matches in the
 * given strings. No substring or fuzzy matching is done.
 */
export function matchDropperSignatures(input: DropperScanInput): DropperMatch[] {
  const hashIndex = emptyIndex();
  const packageIndex = emptyIndex();
  const hostIndex = emptyIndex();
  const urlIndex = emptyIndex();
  for (const sig of DROPPER_SIGNATURES) {
    if (sig.kind === 'sha256') addToIndex(hashIndex, sig.value.toLowerCase(), sig);
    else if (sig.kind === 'package') addToIndex(packageIndex, sig.value.toLowerCase(), sig);
    else if (sig.kind === 'host') addToIndex(hostIndex, sig.value.toLowerCase(), sig);
    else {
      const normalized = normalizeDropperUrl(sig.value);
      if (normalized) addToIndex(urlIndex, normalized, sig);
    }
  }

  const matches: DropperMatch[] = [];
  const seen = new Set<string>();
  const add = (sig: DropperSignature, matched: string): void => {
    const key = `${sig.family}\u0000${sig.kind}\u0000${sig.value}`;
    if (seen.has(key)) return;
    seen.add(key);
    matches.push({ signature: sig, matched });
  };

  if (input.fileSha256) {
    const hash = input.fileSha256.trim().toLowerCase();
    for (const sig of hashIndex.get(hash) ?? []) add(sig, hash);
  }
  if (input.packageName) {
    const pkg = input.packageName.trim().toLowerCase();
    for (const sig of packageIndex.get(pkg) ?? []) add(sig, input.packageName.trim());
  }
  const limit = Math.min(input.strings.length, input.stringLimit ?? input.strings.length);
  for (let i = 0; i < limit; i++) {
    const text = input.strings[i].text;
    if (!text) continue;
    matchString(text, hostIndex, urlIndex, add);
  }
  return matches;
}
